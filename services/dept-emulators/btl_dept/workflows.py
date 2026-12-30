"""COMP-01 mock department workflows for MH Revenue, RTI MH v2.0-style & e-Ferfar-style.

All 3 departments are workflow-inspired SYNTHETIC models with zero real PII (NF02).
Every sensitive event type is signed with 2 distinct Ed25519 role keys; intake and
routing events use 1 service key. Nonces N, parcel_raw, and contact handles stay
strictly inside TB-1.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_crypto.canonical import public_key_raw_bytes, sign_envelope_role
from packages.btl_crypto.commitment import (
    compute_commitment,
    compute_uniqueness_tag,
    generate_nonce,
)
from packages.btl_crypto.vc_eddsa_jcs import create_proof

from btl_dept.adapter import OutboxAdapter
from btl_dept.config import DeptSettings
from btl_dept.errors import DeptError
from btl_dept.store import DeptRecordRow, DeptStore, format_utc


def _new_record_ref(prefix: str) -> str:
    # >=128-bit high-entropy opaque ID per ADR-03
    return f"urn:btl:{prefix}:{secrets.token_hex(16)}"


def _new_event_id(prefix: str) -> str:
    return f"evt-{prefix}-{secrets.token_hex(12)}"


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def _write_holder_priv_pem(path: Path, priv: Ed25519PrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def _load_holder_priv_pem(path: Path) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Holder key must be Ed25519.")
    return loaded


def _make_signed_vc_doc(
    *,
    org_id: str,
    record_ref: str,
    record_type: str,
    version: int,
    claims: dict[str, Any],
    issued_at_iso: str,
    signing_key: Ed25519PrivateKey,
    signing_key_id: str,
    holder_pubkey_b64: str | None = None,
) -> dict[str, Any]:
    subject_obj: dict[str, Any] = {
        "id": record_ref,
        "recordType": record_type,
        "version": version,
        "syntheticClaims": claims,
    }
    if holder_pubkey_b64 is not None:
        subject_obj["holderPublicKeyB64"] = holder_pubkey_b64
    unsecured: dict[str, Any] = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://btl.demo/contexts/v1",
        ],
        "id": f"{record_ref}:v{version}",
        "type": ["VerifiableCredential", "SyntheticGovRecord"],
        "issuer": f"urn:btl:dept:{org_id}",
        "validFrom": issued_at_iso,
        "credentialSubject": subject_obj,
    }
    return create_proof(
        unsecured,
        {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": f"urn:btl:dept:{org_id}#{signing_key_id}",
            "proofPurpose": "assertionMethod",
            "created": issued_at_iso,
        },
        signing_key,
    )


class DeptWorkflowService:
    """Domain workflow facade covering all 3 mock departments (TB-1, COMP-01)."""

    def __init__(
        self,
        *,
        settings: DeptSettings,
        store: DeptStore,
        adapter: OutboxAdapter,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._adapter = adapter
        self._transport = transport

    def _key_id(self, role: str) -> str:
        return f"{self._settings.org_id}:{role}:v1"

    def _sign_envelope(
        self,
        *,
        event_id: str,
        event_type: str,
        subject: str,
        event_time: datetime,
        data: dict[str, Any],
        roles: tuple[str, ...],
    ) -> dict[str, Any]:
        base: dict[str, Any] = {
            "specversion": "1.0",
            "id": event_id,
            "source": self._settings.source_uri,
            "type": event_type,
            "subject": subject,
            "time": format_utc(event_time),
            "datacontenttype": "application/json",
            "data": data,
        }
        sigs = [
            sign_envelope_role(
                base,
                role=role,
                key_id=self._key_id(role),
                private_key=self._adapter.role_key(role),
            )
            for role in roles
        ]
        return {**base, "signatures": sigs}

    def _common_data(
        self,
        *,
        decision_time: datetime,
        submission_time: datetime,
        submission_class: str,
    ) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "issuer_id": self._settings.org_id,
            "decision_time": format_utc(decision_time),
            "submission_time": format_utc(submission_time),
            "submission_class": submission_class,
            "coverage_start_date": self._settings.coverage_start_date,
        }

    def _dispatch(
        self,
        *,
        record: DeptRecordRow,
        envelope: dict[str, Any],
        mock_inbox_handle: str | None = None,
        inbox_summary: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        if sync_submit:
            return self._adapter.issue_and_submit_sync(
                record=record,
                envelope=envelope,
                mock_inbox_handle=mock_inbox_handle,
                inbox_summary=inbox_summary,
            )
        return self._adapter.issue_and_enqueue(
            record=record,
            envelope=envelope,
            mock_inbox_handle=mock_inbox_handle,
            inbox_summary=inbox_summary,
        )

    def _require_latest(self, record_ref: str) -> DeptRecordRow:
        rec = self._store.get_latest_record(self._settings.org_id, record_ref)
        if rec is None or rec.linked_event_id is None:
            raise DeptError("RECORD_NOT_FOUND", "Department record was not found.", 404)
        return rec

    # ------------------------------------------------------------------
    # MH Revenue (Aaple Sarkar-style synthetic certificate workflows)
    # ------------------------------------------------------------------
    def issue_certificate(
        self,
        *,
        record_type: str,
        mock_inbox_handle: str,
        synthetic_claims: dict[str, Any],
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        uniqueness_key: str | None = None,
        record_ref: str | None = None,
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        sub_dt = submission_time or now_dt
        ref = record_ref or _new_record_ref("cert")
        evt_id = event_id or _new_event_id("cert-iss")

        holder_priv = Ed25519PrivateKey.generate()
        holder_pub = _pub_b64(holder_priv)
        holder_key_path = self._settings.holder_keys_dir / f"{ref.replace(':', '_')}.pem"
        if not holder_key_path.exists():
            _write_holder_priv_pem(holder_key_path, holder_priv)
        else:
            holder_priv = _load_holder_priv_pem(holder_key_path)
            holder_pub = _pub_b64(holder_priv)

        nonce = generate_nonce()
        vc_doc = _make_signed_vc_doc(
            org_id=self._settings.org_id,
            record_ref=ref,
            record_type=record_type,
            version=1,
            claims=synthetic_claims,
            issued_at_iso=format_utc(dec_dt),
            signing_key=self._adapter.role_key("approver"),
            signing_key_id=self._key_id("approver"),
            holder_pubkey_b64=holder_pub,
        )
        commitment = compute_commitment(vc_doc, nonce)
        u_tag = (
            compute_uniqueness_tag(self._adapter.hmac_secret, uniqueness_key)
            if uniqueness_key
            else None
        )
        holder_pub_raw = public_key_raw_bytes(holder_priv.public_key())
        holder_pub_sha256 = "sha256:" + hashlib.sha256(holder_pub_raw).hexdigest()
        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            "record_type": record_type,
            "record_commitment": commitment,
            "uniqueness_tag": u_tag,
            "holder_pubkey_sha256": holder_pub_sha256,
            "record_version": 1,
            "previous_event_id": None,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.record.issued",
            subject=ref,
            event_time=sub_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=ref,
            version=1,
            domain="certificate",
            record_type=record_type,
            payload_json=json.dumps(vc_doc, sort_keys=True),
            workflow_status="Active",
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=holder_pub,
            holder_privkey_path=str(holder_key_path),
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            mock_inbox_handle=mock_inbox_handle,
            inbox_summary=f"Synthetic {record_type} v1 issued (pending BTL proof).",
            sync_submit=sync_submit,
        )

    def correct_certificate(
        self,
        *,
        record_ref: str,
        synthetic_claims: dict[str, Any],
        correction_reason_code: str,
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        sub_dt = submission_time or now_dt
        new_version = prev.version + 1
        evt_id = event_id or _new_event_id("cert-cor")

        nonce = generate_nonce()
        vc_doc = _make_signed_vc_doc(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            record_type=prev.record_type,
            version=new_version,
            claims=synthetic_claims,
            issued_at_iso=format_utc(dec_dt),
            signing_key=self._adapter.role_key("approver"),
            signing_key_id=self._key_id("approver"),
            holder_pubkey_b64=prev.holder_pubkey_b64,
        )
        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            "record_type": prev.record_type,
            "record_commitment": compute_commitment(vc_doc, nonce),
            "record_version": new_version,
            "previous_event_id": prev.linked_event_id,
            "correction_reason_code": correction_reason_code,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.record.corrected",
            subject=record_ref,
            event_time=sub_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=new_version,
            domain="certificate",
            record_type=prev.record_type,
            payload_json=json.dumps(vc_doc, sort_keys=True),
            workflow_status="Active",
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=prev.holder_pubkey_b64,
            holder_privkey_path=prev.holder_privkey_path,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary=f"Synthetic {prev.record_type} corrected to v{new_version}.",
            sync_submit=sync_submit,
        )

    def revoke_certificate(
        self,
        *,
        record_ref: str,
        revocation_reason_code: str,
        effective_date: str,
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        sub_dt = submission_time or now_dt
        new_version = prev.version + 1
        evt_id = event_id or _new_event_id("cert-rev")

        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            "record_type": prev.record_type,
            "previous_event_id": prev.linked_event_id,
            "revocation_reason_code": revocation_reason_code,
            "effective_date": effective_date,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.record.revoked",
            subject=record_ref,
            event_time=sub_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=new_version,
            domain="certificate",
            record_type=prev.record_type,
            payload_json=prev.payload_json,
            workflow_status="Revoked",
            nonce_b64=prev.nonce_b64,
            parcel_raw=None,
            holder_pubkey_b64=prev.holder_pubkey_b64,
            holder_privkey_path=prev.holder_privkey_path,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary=f"Synthetic {prev.record_type} revoked ({revocation_reason_code}).",
            sync_submit=sync_submit,
        )

    def reinstate_certificate(
        self,
        *,
        record_ref: str,
        reinstatement_reason_code: str,
        order_ref: str,
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        sub_dt = submission_time or now_dt
        new_version = prev.version + 1
        evt_id = event_id or _new_event_id("cert-rst")
        order_ref_hash = "sha256:" + hashlib.sha256(order_ref.encode("utf-8")).hexdigest()

        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            "record_type": prev.record_type,
            "previous_event_id": prev.linked_event_id,
            "reinstatement_reason_code": reinstatement_reason_code,
            "order_ref_hash": order_ref_hash,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.record.reinstated",
            subject=record_ref,
            event_time=sub_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=new_version,
            domain="certificate",
            record_type=prev.record_type,
            payload_json=prev.payload_json,
            workflow_status="Reinstated",
            nonce_b64=prev.nonce_b64,
            parcel_raw=None,
            holder_pubkey_b64=prev.holder_pubkey_b64,
            holder_privkey_path=prev.holder_privkey_path,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary=f"Synthetic {prev.record_type} reinstated ({reinstatement_reason_code}).",
            sync_submit=sync_submit,
        )

    # ------------------------------------------------------------------
    # Citizen Dispute Helpers (ADR-02 ephemeral holder key)
    # ------------------------------------------------------------------
    def submit_dispute(
        self,
        *,
        record_ref: str,
        target_event_id: str,
        reason_code: str,
        dispute_id: str | None = None,
    ) -> dict[str, Any]:
        rec = self._require_latest(record_ref)
        if not rec.holder_privkey_path or not rec.holder_pubkey_b64:
            raise DeptError("HOLDER_KEY_MISSING", "Record has no bound ephemeral holder key.", 404)
        holder_priv = _load_holder_priv_pem(Path(rec.holder_privkey_path))
        now_dt = datetime.now(UTC).replace(microsecond=0)
        disp_id = dispute_id or f"disp-{secrets.token_hex(8)}"
        evt_id = _new_event_id("disp-raise")
        nonce = generate_nonce()
        commitment = compute_commitment({"reason_code": reason_code, "synthetic": True}, nonce)

        base: dict[str, Any] = {
            "specversion": "1.0",
            "id": evt_id,
            "source": "urn:btl:holder:ephemeral",
            "type": "gov.record.dispute.raised",
            "subject": record_ref,
            "time": format_utc(now_dt),
            "datacontenttype": "application/json",
            "data": {
                **self._common_data(
                    decision_time=now_dt,
                    submission_time=now_dt,
                    submission_class="NORMAL",
                ),
                "target_event_id": target_event_id,
                "dispute_id": disp_id,
                "dispute_commitment": commitment,
                "reason_code": reason_code,
                "holder_pubkey_b64": rec.holder_pubkey_b64,
            },
        }
        envelope = {
            **base,
            "signatures": [
                sign_envelope_role(
                    base,
                    role="holder",
                    key_id=f"holder:{disp_id}:v1",
                    private_key=holder_priv,
                )
            ],
        }
        url = f"{self._settings.btl_core_url.rstrip('/')}/v1/disputes"
        with httpx.Client(
            timeout=httpx.Timeout(self._settings.btl_timeout_sec),
            transport=self._transport,
        ) as client:
            resp = client.post(url, json=envelope)
        if resp.status_code not in {200, 202}:
            raise DeptError(
                "DISPUTE_SUBMIT_FAILED",
                "Dispute submission rejected.",
                resp.status_code,
            )
        return {
            "dispute_id": disp_id,
            "event_id": evt_id,
            "status": "accepted",
            "receipt": resp.json().get("receipt"),
        }

    def resolve_dispute(
        self,
        *,
        record_ref: str,
        dispute_id: str,
        dispute_event_id: str,
        outcome_code: str,
        linked_corrective_event_id: str | None = None,
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        sub_dt = submission_time or now_dt
        evt_id = event_id or _new_event_id("disp-res")

        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=sub_dt,
                submission_class="NORMAL",
            ),
            "dispute_id": dispute_id,
            "previous_event_id": dispute_event_id,
            "outcome_code": outcome_code,
            "linked_corrective_event_id": linked_corrective_event_id,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.record.dispute.resolved",
            subject=record_ref,
            event_time=sub_dt,
            data=data,
            roles=("reviewer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=prev.version + 1,
            domain=prev.domain,
            record_type="dispute_resolution",
            payload_json=json.dumps({"dispute_id": dispute_id, "outcome": outcome_code}),
            workflow_status="Dispute Resolved",
            nonce_b64=base64.b64encode(generate_nonce()).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=prev.holder_pubkey_b64,
            holder_privkey_path=prev.holder_privkey_path,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary=f"Dispute {dispute_id} resolved ({outcome_code}).",
            sync_submit=sync_submit,
        )

    # ------------------------------------------------------------------
    # RTI Online MH v2.0-style synthetic workflows (zero text in BTL)
    # ------------------------------------------------------------------
    def _rti_step(
        self,
        *,
        record_ref: str,
        event_type: str,
        workflow_status: str,
        local_doc: dict[str, Any],
        extra_data: dict[str, Any],
        roles: tuple[str, ...],
        decision_time: datetime,
        submission_time: datetime | None,
        submission_class: str,
        event_id: str | None,
        mock_inbox_handle: str | None = None,
        is_initial: bool = False,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        now_dt = datetime.now(UTC).replace(microsecond=0)
        sub_dt = submission_time or now_dt
        version = 1 if is_initial else (self._require_latest(record_ref).version + 1)
        evt_id = event_id or _new_event_id("rti")
        nonce = generate_nonce()
        data = {
            **self._common_data(
                decision_time=decision_time,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            **extra_data,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type=event_type,
            subject=record_ref,
            event_time=sub_dt,
            data=data,
            roles=roles,
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=version,
            domain="rti",
            record_type=event_type,
            payload_json=json.dumps(local_doc, sort_keys=True),
            workflow_status=workflow_status,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=None,
            holder_privkey_path=None,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(decision_time),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            mock_inbox_handle=mock_inbox_handle,
            inbox_summary=f"RTI step {event_type} queued.",
            sync_submit=sync_submit,
        )

    def receive_rti_application(
        self,
        *,
        mock_inbox_handle: str,
        office_code: str = "RTI_MH_01",
        synthetic_body: dict[str, Any] | None = None,
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        record_ref: str | None = None,
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        ref = record_ref or _new_record_ref("rti")
        evt_id = event_id or _new_event_id("rti-rcv")
        local_doc = synthetic_body or {"synthetic_request_code": "SYNTH_INFO_REQ"}
        # Build commitment directly via _rti_step? We pass nonce cleanly by generating once:
        now_dt = datetime.now(UTC).replace(microsecond=0)
        sub_dt = submission_time or now_dt
        nonce = generate_nonce()
        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            "case_ref": ref,
            "case_commitment": compute_commitment(local_doc, nonce),
            "office_code": office_code,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.rti.application.received",
            subject=ref,
            event_time=sub_dt,
            data=data,
            roles=("service",),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=ref,
            version=1,
            domain="rti",
            record_type="gov.rti.application.received",
            payload_json=json.dumps(local_doc, sort_keys=True),
            workflow_status="Application Received",
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=None,
            holder_privkey_path=None,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            mock_inbox_handle=mock_inbox_handle,
            inbox_summary="RTI application received (opaque commitment only in BTL).",
            sync_submit=sync_submit,
        )

    def assign_rti(
        self,
        record_ref: str,
        *,
        cpio_office_code: str = "CPIO_MH_01",
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._rti_step(
            record_ref=record_ref,
            event_type="gov.rti.application.assigned",
            workflow_status="Assigned to CPIO",
            local_doc={"cpio_office_code": cpio_office_code},
            extra_data={
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "cpio_office_code": cpio_office_code,
            },
            roles=("service",),
            decision_time=dec_dt,
            submission_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def transfer_rti(
        self,
        record_ref: str,
        *,
        target_authority_code: str = "DEPT_MH_02",
        transfer_ref: str | None = None,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        tref = transfer_ref or f"xfr-{secrets.token_hex(6)}"
        return self._rti_step(
            record_ref=record_ref,
            event_type="gov.rti.application.transferred",
            workflow_status="Transferred",
            local_doc={"target_authority_code": target_authority_code, "transfer_ref": tref},
            extra_data={
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "target_authority_code": target_authority_code,
                "transfer_ref": tref,
            },
            roles=("service",),
            decision_time=dec_dt,
            submission_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def issue_rti_response(
        self,
        record_ref: str,
        *,
        synthetic_reply: dict[str, Any] | None = None,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        evt_id = event_id or _new_event_id("rti-rsp")
        local_doc = synthetic_reply or {"synthetic_reply_code": "PROVIDED_SYNTH"}
        nonce = generate_nonce()
        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=now_dt,
                submission_class=submission_class,
            ),
            "case_ref": record_ref,
            "previous_event_id": prev.linked_event_id,
            "response_commitment": compute_commitment(local_doc, nonce),
            "response_version": 1,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.rti.response.issued",
            subject=record_ref,
            event_time=now_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=prev.version + 1,
            domain="rti",
            record_type="gov.rti.response.issued",
            payload_json=json.dumps(local_doc, sort_keys=True),
            workflow_status="Responded",
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=None,
            holder_privkey_path=None,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary="RTI response issued (opaque commitment only in BTL).",
            sync_submit=sync_submit,
        )

    def supplement_rti_response(
        self,
        record_ref: str,
        *,
        response_version: int = 2,
        synthetic_reply: dict[str, Any] | None = None,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        evt_id = event_id or _new_event_id("rti-sup")
        local_doc = synthetic_reply or {"synthetic_reply_code": "SUPP_SYNTH"}
        nonce = generate_nonce()
        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=now_dt,
                submission_class=submission_class,
            ),
            "case_ref": record_ref,
            "previous_event_id": prev.linked_event_id,
            "response_commitment": compute_commitment(local_doc, nonce),
            "response_version": response_version,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.rti.response.supplemented",
            subject=record_ref,
            event_time=now_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=prev.version + 1,
            domain="rti",
            record_type="gov.rti.response.supplemented",
            payload_json=json.dumps(local_doc, sort_keys=True),
            workflow_status="Responded",
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=None,
            holder_privkey_path=None,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary=f"RTI supplementary response v{response_version} queued.",
            sync_submit=sync_submit,
        )

    def receive_rti_appeal(
        self,
        record_ref: str,
        *,
        appeal_basis_code: str = "RESPONSE",
        appeal_ref: str | None = None,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        aref = appeal_ref or f"apl-{secrets.token_hex(6)}"
        return self._rti_step(
            record_ref=record_ref,
            event_type="gov.rti.appeal.received",
            workflow_status="Appeal Open",
            local_doc={"appeal_basis_code": appeal_basis_code, "appeal_ref": aref},
            extra_data={
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "appeal_ref": aref,
                "appeal_basis_code": appeal_basis_code,
            },
            roles=("service",),
            decision_time=dec_dt,
            submission_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def decide_rti_appeal(
        self,
        record_ref: str,
        *,
        outcome_code: str = "ALLOWED",
        synthetic_decision: dict[str, Any] | None = None,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        now_dt = datetime.now(UTC).replace(microsecond=0)
        dec_dt = decision_time or now_dt
        evt_id = event_id or _new_event_id("rti-dec")
        local_doc = synthetic_decision or {"outcome_code": outcome_code}
        nonce = generate_nonce()
        data = {
            **self._common_data(
                decision_time=dec_dt,
                submission_time=now_dt,
                submission_class=submission_class,
            ),
            "case_ref": record_ref,
            "previous_event_id": prev.linked_event_id,
            "decision_commitment": compute_commitment(local_doc, nonce),
            "outcome_code": outcome_code,
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type="gov.rti.appeal.decided",
            subject=record_ref,
            event_time=now_dt,
            data=data,
            roles=("preparer", "approver"),
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=prev.version + 1,
            domain="rti",
            record_type="gov.rti.appeal.decided",
            payload_json=json.dumps(local_doc, sort_keys=True),
            workflow_status="Appeal Decided",
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=None,
            holder_pubkey_b64=None,
            holder_privkey_path=None,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(dec_dt),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            inbox_summary=f"RTI appeal decided ({outcome_code}).",
            sync_submit=sync_submit,
        )

    # ------------------------------------------------------------------
    # Mahabhumi / e-Ferfar-style synthetic land mutation workflows
    # ------------------------------------------------------------------
    def _land_commit_step(
        self,
        *,
        record_ref: str,
        event_type: str,
        workflow_status: str,
        local_doc: dict[str, Any],
        parcel_raw: str | None,
        roles: tuple[str, ...],
        extra_builder: Any,
        decision_time: datetime,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        mock_inbox_handle: str | None = None,
        is_initial: bool = False,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        now_dt = datetime.now(UTC).replace(microsecond=0)
        sub_dt = submission_time or now_dt
        version = 1 if is_initial else (self._require_latest(record_ref).version + 1)
        evt_id = event_id or _new_event_id("land")
        nonce = generate_nonce()
        commitment = compute_commitment(local_doc, nonce)
        data = {
            **self._common_data(
                decision_time=decision_time,
                submission_time=sub_dt,
                submission_class=submission_class,
            ),
            **extra_builder(commitment),
        }
        envelope = self._sign_envelope(
            event_id=evt_id,
            event_type=event_type,
            subject=record_ref,
            event_time=sub_dt,
            data=data,
            roles=roles,
        )
        row = DeptRecordRow(
            org_id=self._settings.org_id,
            record_ref=record_ref,
            version=version,
            domain="land",
            record_type=event_type,
            payload_json=json.dumps(local_doc, sort_keys=True),
            workflow_status=workflow_status,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            parcel_raw=parcel_raw,
            holder_pubkey_b64=None,
            holder_privkey_path=None,
            created_at_utc=format_utc(now_dt),
            decision_time_utc=format_utc(decision_time),
            linked_event_id=evt_id,
        )
        return self._dispatch(
            record=row,
            envelope=envelope,
            mock_inbox_handle=mock_inbox_handle,
            inbox_summary=f"Land step {event_type} queued.",
            sync_submit=sync_submit,
        )

    def register_deed(
        self,
        *,
        mock_inbox_handle: str,
        parcel_raw: str,
        sro_code: str = "SRO_MH_01",
        decision_time: datetime | None = None,
        submission_time: datetime | None = None,
        submission_class: str = "NORMAL",
        record_ref: str | None = None,
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        ref = record_ref or _new_record_ref("land")
        return self._land_commit_step(
            record_ref=ref,
            event_type="gov.land.registration.recorded",
            workflow_status="Registered",
            local_doc={"parcel_raw": parcel_raw, "sro_code": sro_code},
            parcel_raw=parcel_raw,
            roles=("service",),
            extra_builder=lambda c: {
                "registration_ref": ref,
                "deed_commitment": c,
                "sro_code": sro_code,
            },
            decision_time=dec_dt,
            submission_time=submission_time,
            submission_class=submission_class,
            event_id=event_id,
            mock_inbox_handle=mock_inbox_handle,
            is_initial=True,
            sync_submit=sync_submit,
        )

    def initiate_mutation(
        self,
        record_ref: str,
        *,
        tehsil_code: str = "TEH_MH_01",
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.mutation.initiated",
            workflow_status="Mutation Initiated",
            local_doc={"tehsil_code": tehsil_code},
            parcel_raw=prev.parcel_raw,
            roles=("service",),
            extra_builder=lambda _c: {
                "case_ref": record_ref,
                "registration_event_id": prev.linked_event_id,
                "tehsil_code": tehsil_code,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def issue_notice(
        self,
        record_ref: str,
        *,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.notice.issued",
            workflow_status="Notice Issued",
            local_doc={"notice_stage": "ISSUED_SYNTH"},
            parcel_raw=prev.parcel_raw,
            roles=("service",),
            extra_builder=lambda c: {
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "notice_commitment": c,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def serve_notice(
        self,
        record_ref: str,
        *,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.notice.served",
            workflow_status="Notice Served",
            local_doc={"service_proof": "SERVED_SYNTH"},
            parcel_raw=prev.parcel_raw,
            roles=("service",),
            extra_builder=lambda c: {
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "service_proof_commitment": c,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def record_objection(
        self,
        record_ref: str,
        *,
        objection_class: str = "BOUNDARY_DISPUTE",
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.objection.recorded",
            workflow_status="Objection Open",
            local_doc={"objection_class": objection_class},
            parcel_raw=prev.parcel_raw,
            roles=("service",),
            extra_builder=lambda _c: {
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "objection_class": objection_class,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def certify_mutation(
        self,
        record_ref: str,
        *,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.mutation.certified",
            workflow_status="Mutation Certified",
            local_doc={"order_stage": "CERTIFIED_SYNTH"},
            parcel_raw=prev.parcel_raw,
            roles=("preparer", "approver"),
            extra_builder=lambda c: {
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "order_commitment": c,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def update_ror(
        self,
        record_ref: str,
        *,
        parcel_raw: str,
        record_version: int = 1,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        uniqueness_tag = compute_uniqueness_tag(self._adapter.hmac_secret, parcel_raw)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.ror.updated",
            workflow_status="RoR Updated",
            local_doc={"parcel_raw": parcel_raw, "ror_version": record_version},
            parcel_raw=parcel_raw,
            roles=("preparer", "approver"),
            extra_builder=lambda c: {
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "ror_commitment": c,
                "uniqueness_tag": uniqueness_tag,
                "record_version": record_version,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )

    def correct_mutation(
        self,
        record_ref: str,
        *,
        record_version: int = 2,
        decision_time: datetime | None = None,
        submission_class: str = "NORMAL",
        event_id: str | None = None,
        sync_submit: bool = False,
    ) -> dict[str, Any]:
        prev = self._require_latest(record_ref)
        dec_dt = decision_time or datetime.now(UTC).replace(microsecond=0)
        return self._land_commit_step(
            record_ref=record_ref,
            event_type="gov.land.mutation.corrected",
            workflow_status="Corrected",
            local_doc={"correction_stage": "CORRECTED_SYNTH", "version": record_version},
            parcel_raw=prev.parcel_raw,
            roles=("preparer", "approver"),
            extra_builder=lambda c: {
                "case_ref": record_ref,
                "previous_event_id": prev.linked_event_id,
                "order_commitment": c,
                "record_version": record_version,
            },
            decision_time=dec_dt,
            submission_class=submission_class,
            event_id=event_id,
            sync_submit=sync_submit,
        )
