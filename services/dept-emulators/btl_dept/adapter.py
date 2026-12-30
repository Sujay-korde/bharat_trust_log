"""COMP-02 Non-Blocking Durable Outbox Adapter, Retry/DLQ Worker & DM-12 Bundler (TB-1).

Key guarantees:
- ``issue_and_enqueue(...)`` commits DM-01 + DM-02 + optional DM-03/COMP-12 in ONE
  local SQLite ``BEGIN IMMEDIATE`` transaction with ZERO HTTP calls to TB-2 (NF03).
- Retries preserve exact original ``decision_time`` and ``(source, event_id)`` (DIAG-09).
- Permanent 4xx isolate to ``Dead-Letter`` with redacted error codes without blocking peers.
- ``QUEUE_AGE_EXCEEDED`` fires past ``QUEUE_AGE_ALERT_SEC`` (30s, ADR-14).
- ``RECEIPT_TIMEOUT_60S`` fires if a signed receipt passes its 60s inclusion deadline (FS-03).
- ``assemble_proof_bundle`` verifies commitment, inclusion, and >=2/3 witnesses locally
  before exporting DM-12.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from packages.btl_contracts.events import PROHIBITED_FIELD_NAMES, parse_cloud_event_dict
from packages.btl_crypto.c2sp_witness import verify_cosignature_line, verify_witness_quorum
from packages.btl_crypto.canonical import canonicalize, decode_ed25519_public_key
from packages.btl_crypto.errors import CosignatureError, ProofBundleError
from packages.btl_crypto.merkle import verify_inclusion_proof
from packages.btl_crypto.vc_eddsa_jcs import assemble_proof_bundle, create_proof

from btl_dept.config import DeptSettings
from btl_dept.errors import DeptError
from btl_dept.store import (
    DeptRecordRow,
    DeptStore,
    InboxMessageRow,
    OutboxRow,
    connect_dept_db,
    format_utc,
    parse_utc,
    write_tx,
)

_PERMANENT_4XX: Final[frozenset[int]] = frozenset({400, 401, 403, 404, 409, 413, 422})
_RNG: Final[secrets.SystemRandom] = secrets.SystemRandom()


def _load_ed25519_priv(path: Path) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError(f"Expected Ed25519 private key at {path}.")
    return loaded


def _contains_prohibited_key(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().casefold() in PROHIBITED_FIELD_NAMES:
                return True
            if _contains_prohibited_key(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_prohibited_key(item) for item in obj)
    return False


def assert_outbound_privacy(
    envelope: dict[str, Any],
    *,
    forbidden_substrings: tuple[str | None, ...] = (),
) -> str:
    """Strictly verify zero PII/nonces/parcel_raw/contact handles leave TB-1."""
    parse_cloud_event_dict(envelope)
    if _contains_prohibited_key(envelope):
        raise DeptError("OUTBOUND_PRIVACY_VIOLATION", "Envelope contains prohibited field.", 500)
    canon_bytes = canonicalize(envelope)
    canon_text = canon_bytes.decode("utf-8")
    for needle in forbidden_substrings:
        if needle and needle in canon_text:
            raise DeptError(
                "OUTBOUND_PRIVACY_VIOLATION",
                "Outbound envelope attempted to leak confidential local data.",
                500,
            )
    return canon_text


class OutboxAdapter:
    """COMP-02 durable outbox adapter and polling worker for a single TB-1 department."""

    def __init__(
        self,
        *,
        settings: DeptSettings,
        store: DeptStore,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._transport = transport
        self._hmac_secret: bytes = settings.hmac_secret_path.read_bytes()
        self._role_keys: dict[str, Ed25519PrivateKey] = {
            role: _load_ed25519_priv(path) for role, path in settings.role_key_paths.items()
        }
        self._pinned_op_pub: Ed25519PublicKey = decode_ed25519_public_key(
            settings.pinned_operator_pubkey_b64
        )
        self._pinned_witnesses: dict[str, Ed25519PublicKey] = {
            w_name: decode_ed25519_public_key(w_pub)
            for w_name, w_pub in settings.pinned_witness_pubkeys.items()
        }

    @property
    def hmac_secret(self) -> bytes:
        """Isolated per-department HMAC-SHA256 uniqueness secret."""
        return self._hmac_secret

    def role_key(self, role: str) -> Ed25519PrivateKey:
        """Return this department's isolated Ed25519 private key for ``role``."""
        key = self._role_keys.get(role)
        if key is None:
            raise DeptError("ROLE_KEY_MISSING", f"Department missing key for role {role}.", 500)
        return key

    def issue_and_enqueue(
        self,
        *,
        record: DeptRecordRow,
        envelope: dict[str, Any],
        mock_inbox_handle: str | None = None,
        inbox_summary: str | None = None,
        queued_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically persist DM-01 + DM-02 (Pending) + optional DM-03/COMP-12.

        Idempotent on ``(source, event_id)``. Makes ZERO HTTP calls to TB-2 (NF03).
        """
        canon_text = assert_outbound_privacy(
            envelope,
            forbidden_substrings=(record.nonce_b64, record.parcel_raw, mock_inbox_handle),
        )
        canonical_hash = hashlib.sha256(canon_text.encode("utf-8")).hexdigest()
        now_iso = format_utc(queued_at or datetime.now(UTC))
        event_id = str(envelope["id"])
        source = str(envelope["source"])

        conn = connect_dept_db(self._store.db_path)
        try:
            with write_tx(conn):
                existing = conn.execute(
                    "SELECT event_id, state FROM dept_outbox WHERE source = ? AND event_id = ?;",
                    (source, event_id),
                ).fetchone()
                if existing is not None:
                    return {
                        "record_ref": record.record_ref,
                        "event_id": event_id,
                        "version": record.version,
                        "state": str(existing["state"]),
                        "idempotent": True,
                    }

                self._store.insert_record_in_tx(conn, record)
                self._store.insert_outbox_in_tx(
                    conn,
                    OutboxRow(
                        source=source,
                        event_id=event_id,
                        envelope_json=canon_text,
                        canonical_hash=canonical_hash,
                        state="Pending",
                        attempts=0,
                        next_attempt_at_utc=now_iso,
                        last_error_code=None,
                        receipt_json=None,
                        bundle_json=None,
                        first_queued_at_utc=now_iso,
                        record_ref=record.record_ref,
                    ),
                )
                active_handle = mock_inbox_handle or self._store.get_contact_handle(
                    conn, record.record_ref
                )
                if mock_inbox_handle is not None:
                    self._store.upsert_contact_in_tx(conn, record.record_ref, mock_inbox_handle)
                if active_handle is not None:
                    msg_id = hashlib.sha256(
                        f"{event_id}:queued:{active_handle}".encode()
                    ).hexdigest()[:32]
                    self._store.append_inbox_message_in_tx(
                        conn,
                        InboxMessageRow(
                            msg_id=msg_id,
                            mock_inbox_handle=active_handle,
                            record_ref=record.record_ref,
                            event_type=str(envelope["type"]),
                            summary=inbox_summary or f"Event {envelope['type']} queued locally.",
                            event_id=event_id,
                            created_at_utc=now_iso,
                        ),
                    )
        finally:
            conn.close()

        return {
            "record_ref": record.record_ref,
            "event_id": event_id,
            "version": record.version,
            "state": "Pending",
            "idempotent": False,
        }

    def issue_and_submit_sync(
        self,
        *,
        record: DeptRecordRow,
        envelope: dict[str, Any],
        mock_inbox_handle: str | None = None,
        inbox_summary: str | None = None,
        queued_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Validate outbound privacy, POST straight to TB-2, and commit Submitted on 2xx.

        When TB-2 rejects with 4xx (e.g., 409 INVALID_TRANSITION / DUPLICATE_UNIQUENESS_TAG
        or 422 BACKDATED_NORMAL_EVENT), raises ``DeptError`` carrying TB-2's exact HTTP status
        and redacted ``error_code`` without committing partial rows locally.
        """
        canon_text = assert_outbound_privacy(
            envelope,
            forbidden_substrings=(record.nonce_b64, record.parcel_raw, mock_inbox_handle),
        )
        canonical_hash = hashlib.sha256(canon_text.encode("utf-8")).hexdigest()
        now_iso = format_utc(queued_at or datetime.now(UTC))
        event_id = str(envelope["id"])
        source = str(envelope["source"])
        base_url = self._settings.btl_core_url.rstrip("/")
        url = f"{base_url}/v1/events"
        if envelope.get("type") == "gov.record.dispute.resolved":
            disp_id = envelope.get("data", {}).get("dispute_id", "")
            if isinstance(disp_id, str) and disp_id:
                url = f"{base_url}/v1/disputes/{disp_id}/resolve"

        try:
            with httpx.Client(
                timeout=httpx.Timeout(self._settings.btl_timeout_sec),
                transport=self._transport,
            ) as client:
                response = client.post(
                    url,
                    content=canon_text.encode("utf-8"),
                    headers=self._auth_headers(),
                )
        except httpx.HTTPError as exc:
            raise DeptError(
                "CORE_UNAVAILABLE",
                "Public log service is unreachable for synchronous submission.",
                503,
            ) from exc

        if response.status_code not in {200, 202}:
            err_code = f"HTTP_{response.status_code}"
            err_msg = "Public log rejected the event."
            try:
                body = response.json()
                if isinstance(body, dict):
                    raw_code = body.get("error_code") or body.get("code")
                    raw_msg = body.get("message")
                    if isinstance(raw_code, str) and raw_code.strip():
                        err_code = raw_code.strip()[:64]
                    if isinstance(raw_msg, str) and raw_msg.strip():
                        err_msg = raw_msg.strip()[:240]
            except ValueError:
                pass
            raise DeptError(err_code, err_msg, response.status_code)

        receipt_obj: dict[str, Any] | None = None
        leaf_index: int | None = None
        try:
            body = response.json()
            if isinstance(body, dict):
                if isinstance(body.get("receipt"), dict):
                    receipt_obj = body["receipt"]
                if isinstance(body.get("leaf_index"), int):
                    leaf_index = body["leaf_index"]
        except ValueError:
            receipt_obj = None

        conn = connect_dept_db(self._store.db_path)
        try:
            with write_tx(conn):
                existing = conn.execute(
                    "SELECT event_id, state FROM dept_outbox WHERE source = ? AND event_id = ?;",
                    (source, event_id),
                ).fetchone()
                if existing is None:
                    self._store.insert_record_in_tx(conn, record)
                    self._store.insert_outbox_in_tx(
                        conn,
                        OutboxRow(
                            source=source,
                            event_id=event_id,
                            envelope_json=canon_text,
                            canonical_hash=canonical_hash,
                            state="Submitted",
                            attempts=1,
                            next_attempt_at_utc=now_iso,
                            last_error_code=None,
                            receipt_json=(
                                json.dumps(receipt_obj, sort_keys=True)
                                if receipt_obj is not None
                                else None
                            ),
                            bundle_json=None,
                            first_queued_at_utc=now_iso,
                            record_ref=record.record_ref,
                        ),
                    )
                    active_handle = mock_inbox_handle or self._store.get_contact_handle(
                        conn, record.record_ref
                    )
                    if mock_inbox_handle is not None:
                        self._store.upsert_contact_in_tx(conn, record.record_ref, mock_inbox_handle)
                    if active_handle is not None:
                        msg_id = hashlib.sha256(
                            f"{event_id}:submitted:{active_handle}".encode()
                        ).hexdigest()[:32]
                        self._store.append_inbox_message_in_tx(
                            conn,
                            InboxMessageRow(
                                msg_id=msg_id,
                                mock_inbox_handle=active_handle,
                                record_ref=record.record_ref,
                                event_type=str(envelope["type"]),
                                summary=(
                                    inbox_summary
                                    or f"Event {envelope['type']} accepted by public log."
                                ),
                                event_id=event_id,
                                created_at_utc=now_iso,
                            ),
                        )
        finally:
            conn.close()

        roles_signed = [
            str(s.get("role"))
            for s in envelope.get("signatures", [])
            if isinstance(s, dict) and isinstance(s.get("role"), str)
        ]
        return {
            "record_ref": record.record_ref,
            "event_id": event_id,
            "event_type": str(envelope["type"]),
            "workflow_status": record.workflow_status,
            "version": record.version,
            "state": "Submitted",
            "http_status": response.status_code,
            "leaf_index": leaf_index,
            "roles_signed": roles_signed,
            "receipt": receipt_obj,
            "idempotent": False,
        }

    def _compute_backoff_sec(self, attempts: int, retry_after_header: str | None = None) -> float:
        base = min(
            self._settings.backoff_cap_sec,
            self._settings.backoff_base_sec * (2.0 ** max(0, attempts - 1)),
        )
        jitter = _RNG.uniform(0.0, 0.25 * base)
        delay = base + jitter
        if retry_after_header:
            try:
                parsed = float(retry_after_header)
                if parsed > delay:
                    delay = min(parsed, self._settings.backoff_cap_sec)
            except ValueError:
                pass
        return delay

    def _auth_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._settings.btl_bearer_token}",
            "Content-Type": "application/json",
        }

    def _submit_one(
        self,
        client: httpx.Client,
        item: OutboxRow,
        now_dt: datetime,
    ) -> str:
        # Check queue age alert BEFORE retry backoff skips it (ADR-14)
        first_queued_dt = parse_utc(item.first_queued_at_utc)
        if (now_dt - first_queued_dt).total_seconds() > self._settings.queue_age_alert_sec:
            self._store.emit_alert_dedup(item.event_id, "QUEUE_AGE_EXCEEDED")

        if parse_utc(item.next_attempt_at_utc) > now_dt:
            return "deferred"

        base_url = self._settings.btl_core_url.rstrip("/")
        url = f"{base_url}/v1/events"
        try:
            env_obj = json.loads(item.envelope_json)
            if env_obj.get("type") == "gov.record.dispute.resolved":
                disp_id = env_obj.get("data", {}).get("dispute_id", "")
                if isinstance(disp_id, str) and disp_id:
                    url = f"{base_url}/v1/disputes/{disp_id}/resolve"
        except ValueError:
            pass
        attempts = item.attempts + 1
        try:
            response = client.post(
                url,
                content=item.envelope_json.encode("utf-8"),
                headers=self._auth_headers(),
            )
        except httpx.HTTPError:
            delay = self._compute_backoff_sec(attempts)
            self._store.update_outbox_state(
                source=item.source,
                event_id=item.event_id,
                state="Retrying",
                attempts=attempts,
                next_attempt_at_utc=format_utc(now_dt + timedelta(seconds=delay)),
                last_error_code="NETWORK_UNAVAILABLE",
            )
            return "retrying"

        if response.status_code in {200, 202}:
            try:
                body = response.json()
                receipt = body.get("receipt")
            except ValueError:
                receipt = None
            if not isinstance(receipt, dict):
                delay = self._compute_backoff_sec(attempts)
                self._store.update_outbox_state(
                    source=item.source,
                    event_id=item.event_id,
                    state="Retrying",
                    attempts=attempts,
                    next_attempt_at_utc=format_utc(now_dt + timedelta(seconds=delay)),
                    last_error_code="MALFORMED_RECEIPT",
                )
                return "retrying"
            self._store.update_outbox_state(
                source=item.source,
                event_id=item.event_id,
                state="Submitted",
                attempts=attempts,
                next_attempt_at_utc=format_utc(now_dt),
                last_error_code=None,
                receipt_json=json.dumps(receipt, sort_keys=True),
            )
            return "submitted"

        if response.status_code in _PERMANENT_4XX:
            try:
                err_code = str(response.json().get("error_code", f"HTTP_{response.status_code}"))
            except ValueError:
                err_code = f"HTTP_{response.status_code}"
            self._store.update_outbox_state(
                source=item.source,
                event_id=item.event_id,
                state="Dead-Letter",
                attempts=attempts,
                next_attempt_at_utc=format_utc(now_dt),
                last_error_code=err_code[:64],
            )
            self._store.emit_alert_dedup(item.event_id, "DEAD_LETTER_ISOLATED")
            return "dead_letter"

        # 429 or 5xx -> retry with exponential backoff + jitter (never drop row!)
        delay = self._compute_backoff_sec(attempts, response.headers.get("retry-after"))
        self._store.update_outbox_state(
            source=item.source,
            event_id=item.event_id,
            state="Retrying",
            attempts=attempts,
            next_attempt_at_utc=format_utc(now_dt + timedelta(seconds=delay)),
            last_error_code=f"HTTP_{response.status_code}",
        )
        return "retrying"

    def _poll_proof_one(
        self,
        client: httpx.Client,
        item: OutboxRow,
        now_dt: datetime,
    ) -> str:
        url = f"{self._settings.btl_core_url.rstrip('/')}/v1/proofs/{item.event_id}"
        try:
            response = client.get(url)
        except httpx.HTTPError:
            return "pending_proof"

        if response.status_code == 202:
            if item.receipt_json:
                try:
                    receipt = json.loads(item.receipt_json)
                    deadline_dt = parse_utc(str(receipt["inclusion_deadline_utc"]))
                    if now_dt > deadline_dt:
                        self._store.emit_alert_dedup(item.event_id, "RECEIPT_TIMEOUT_60S")
                except (ValueError, KeyError):
                    pass
            return "pending_proof"

        if response.status_code != 200:
            return "pending_proof"

        try:
            proof_resp = response.json()
            cp = proof_resp["checkpoint"]
            event_obj = proof_resp["canonical_event"]
            leaf_index = int(proof_resp["leaf_index"])
            proof_b64_list = list(proof_resp["inclusion_proof"])
            inclusion_proof = [
                base64.b64decode(h.encode("ascii"), validate=True) for h in proof_b64_list
            ]
            root_bytes = base64.b64decode(str(cp["root_hash_b64"]).encode("ascii"), validate=True)
            cp_text = str(cp["checkpoint_text"])
            cp_lines = cp_text.rstrip("\n").split("\n")
            origin = cp_lines[0]
            ext_lines = tuple(cp_lines[3:])
            tree_size = int(cp["tree_size"])
            ts_unix = int(cp["timestamp_unix"])
            cosigs = list(cp["cosignatures"])
        except (ValueError, KeyError, TypeError, IndexError):
            return "pending_proof"

        # 1. Verify TB-2 operator signature against pinned TB-2 public key
        try:
            verify_cosignature_line(
                line=str(cp["operator_sig_line"]),
                expected_witness_name=self._settings.pinned_operator_key_id,
                pinned_pubkey=self._pinned_op_pub,
                posix_sec=ts_unix,
                origin=origin,
                tree_size=tree_size,
                root_hash=root_bytes,
                extension_lines=ext_lines,
            )
        except (CosignatureError, KeyError):
            return "pending_proof"

        # 2. Load local DM-01 record (with nonce N) and assemble DM-12 bundle via E1.
        # Events WITH a *_commitment field go through assemble_proof_bundle (checks BTL:v1
        # commitment + inclusion + >=2/3 witnesses). Commitment-less lineage events
        # (revoked, reinstated, assigned, transferred, objection, appeal_received,
        # mutation_initiated, dispute_resolved) strictly verify inclusion + >=2/3 witnesses
        # and operator sig, then sign an inclusion-only BtlProofBundle.
        rec = self._find_record_for_event(item.event_id, item.record_ref)
        if rec is None:
            return "pending_proof"
        bundle_signer_role = (
            "service" if "service" in self._role_keys else next(iter(self._role_keys))
        )
        bundle_signer_key = self._role_keys[bundle_signer_role]
        bundle_key_id = f"{self._settings.org_id}:{bundle_signer_role}:v1"
        data_obj = event_obj.get("data") if isinstance(event_obj, dict) else None
        has_commitment = isinstance(data_obj, dict) and any(
            k.endswith("_commitment") and isinstance(v, str) for k, v in data_obj.items()
        )

        if has_commitment:
            nonce_bytes = base64.b64decode(rec.nonce_b64.encode("ascii"), validate=True)
            record_doc = json.loads(rec.payload_json)
            try:
                bundle = assemble_proof_bundle(
                    origin=origin,
                    event=event_obj,
                    nonce=nonce_bytes,
                    record_doc=record_doc,
                    leaf_index=leaf_index,
                    tree_size=tree_size,
                    root_hash=root_bytes,
                    inclusion_proof=inclusion_proof,
                    checkpoint_ts=ts_unix,
                    witness_cosigs=cosigs,
                    pinned_witnesses=self._pinned_witnesses,
                    operator_signing_key=bundle_signer_key,
                    operator_key_id=bundle_key_id,
                    created_utc=format_utc(now_dt),
                    extension_lines=(),
                    holder_pubkey_b64=rec.holder_pubkey_b64,
                    min_witness_quorum=2,
                )
            except ProofBundleError:
                return "pending_proof"
        else:
            leaf_bytes = canonicalize(event_obj)
            if not verify_inclusion_proof(
                leaf_bytes, leaf_index, tree_size, inclusion_proof, root_bytes
            ):
                return "pending_proof"
            try:
                verified_witnesses = verify_witness_quorum(
                    cosigs,
                    self._pinned_witnesses,
                    origin,
                    tree_size,
                    root_bytes,
                    (),
                    expected_body_time=ts_unix,
                    min_quorum=2,
                )
            except CosignatureError:
                return "pending_proof"
            bundle_doc: dict[str, Any] = {
                "@context": [
                    "https://www.w3.org/ns/credentials/v2",
                    "https://btl.demo/contexts/v1",
                ],
                "id": f"urn:btl:bundle:{event_obj['id']}",
                "type": ["VerifiableCredential", "BtlProofBundle"],
                "issuer": f"urn:btl:operator:{bundle_key_id}",
                "bundle_version": "1.0",
                "proof_kind": "event_inclusion_only",
                "coverage_start_date": event_obj["data"]["coverage_start_date"],
                "submission_class": event_obj["data"]["submission_class"],
                "event": event_obj,
                "leaf_index": leaf_index,
                "inclusion_proof_b64": [
                    base64.b64encode(h).decode("ascii") for h in inclusion_proof
                ],
                "checkpoint": {
                    "origin": origin,
                    "tree_size": tree_size,
                    "root_hash_b64": base64.b64encode(root_bytes).decode("ascii"),
                    "timestamp": ts_unix,
                    "extension_lines": [],
                    "witness_cosignatures": list(cosigs),
                    "verified_witness_count": len(verified_witnesses),
                },
            }
            bundle = create_proof(
                bundle_doc,
                {
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "verificationMethod": f"urn:btl:operator:{bundle_key_id}#{bundle_key_id}",
                    "proofPurpose": "assertionMethod",
                    "created": format_utc(now_dt),
                },
                bundle_signer_key,
            )

        self._store.update_outbox_state(
            source=item.source,
            event_id=item.event_id,
            state="Included",
            attempts=item.attempts,
            next_attempt_at_utc=format_utc(now_dt),
            last_error_code=None,
            bundle_json=json.dumps(bundle, sort_keys=True),
        )
        return "included"

    def _find_record_for_event(self, event_id: str, record_ref: str | None) -> DeptRecordRow | None:
        conn = connect_dept_db(self._store.db_path)
        try:
            row = conn.execute(
                "SELECT * FROM dept_records WHERE org_id = ? AND linked_event_id = ? LIMIT 1;",
                (self._settings.org_id, event_id),
            ).fetchone()
            if row is None and record_ref is not None:
                row = conn.execute(
                    """
                    SELECT * FROM dept_records
                    WHERE org_id = ? AND record_ref = ?
                    ORDER BY version DESC LIMIT 1;
                    """,
                    (self._settings.org_id, record_ref),
                ).fetchone()
            if row is None:
                return None
            from btl_dept.store import _row_to_dept_record

            return _row_to_dept_record(row)
        finally:
            conn.close()

    def poll_once(self, *, now_utc: datetime | None = None) -> dict[str, int]:
        """Run one deterministic pass over Pending/Retrying and Submitted outbox items."""
        now_dt = (now_utc or datetime.now(UTC)).astimezone(UTC)
        stats = {
            "submitted": 0,
            "retrying": 0,
            "dead_letter": 0,
            "deferred": 0,
            "included": 0,
            "pending_proof": 0,
        }
        timeout = httpx.Timeout(self._settings.btl_timeout_sec)
        with httpx.Client(timeout=timeout, transport=self._transport) as client:
            for item in self._store.list_outbox_by_states(("Pending", "Retrying")):
                outcome = self._submit_one(client, item, now_dt)
                stats[outcome] = stats.get(outcome, 0) + 1
            for item in self._store.list_outbox_by_states(("Submitted",)):
                outcome = self._poll_proof_one(client, item, now_dt)
                stats[outcome] = stats.get(outcome, 0) + 1
        return stats

    def reconcile_status(self) -> dict[str, Any]:
        """Merge local DM-02 counts with TB-2 IF-EXT-08 submission-status."""
        counts = self._store.count_outbox_by_state()
        now_dt = datetime.now(UTC)
        pending_items = self._store.list_outbox_by_states(("Pending", "Retrying"))
        oldest_age = 0.0
        for item in pending_items:
            age = (now_dt - parse_utc(item.first_queued_at_utc)).total_seconds()
            if age > oldest_age:
                oldest_age = age

        remote: dict[str, Any] | None = None
        url = (
            f"{self._settings.btl_core_url.rstrip('/')}"
            f"/v1/organizations/{self._settings.org_id}/submission-status"
        )
        try:
            with httpx.Client(
                timeout=httpx.Timeout(self._settings.btl_timeout_sec),
                transport=self._transport,
            ) as client:
                resp = client.get(url, headers=self._auth_headers())
                if resp.status_code == 200:
                    remote = resp.json()
        except httpx.HTTPError:
            remote = None

        return {
            "org_id": self._settings.org_id,
            "local": {
                "pending": counts["Pending"],
                "retrying": counts["Retrying"],
                "submitted": counts["Submitted"],
                "included": counts["Included"],
                "dead_letter": counts["Dead-Letter"],
                "oldest_queue_age_sec": round(oldest_age, 2),
            },
            "remote": remote,
        }
