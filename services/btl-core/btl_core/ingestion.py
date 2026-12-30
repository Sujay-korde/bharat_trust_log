"""COMP-03 Ingestion Gate, Key Lifecycle, and Dispute Domain Services.

Executes the strict 10-step ``POST /v1/events`` validation pipeline inside
``BEGIN IMMEDIATE`` transactions (zero leaves appended on ANY error).
Never leaks tokens, nonces N, private keys, or attacker payloads in errors or
audit logs (NF05).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from packages.btl_contracts.errors import ContractError, ProhibitedFieldError, SignerPolicyError
from packages.btl_contracts.errors import PayloadTooLargeError as ContractPayloadTooLargeError
from packages.btl_contracts.errors import SchemaValidationError as ContractSchemaValidationError
from packages.btl_contracts.events import (
    IssuerKeyRegisteredData,
    IssuerKeyRevokedData,
    IssuerKeyRotatedData,
    RecordDisputeRaisedData,
    RecordDisputeResolvedData,
    parse_cloud_event_dict,
)
from packages.btl_contracts.safe_json import parse_safe_json_object
from packages.btl_contracts.signer_policy import validate_signer_policy
from packages.btl_crypto.c2sp_witness import sign_inclusion_receipt
from packages.btl_crypto.canonical import (
    canonicalize,
    decode_ed25519_public_key,
    public_key_raw_bytes,
    verify_envelope_signatures,
)
from packages.btl_crypto.errors import (
    CanonicalizationError,
    CryptoError,
    SignatureVerificationError,
)

from btl_core.config import BtlCoreSettings
from btl_core.db import write_tx
from btl_core.errors import (
    BackdatedNormalEventError,
    BtlCoreError,
    CompromiseWindowInvalidError,
    ConflictError,
    DuplicateUniquenessTagError,
    ForbiddenError,
    IdempotencyConflictError,
    InvalidFutureTimestampError,
    InvalidJsonError,
    InvalidSignaturesError,
    KeyRevokedError,
    NotFoundError,
    PayloadTooLargeError,
    SchemaValidationError,
    UnauthorizedError,
    ValidationError,
)
from btl_core.lifecycle import (
    DISPUTE_TYPES,
    KEY_LIFECYCLE_TYPES,
    apply_domain_event,
    parse_utc_timestamp,
)
from btl_core.log_engine import LogEngine
from btl_core.models import IdempotencyRecord, MerkleLeafRecord, OrganizationRecord
from btl_core.registry import TrustRegistry
from btl_core.repositories.sqlite import (
    SqliteAuditRepo,
    SqliteCheckpointRepo,
    SqliteIdempotencyRepo,
    SqliteKeyRepo,
    SqliteLineageRepo,
    SqliteLogRepo,
    SqliteOrgRepo,
    SqliteTokenRepo,
)

HolderKeyBindingResolver = Callable[[str], str | None]
ClockFn = Callable[[], datetime]


@dataclass(frozen=True, slots=True)
class IngestionResult:
    """Domain result returned by ingestion, key-lifecycle, and dispute handlers."""

    http_status: int
    body: dict[str, Any]
    leaf: MerkleLeafRecord | None
    receipt: dict[str, str] | None
    replayed: bool = False


def _default_clock() -> datetime:
    return datetime.now(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _translate_contract_error(exc: ContractError) -> BtlCoreError:
    if isinstance(exc, ContractPayloadTooLargeError):
        return PayloadTooLargeError()
    if isinstance(exc, SignerPolicyError):
        return InvalidSignaturesError(exc.message)
    if isinstance(exc, (ProhibitedFieldError, ContractSchemaValidationError)):
        return SchemaValidationError(exc.message)
    return InvalidJsonError(code=exc.code, message=exc.message)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _TxContext:
    """Per-call SQLite repository bundle bound to the active connection."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.org_repo = SqliteOrgRepo(conn)
        self.token_repo = SqliteTokenRepo(conn)
        self.key_repo = SqliteKeyRepo(conn)
        self.log_repo = SqliteLogRepo(conn)
        self.idem_repo = SqliteIdempotencyRepo(conn)
        self.lineage_repo = SqliteLineageRepo(conn)
        self.cp_repo = SqliteCheckpointRepo(conn)
        self.audit_repo = SqliteAuditRepo(conn)
        self.registry = TrustRegistry(
            org_repo=self.org_repo,
            token_repo=self.token_repo,
            key_repo=self.key_repo,
            audit_repo=self.audit_repo,
        )


class IngestionService:
    """COMP-03 domain service for events, key lifecycle, and dispute workflows."""

    def __init__(
        self,
        *,
        settings: BtlCoreSettings,
        log_engine: LogEngine,
        operator_private_key: Ed25519PrivateKey,
        default_conn: sqlite3.Connection | None = None,
        clock: ClockFn | None = None,
        holder_key_resolver: HolderKeyBindingResolver | None = None,
        onboarding_org_id: str = "btl-onboarding-auth",
    ) -> None:
        self._settings = settings
        self._log_engine = log_engine
        self._operator_priv = operator_private_key
        self._default_conn = default_conn
        self._clock = clock or _default_clock
        self._holder_key_resolver = holder_key_resolver
        self._onboarding_org_id = onboarding_org_id

    def _resolve_conn(self, conn: sqlite3.Connection | None) -> sqlite3.Connection:
        target = conn if conn is not None else self._default_conn
        if target is None:
            raise RuntimeError("A SQLite connection must be supplied to IngestionService.")
        return target

    @contextmanager
    def _guarded_write_tx(self, conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """Run ``BEGIN IMMEDIATE`` and resync in-memory Merkle tree if rolled back."""
        prev_size = self._log_engine.tree_size
        try:
            with write_tx(conn):
                yield conn
        except BaseException:
            if self._log_engine.tree_size != prev_size:
                self._log_engine.sync_from_db(conn)
            raise

    def _parse_raw_object(self, raw_bytes: bytes | bytearray | memoryview) -> dict[str, Any]:
        if len(raw_bytes) > self._settings.max_payload_bytes:
            raise PayloadTooLargeError()
        try:
            return parse_safe_json_object(raw_bytes)
        except ContractError as exc:
            raise _translate_contract_error(exc) from exc

    def _authenticate_org_and_source(
        self,
        ctx: _TxContext,
        bearer_token: str,
        raw_obj: dict[str, Any],
        *,
        require_source_match: bool = True,
    ) -> OrganizationRecord:
        token_rec = ctx.registry.authenticate_token(bearer_token)
        org = ctx.org_repo.get_by_id(token_rec.org_id)
        if org is None or org.status != "Active":
            raise ForbiddenError(
                code="ORG_NOT_ACTIVE",
                message="Organization is not active for submissions.",
            )
        if require_source_match:
            raw_source = raw_obj.get("source")
            if not isinstance(raw_source, str) or raw_source != org.source_uri:
                raise ForbiddenError(
                    code="SOURCE_MISMATCH",
                    message="Event source URI does not match authenticated organization.",
                )
        return org

    def _check_timestamps(self, decision_time_str: str, submission_class: str) -> datetime:
        accepted_at = self._clock().astimezone(UTC)
        decision_dt = parse_utc_timestamp(decision_time_str)
        if decision_dt > accepted_at + timedelta(seconds=self._settings.witness_clock_skew_sec):
            raise InvalidFutureTimestampError()
        if submission_class == "NORMAL" and (accepted_at - decision_dt) > timedelta(
            hours=self._settings.backdating_window_hours
        ):
            raise BackdatedNormalEventError()
        return accepted_at

    def _make_receipt(
        self,
        event_id: str,
        canonical_hash: str,
        accepted_at: datetime,
    ) -> dict[str, str]:
        return sign_inclusion_receipt(
            log_id=self._settings.log_id,
            event_id=event_id,
            event_hash_sha256=canonical_hash,
            accepted_at_utc=_format_utc(accepted_at),
            operator_key_id=self._settings.operator_key_id,
            operator_private_key=self._operator_priv,
            inclusion_deadline_sec=self._settings.inclusion_deadline_sec,
        )

    def _next_leaf_index(self, ctx: _TxContext) -> int:
        db_max = ctx.log_repo.max_index()
        return 0 if db_max is None else db_max + 1

    def _verify_audit_and_raise(
        self,
        conn: sqlite3.Connection,
        *,
        request_id: str,
        route: str,
        error: BtlCoreError,
        org_id: str | None = None,
        event_type: str | None = None,
        reason: str | None = None,
    ) -> None:
        """Persist a redacted security audit entry in its own transaction, then raise."""
        ctx = _TxContext(conn)
        with write_tx(conn):
            ctx.registry.record_audit_event(
                request_id=request_id,
                http_status=error.http_status,
                error_code=error.code,
                route=route,
                org_id=org_id,
                event_type=event_type,
                reason=reason or error.message,
            )
        raise error

    def _canonical_bytes_and_hash(self, raw_obj: dict[str, Any]) -> tuple[bytes, str]:
        try:
            canon = canonicalize(raw_obj)
        except CanonicalizationError as exc:
            raise InvalidJsonError(code=exc.code, message=exc.message) from exc
        return canon, _sha256_hex(canon)

    def submit_event(
        self,
        raw_bytes: bytes | bytearray | memoryview,
        bearer_token: str,
        request_id: str,
        *,
        conn: sqlite3.Connection | None = None,
        drop_append_for_test: bool = False,
    ) -> IngestionResult:
        """Execute strict 10-step ``POST /v1/events`` pipeline inside ``BEGIN IMMEDIATE``."""
        if drop_append_for_test and not self._settings.test_faults_enabled:
            raise RuntimeError("drop_append_for_test requires BTL_TEST_FAULTS=1.")

        active_conn = self._resolve_conn(conn)

        # Step 1 & 2: Size cap (413) and hostile-input safe JSON parse (400)
        raw_obj = self._parse_raw_object(raw_bytes)
        pending_audit: tuple[BtlCoreError, str | None, str | None, str] | None = None

        with self._guarded_write_tx(active_conn):
            ctx = _TxContext(active_conn)

            # Step 3: Auth & active org & source URI BEFORE idempotency (prevents probing!)
            org = self._authenticate_org_and_source(ctx, bearer_token, raw_obj)

            # Step 4: Idempotency check (RFC 8785 canonical hash)
            canon_bytes, canonical_hash = self._canonical_bytes_and_hash(raw_obj)
            raw_event_id = raw_obj.get("id")
            if isinstance(raw_event_id, str) and raw_event_id:
                existing = ctx.idem_repo.get(org.source_uri, raw_event_id)
                if existing is not None:
                    if existing.canonical_hash == canonical_hash:
                        receipt = json.loads(existing.receipt_json)
                        existing_leaf = (
                            ctx.log_repo.get_by_index(existing.leaf_index)
                            if existing.leaf_index is not None
                            else None
                        )
                        return IngestionResult(
                            http_status=200,
                            body={"status": "replayed", "receipt": receipt},
                            leaf=existing_leaf,
                            receipt=receipt,
                            replayed=True,
                        )
                    pending_audit = (
                        IdempotencyConflictError(),
                        org.org_id,
                        str(raw_obj.get("type")) if isinstance(raw_obj.get("type"), str) else None,
                        "Idempotency key reused with mismatched canonical hash.",
                    )

            if pending_audit is None:
                # Step 5: Strict E0 Pydantic v2 extra="forbid" allowlist validation
                try:
                    envelope = parse_cloud_event_dict(raw_obj)
                except ContractError as exc:
                    raise _translate_contract_error(exc) from exc

                # Step 6: Block key-lifecycle/dispute on /v1/events & check org allowlist
                if envelope.type in KEY_LIFECYCLE_TYPES or envelope.type in DISPUTE_TYPES:
                    raise ForbiddenError(
                        code="WRONG_ENDPOINT_EVENT_TYPE",
                        message="Event type must be submitted via its dedicated endpoint.",
                    )
                if envelope.data.issuer_id != org.org_id:
                    raise ForbiddenError(
                        code="ISSUER_ID_MISMATCH",
                        message="Event issuer_id must match authenticated organization.",
                    )
                allowed_types = set(json.loads(org.allowed_event_types_json))
                if envelope.type not in allowed_types:
                    raise ForbiddenError(
                        code="EVENT_TYPE_NOT_ALLOWED",
                        message="Organization is not permitted to emit this event type.",
                    )

                # Step 7: Signer policy + log-position key check + Ed25519 verification
                try:
                    validate_signer_policy(envelope.type, envelope.signatures)
                except SignerPolicyError as exc:
                    raise InvalidSignaturesError(exc.message) from exc

                next_index = self._next_leaf_index(ctx)
                key_map: dict[str, Ed25519PublicKey] = {}
                for sig in envelope.signatures:
                    check = ctx.registry.is_key_valid_at_index(
                        org.org_id, sig.key_id, sig.role, next_index
                    )
                    if not check.valid or check.key is None:
                        raise KeyRevokedError(
                            code="KEY_REVOKED",
                            message="Signing key is unknown, inactive, retired, or revoked.",
                        )
                    key_map[sig.key_id] = decode_ed25519_public_key(check.key.public_key_b64)

                try:
                    verify_envelope_signatures(raw_obj, lambda kid: key_map.get(kid))
                except SignerPolicyError as exc:
                    raise InvalidSignaturesError(exc.message) from exc
                except (SignatureVerificationError, CryptoError) as exc:
                    raise InvalidSignaturesError(exc.message) from exc

                # Step 8: 3-timestamp rule (+300s future skew & 24h NORMAL backdating window)
                accepted_at = self._check_timestamps(
                    envelope.data.decision_time, envelope.data.submission_class
                )
                # Step 9: Lifecycle transition & active uniqueness_tag validation
                if drop_append_for_test:
                    receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
                    ctx.idem_repo.insert(
                        IdempotencyRecord(
                            source=envelope.source,
                            event_id=envelope.id,
                            canonical_hash=canonical_hash,
                            receipt_json=json.dumps(receipt, sort_keys=True),
                            leaf_index=None,
                            inclusion_status="pending",
                        )
                    )
                    return IngestionResult(
                        http_status=202,
                        body={"status": "accepted", "receipt": receipt},
                        leaf=None,
                        receipt=receipt,
                    )

                try:
                    apply_domain_event(
                        envelope,
                        org=org,
                        lineage_repo=ctx.lineage_repo,
                        log_repo=ctx.log_repo,
                        now_utc=accepted_at,
                    )
                except sqlite3.IntegrityError as exc:
                    raise DuplicateUniquenessTagError() from exc

                # Step 10: Sign Inclusion Receipt (+60s) & atomically commit DM-06/DM-07/DM-08
                receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
                leaf = self._log_engine.append_leaf_in_tx(
                    active_conn,
                    event_id=envelope.id,
                    source=envelope.source,
                    event_type=envelope.type,
                    subject=envelope.subject,
                    canonical_hash=canonical_hash,
                    envelope_bytes=canon_bytes,
                    submission_class=envelope.data.submission_class,
                    decision_time=envelope.data.decision_time,
                    submission_time=envelope.data.submission_time,
                    accepted_at=_format_utc(accepted_at),
                    log_repo=ctx.log_repo,
                    checkpoint_repo=ctx.cp_repo,
                )
                ctx.idem_repo.insert(
                    IdempotencyRecord(
                        source=envelope.source,
                        event_id=envelope.id,
                        canonical_hash=canonical_hash,
                        receipt_json=json.dumps(receipt, sort_keys=True),
                        leaf_index=leaf.leaf_index,
                        inclusion_status="included",
                    )
                )
                return IngestionResult(
                    http_status=202,
                    body={"status": "accepted", "receipt": receipt, "leaf_index": leaf.leaf_index},
                    leaf=leaf,
                    receipt=receipt,
                )

        if pending_audit is None:
            raise RuntimeError("Unexpected ingestion state without pending audit record.")
        err, a_org, a_type, a_reason = pending_audit
        self._verify_audit_and_raise(
            active_conn,
            request_id=request_id,
            route="/v1/events",
            error=err,
            org_id=a_org,
            event_type=a_type,
            reason=a_reason,
        )
        raise err

    def register_key(
        self,
        org_id: str,
        raw_bytes: bytes | bytearray | memoryview,
        bearer_token: str,
        request_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> IngestionResult:
        """Handle ``gov.issuer.key.registered`` (Active org + key_admin + onboarding_auth)."""
        active_conn = self._resolve_conn(conn)
        raw_obj = self._parse_raw_object(raw_bytes)

        with self._guarded_write_tx(active_conn):
            ctx = _TxContext(active_conn)
            org = self._authenticate_org_and_source(ctx, bearer_token, raw_obj)
            if org.org_id != org_id:
                raise ForbiddenError("ORG_SCOPE_MISMATCH", "Token does not match target org.")

            canon_bytes, canonical_hash = self._canonical_bytes_and_hash(raw_obj)
            try:
                envelope = parse_cloud_event_dict(raw_obj)
            except ContractError as exc:
                raise _translate_contract_error(exc) from exc

            if not isinstance(envelope.data, IssuerKeyRegisteredData):
                raise SchemaValidationError("Expected gov.issuer.key.registered payload.")
            if envelope.data.target_org_id != org_id:
                raise ForbiddenError("ORG_SCOPE_MISMATCH", "target_org_id must match route org.")

            next_index = self._next_leaf_index(ctx)
            key_map: dict[str, Ed25519PublicKey] = {}
            for sig in envelope.signatures:
                lookup_org = org_id if sig.role == "key_admin" else self._onboarding_org_id
                check = ctx.registry.is_key_valid_at_index(
                    lookup_org, sig.key_id, sig.role, next_index
                )
                if not check.valid or check.key is None:
                    raise KeyRevokedError()
                key_map[sig.key_id] = decode_ed25519_public_key(check.key.public_key_b64)

            try:
                verify_envelope_signatures(raw_obj, lambda kid: key_map.get(kid))
            except (SignerPolicyError, SignatureVerificationError, CryptoError) as exc:
                raise InvalidSignaturesError(exc.message) from exc

            accepted_at = self._check_timestamps(
                envelope.data.decision_time, envelope.data.submission_class
            )
            ctx.registry.apply_key_event(
                event_type=envelope.type,
                org_id=org_id,
                key_id=envelope.data.key_id,
                log_index=next_index,
                public_key_b64=envelope.data.public_key_b64,
                role=envelope.data.role_enum,
            )
            leaf = self._log_engine.append_leaf_in_tx(
                active_conn,
                event_id=envelope.id,
                source=envelope.source,
                event_type=envelope.type,
                subject=envelope.subject,
                canonical_hash=canonical_hash,
                envelope_bytes=canon_bytes,
                submission_class=envelope.data.submission_class,
                decision_time=envelope.data.decision_time,
                submission_time=envelope.data.submission_time,
                accepted_at=_format_utc(accepted_at),
                log_repo=ctx.log_repo,
                checkpoint_repo=ctx.cp_repo,
            )
            receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
            ctx.idem_repo.insert(
                IdempotencyRecord(
                    source=envelope.source,
                    event_id=envelope.id,
                    canonical_hash=canonical_hash,
                    receipt_json=json.dumps(receipt, sort_keys=True),
                    leaf_index=leaf.leaf_index,
                    inclusion_status="included",
                )
            )
            return IngestionResult(
                http_status=202,
                body={"status": "accepted", "receipt": receipt, "leaf_index": leaf.leaf_index},
                leaf=leaf,
                receipt=receipt,
            )

    def rotate_key(
        self,
        org_id: str,
        raw_bytes: bytes | bytearray | memoryview,
        bearer_token: str,
        request_id: str,
        *,
        expected_old_key_id: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> IngestionResult:
        """Handle ``gov.issuer.key.rotated`` (old_admin + new_key_pop PoP)."""
        del request_id
        active_conn = self._resolve_conn(conn)
        raw_obj = self._parse_raw_object(raw_bytes)
        appended = False

        try:
            with self._guarded_write_tx(active_conn):
                ctx = _TxContext(active_conn)
                org = self._authenticate_org_and_source(ctx, bearer_token, raw_obj)
                if org.org_id != org_id:
                    raise ForbiddenError("ORG_SCOPE_MISMATCH", "Token does not match target org.")

                canon_bytes, canonical_hash = self._canonical_bytes_and_hash(raw_obj)
                try:
                    envelope = parse_cloud_event_dict(raw_obj)
                except ContractError as exc:
                    raise _translate_contract_error(exc) from exc

                if not isinstance(envelope.data, IssuerKeyRotatedData):
                    raise SchemaValidationError("Expected gov.issuer.key.rotated payload.")
                if envelope.data.target_org_id != org_id:
                    raise ForbiddenError(
                        "ORG_SCOPE_MISMATCH", "target_org_id must match route org."
                    )
                if (
                    expected_old_key_id is not None
                    and envelope.data.old_key_id != expected_old_key_id
                ):
                    raise ForbiddenError(
                        "KEY_SCOPE_MISMATCH", "old_key_id must match route key_id."
                    )

                next_index = self._next_leaf_index(ctx)
                key_map: dict[str, Ed25519PublicKey] = {}
                for sig in envelope.signatures:
                    if sig.role == "old_admin":
                        check = ctx.registry.is_key_valid_at_index(
                            org_id, sig.key_id, "key_admin", next_index
                        )
                        if not check.valid or check.key is None:
                            raise KeyRevokedError()
                        key_map[sig.key_id] = decode_ed25519_public_key(check.key.public_key_b64)
                    elif sig.role == "new_key_pop":
                        if sig.key_id != envelope.data.new_key_id:
                            raise InvalidSignaturesError(
                                "new_key_pop signature key_id must match new_key_id."
                            )
                        key_map[sig.key_id] = decode_ed25519_public_key(
                            envelope.data.new_public_key_b64
                        )

                try:
                    verify_envelope_signatures(raw_obj, lambda kid: key_map.get(kid))
                except (SignerPolicyError, SignatureVerificationError, CryptoError) as exc:
                    raise InvalidSignaturesError(exc.message) from exc

                accepted_at = self._check_timestamps(
                    envelope.data.decision_time, envelope.data.submission_class
                )
                ctx.registry.apply_key_event(
                    event_type=envelope.type,
                    org_id=org_id,
                    key_id=envelope.data.old_key_id,
                    log_index=next_index,
                    new_key_id=envelope.data.new_key_id,
                    new_public_key_b64=envelope.data.new_public_key_b64,
                    cutover_mode=envelope.data.cutover_mode,
                )
                leaf = self._log_engine.append_leaf_in_tx(
                    active_conn,
                    event_id=envelope.id,
                    source=envelope.source,
                    event_type=envelope.type,
                    subject=envelope.subject,
                    canonical_hash=canonical_hash,
                    envelope_bytes=canon_bytes,
                    submission_class=envelope.data.submission_class,
                    decision_time=envelope.data.decision_time,
                    submission_time=envelope.data.submission_time,
                    accepted_at=_format_utc(accepted_at),
                    log_repo=ctx.log_repo,
                    checkpoint_repo=ctx.cp_repo,
                )
                appended = True
                receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
                ctx.idem_repo.insert(
                    IdempotencyRecord(
                        source=envelope.source,
                        event_id=envelope.id,
                        canonical_hash=canonical_hash,
                        receipt_json=json.dumps(receipt, sort_keys=True),
                        leaf_index=leaf.leaf_index,
                        inclusion_status="included",
                    )
                )
                return IngestionResult(
                    http_status=202,
                    body={"status": "accepted", "receipt": receipt, "leaf_index": leaf.leaf_index},
                    leaf=leaf,
                    receipt=receipt,
                )
        except BaseException:
            if appended:
                self._log_engine.sync_from_db(active_conn)
            raise

    def revoke_key(
        self,
        org_id: str,
        key_id: str,
        raw_bytes: bytes | bytearray | memoryview,
        bearer_token: str,
        request_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> IngestionResult:
        """Handle ``gov.issuer.key.revoked`` (1 key per ADR-04 + mandatory audit log)."""
        active_conn = self._resolve_conn(conn)
        raw_obj = self._parse_raw_object(raw_bytes)

        with self._guarded_write_tx(active_conn):
            ctx = _TxContext(active_conn)
            org = self._authenticate_org_and_source(ctx, bearer_token, raw_obj)
            if org.org_id != org_id:
                raise ForbiddenError("ORG_SCOPE_MISMATCH", "Token does not match target org.")

            canon_bytes, canonical_hash = self._canonical_bytes_and_hash(raw_obj)
            try:
                envelope = parse_cloud_event_dict(raw_obj)
            except ContractError as exc:
                raise _translate_contract_error(exc) from exc

            if not isinstance(envelope.data, IssuerKeyRevokedData):
                raise SchemaValidationError("Expected gov.issuer.key.revoked payload.")
            if envelope.data.target_org_id != org_id or envelope.data.target_key_id != key_id:
                raise ForbiddenError("KEY_SCOPE_MISMATCH", "Target org/key must match route.")

            next_index = self._next_leaf_index(ctx)
            key_map: dict[str, Ed25519PublicKey] = {}
            for sig in envelope.signatures:
                check = ctx.registry.is_key_valid_at_index(
                    org_id, sig.key_id, sig.role, next_index
                )
                if not check.valid or check.key is None:
                    raise KeyRevokedError()
                key_map[sig.key_id] = decode_ed25519_public_key(check.key.public_key_b64)

            try:
                verify_envelope_signatures(raw_obj, lambda kid: key_map.get(kid))
            except (SignerPolicyError, SignatureVerificationError, CryptoError) as exc:
                raise InvalidSignaturesError(exc.message) from exc

            target_key = ctx.key_repo.get(org_id, key_id)
            if target_key is None:
                raise NotFoundError("KEY_NOT_FOUND", "Target issuer key does not exist.")
            if target_key.state == "Revoked":
                raise ConflictError("KEY_ALREADY_REVOKED", "Issuer key is already revoked.")

            comp_idx = envelope.data.compromise_start_index
            if comp_idx is not None and (comp_idx < 0 or comp_idx > next_index):
                raise CompromiseWindowInvalidError()

            accepted_at = self._check_timestamps(
                envelope.data.decision_time, envelope.data.submission_class
            )
            ctx.registry.apply_key_event(
                event_type=envelope.type,
                org_id=org_id,
                key_id=key_id,
                log_index=next_index,
                compromise_start_index=comp_idx,
            )
            leaf = self._log_engine.append_leaf_in_tx(
                active_conn,
                event_id=envelope.id,
                source=envelope.source,
                event_type=envelope.type,
                subject=envelope.subject,
                canonical_hash=canonical_hash,
                envelope_bytes=canon_bytes,
                submission_class=envelope.data.submission_class,
                decision_time=envelope.data.decision_time,
                submission_time=envelope.data.submission_time,
                accepted_at=_format_utc(accepted_at),
                log_repo=ctx.log_repo,
                checkpoint_repo=ctx.cp_repo,
            )
            ctx.registry.record_audit_event(
                request_id=request_id,
                http_status=202,
                error_code="KEY_REVOKED_OK",
                route=f"/v1/organizations/{org_id}/keys/{key_id}/revoke",
                org_id=org_id,
                event_type=envelope.type,
                reason=f"Key revoked reason={envelope.data.reason_code}.",
            )
            receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
            ctx.idem_repo.insert(
                IdempotencyRecord(
                    source=envelope.source,
                    event_id=envelope.id,
                    canonical_hash=canonical_hash,
                    receipt_json=json.dumps(receipt, sort_keys=True),
                    leaf_index=leaf.leaf_index,
                    inclusion_status="included",
                )
            )
            return IngestionResult(
                http_status=202,
                body={"status": "accepted", "receipt": receipt, "leaf_index": leaf.leaf_index},
                leaf=leaf,
                receipt=receipt,
            )

    def raise_dispute(
        self,
        raw_bytes: bytes | bytearray | memoryview,
        request_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> IngestionResult:
        """Handle ``gov.record.dispute.raised`` (no dept token; ephemeral holder key ADR-02)."""
        del request_id
        active_conn = self._resolve_conn(conn)
        raw_obj = self._parse_raw_object(raw_bytes)
        canon_bytes, canonical_hash = self._canonical_bytes_and_hash(raw_obj)

        try:
            envelope = parse_cloud_event_dict(raw_obj)
        except ContractError as exc:
            raise _translate_contract_error(exc) from exc

        if not isinstance(envelope.data, RecordDisputeRaisedData):
            raise SchemaValidationError("Expected gov.record.dispute.raised payload.")

        with self._guarded_write_tx(active_conn):
            ctx = _TxContext(active_conn)
            target_leaf = ctx.log_repo.get_by_event_id(envelope.data.target_event_id)
            if target_leaf is None:
                raise NotFoundError(
                    code="TARGET_EVENT_NOT_FOUND",
                    message="Referenced target event does not exist in log.",
                )

            # Enforce committed holder_pubkey_sha256 (ADR-02 Option B) and optional
            # external resolver binding. Fail closed — ZERO TOFU fallback allowed!
            target_obj = json.loads(target_leaf.envelope_bytes.decode("utf-8"))
            target_data = target_obj.get("data", {})
            committed_holder_hash = (
                target_data.get("holder_pubkey_sha256")
                if isinstance(target_data, dict)
                else None
            )
            try:
                submitted_pub_obj = decode_ed25519_public_key(envelope.data.holder_pubkey_b64)
            except (SignatureVerificationError, CryptoError) as exc:
                raise UnauthorizedError(
                    code="DISPUTE_SIGNATURE_INVALID",
                    message="Dispute holder public key is invalid.",
                ) from exc
            submitted_holder_hash = (
                "sha256:" + hashlib.sha256(public_key_raw_bytes(submitted_pub_obj)).hexdigest()
            )

            expected_holder_b64: str | None = None
            has_committed_binding = isinstance(committed_holder_hash, str) and bool(
                committed_holder_hash
            )
            if (
                isinstance(committed_holder_hash, str)
                and committed_holder_hash
                and not hmac.compare_digest(submitted_holder_hash, committed_holder_hash)
            ):
                raise UnauthorizedError(
                    code="HOLDER_KEY_MISMATCH",
                    message=(
                        "Dispute holder public key does not match committed record key hash."
                    ),
                )

            if self._holder_key_resolver is not None:
                expected_holder_b64 = self._holder_key_resolver(envelope.data.target_event_id)
                if expected_holder_b64 is not None and not hmac.compare_digest(
                    expected_holder_b64, envelope.data.holder_pubkey_b64
                ):
                    raise UnauthorizedError(
                        code="HOLDER_KEY_MISMATCH",
                        message="Dispute holder public key does not match bound record key.",
                    )
                if not has_committed_binding and expected_holder_b64 is None:
                    raise ForbiddenError(
                        code="HOLDER_KEY_UNVERIFIED",
                        message="Target record has no bound holder key commitment.",
                    )
            elif not has_committed_binding:
                raise ForbiddenError(
                    code="HOLDER_KEY_UNVERIFIED",
                    message="Target record has no bound holder key commitment.",
                )

            verify_key_b64 = expected_holder_b64 or envelope.data.holder_pubkey_b64
            try:
                verify_envelope_signatures(raw_obj, lambda _kid: verify_key_b64)
            except SignerPolicyError as exc:
                raise InvalidSignaturesError(exc.message) from exc
            except (SignatureVerificationError, CryptoError) as exc:
                raise UnauthorizedError(
                    code="DISPUTE_SIGNATURE_INVALID",
                    message="Dispute holder signature verification failed.",
                ) from exc

            accepted_at = self._check_timestamps(
                envelope.data.decision_time, envelope.data.submission_class
            )
            apply_domain_event(
                envelope,
                org=None,
                lineage_repo=ctx.lineage_repo,
                log_repo=ctx.log_repo,
                now_utc=accepted_at,
            )
            leaf = self._log_engine.append_leaf_in_tx(
                active_conn,
                event_id=envelope.id,
                source=envelope.source,
                event_type=envelope.type,
                subject=envelope.subject,
                canonical_hash=canonical_hash,
                envelope_bytes=canon_bytes,
                submission_class=envelope.data.submission_class,
                decision_time=envelope.data.decision_time,
                submission_time=envelope.data.submission_time,
                accepted_at=_format_utc(accepted_at),
                log_repo=ctx.log_repo,
                checkpoint_repo=ctx.cp_repo,
            )
            receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
            ctx.idem_repo.insert(
                IdempotencyRecord(
                    source=envelope.source,
                    event_id=envelope.id,
                    canonical_hash=canonical_hash,
                    receipt_json=json.dumps(receipt, sort_keys=True),
                    leaf_index=leaf.leaf_index,
                    inclusion_status="included",
                )
            )
            return IngestionResult(
                http_status=202,
                body={"status": "accepted", "receipt": receipt, "leaf_index": leaf.leaf_index},
                leaf=leaf,
                receipt=receipt,
            )

    def resolve_dispute(
        self,
        dispute_id: str,
        raw_bytes: bytes | bytearray | memoryview,
        bearer_token: str,
        request_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> IngestionResult:
        """Handle ``gov.record.dispute.resolved`` (2 distinct keys: reviewer + approver)."""
        del request_id
        active_conn = self._resolve_conn(conn)
        raw_obj = self._parse_raw_object(raw_bytes)

        with self._guarded_write_tx(active_conn):
            ctx = _TxContext(active_conn)
            org = self._authenticate_org_and_source(ctx, bearer_token, raw_obj)
            canon_bytes, canonical_hash = self._canonical_bytes_and_hash(raw_obj)

            try:
                envelope = parse_cloud_event_dict(raw_obj)
            except ContractError as exc:
                raise _translate_contract_error(exc) from exc

            if not isinstance(envelope.data, RecordDisputeResolvedData):
                raise SchemaValidationError("Expected gov.record.dispute.resolved payload.")
            if envelope.data.issuer_id != org.org_id:
                raise ForbiddenError(
                    code="ISSUER_ID_MISMATCH",
                    message="Event issuer_id must match authenticated organization.",
                )
            allowed_types = set(json.loads(org.allowed_event_types_json))
            if envelope.type not in allowed_types:
                raise ForbiddenError(
                    code="EVENT_TYPE_NOT_ALLOWED",
                    message="Organization is not permitted to resolve disputes.",
                )
            subject_domain_leaves = [
                lf
                for lf in ctx.log_repo.list_by_subject(envelope.subject)
                if not lf.event_type.startswith("gov.record.dispute.")
            ]
            if not subject_domain_leaves or subject_domain_leaves[0].source != org.source_uri:
                raise ForbiddenError(
                    code="ORG_SCOPE_MISMATCH",
                    message="Organization does not own the target record lineage.",
                )
            if envelope.data.dispute_id != dispute_id:
                raise ValidationError(
                    code="DISPUTE_ID_MISMATCH",
                    message="dispute_id in payload must match route dispute_id.",
                )

            next_index = self._next_leaf_index(ctx)
            key_map: dict[str, Ed25519PublicKey] = {}
            for sig in envelope.signatures:
                check = ctx.registry.is_key_valid_at_index(
                    org.org_id, sig.key_id, sig.role, next_index
                )
                if not check.valid or check.key is None:
                    raise KeyRevokedError()
                key_map[sig.key_id] = decode_ed25519_public_key(check.key.public_key_b64)

            try:
                verify_envelope_signatures(raw_obj, lambda kid: key_map.get(kid))
            except (SignerPolicyError, SignatureVerificationError, CryptoError) as exc:
                raise InvalidSignaturesError(exc.message) from exc

            accepted_at = self._check_timestamps(
                envelope.data.decision_time, envelope.data.submission_class
            )
            apply_domain_event(
                envelope,
                org=org,
                lineage_repo=ctx.lineage_repo,
                log_repo=ctx.log_repo,
                now_utc=accepted_at,
            )
            leaf = self._log_engine.append_leaf_in_tx(
                active_conn,
                event_id=envelope.id,
                source=envelope.source,
                event_type=envelope.type,
                subject=envelope.subject,
                canonical_hash=canonical_hash,
                envelope_bytes=canon_bytes,
                submission_class=envelope.data.submission_class,
                decision_time=envelope.data.decision_time,
                submission_time=envelope.data.submission_time,
                accepted_at=_format_utc(accepted_at),
                log_repo=ctx.log_repo,
                checkpoint_repo=ctx.cp_repo,
            )
            receipt = self._make_receipt(envelope.id, canonical_hash, accepted_at)
            ctx.idem_repo.insert(
                IdempotencyRecord(
                    source=envelope.source,
                    event_id=envelope.id,
                    canonical_hash=canonical_hash,
                    receipt_json=json.dumps(receipt, sort_keys=True),
                    leaf_index=leaf.leaf_index,
                    inclusion_status="included",
                )
            )
            return IngestionResult(
                http_status=202,
                body={"status": "accepted", "receipt": receipt, "leaf_index": leaf.leaf_index},
                leaf=leaf,
                receipt=receipt,
            )
