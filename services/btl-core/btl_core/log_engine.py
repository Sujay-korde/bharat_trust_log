"""COMP-06 persistent RFC 9162 Merkle log, checkpoints, WitnessClient & online verify.

Wraps E1's ``MerkleTree`` and ``c2sp_witness`` over Postgres-portable repository
Protocols with fail-closed startup verification and thread-safe reconciliation.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC
from packages.btl_crypto.c2sp_witness import (
    format_checkpoint_body,
    sign_cosignature,
    verify_cosignature_line,
    verify_witness_quorum,
)
from packages.btl_crypto.canonical import decode_ed25519_public_key, verify_envelope_signatures
from packages.btl_crypto.commitment import verify_commitment
from packages.btl_crypto.errors import (
    CanonicalizationError,
    CommitmentError,
    CosignatureError,
    CryptoError,
    SignatureVerificationError,
)
from packages.btl_crypto.merkle import MerkleTree, leaf_hash, verify_inclusion_proof

from btl_core.db import write_tx
from btl_core.errors import InvalidRangeError, LogIntegrityError
from btl_core.models import CheckpointRecord, MerkleLeafRecord
from btl_core.registry import TrustRegistry
from btl_core.repositories.protocols import (
    CheckpointRepo,
    KeyRepo,
    LineageRepo,
    LogRepo,
    OrgRepo,
)
from btl_core.repositories.sqlite import (
    SqliteCheckpointRepo,
    SqliteKeyRepo,
    SqliteLineageRepo,
    SqliteLogRepo,
)

MAX_ENTRIES_PER_PAGE: Final[int] = 500
MIN_WITNESS_QUORUM: Final[int] = 2
NON_LEGAL_DISCLAIMER: Final[str] = (
    "Synthetic demo only. Verification checks cryptographic inclusion and consistency only; "
    "it is not legal validity or proof of factual truth. Single-host processes simulate "
    "independence (A02)."
)
_COMMITMENT_FIELDS: Final[tuple[str, ...]] = (
    "record_commitment",
    "deed_commitment",
    "notice_commitment",
    "service_proof_commitment",
    "order_commitment",
    "ror_commitment",
    "case_commitment",
    "response_commitment",
    "decision_commitment",
    "dispute_commitment",
)


def _is_strict_int(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class WitnessClient(Protocol):
    """Protocol for requesting C2SP tlog-cosignature v1.1.0 witness cosignatures."""

    def request_cosign(
        self,
        checkpoint_text: str,
        operator_sig_line: str,
        tree_size: int,
        root_hash_b64: str,
        consistency_proof: list[str],
    ) -> list[str]: ...


@dataclass(frozen=True, slots=True)
class CheckpointPublishResult:
    """Outcome of a single checkpoint publication + witness quorum check."""

    checkpoint: CheckpointRecord
    verified_witnesses: list[str]
    created: bool


def _extract_event_commitment(event_dict: Mapping[str, Any]) -> str | None:
    data = event_dict.get("data")
    if not isinstance(data, Mapping):
        return None
    for field_name in _COMMITMENT_FIELDS:
        val = data.get(field_name)
        if isinstance(val, str):
            return val
    return None


class LogEngine:
    """Thread-safe persistent Merkle engine with checkpoints and online verification."""

    def __init__(
        self,
        *,
        log_repo: LogRepo,
        checkpoint_repo: CheckpointRepo,
        key_repo: KeyRepo,
        lineage_repo: LineageRepo,
    ) -> None:
        self._lock = threading.RLock()
        self._log_repo = log_repo
        self._checkpoint_repo = checkpoint_repo
        self._key_repo = key_repo
        self._lineage_repo = lineage_repo
        self._tree = MerkleTree()
        self.load_and_verify()

    @property
    def tree_size(self) -> int:
        """Return current committed leaf count in the verified Merkle tree."""
        with self._lock:
            return self._tree.size

    def root(self, tree_size: int | None = None) -> bytes:
        """Return raw 32-byte RFC 9162 Merkle root at ``tree_size``."""
        with self._lock:
            return self._tree.root(tree_size)

    def root_b64(self, tree_size: int | None = None) -> str:
        """Return base64-encoded RFC 9162 Merkle root at ``tree_size``."""
        with self._lock:
            return self._tree.root_b64(tree_size)

    def load_and_verify(
        self,
        *,
        log_repo: LogRepo | None = None,
        checkpoint_repo: CheckpointRepo | None = None,
    ) -> None:
        """Load all ``merkle_leaves``, verify contiguous indices, hashes, and checkpoints.

        Raises ``LogIntegrityError`` (fail-closed) on any gap, leaf-hash mismatch,
        checkpoint ahead of log, or checkpoint root mismatch.
        """
        active_log_repo = log_repo or self._log_repo
        active_cp_repo = checkpoint_repo or self._checkpoint_repo
        with self._lock:
            leaves = active_log_repo.iter_all_ordered()
            tree = MerkleTree()

            for expected_index, row in enumerate(leaves):
                if row.leaf_index != expected_index:
                    raise LogIntegrityError(
                        code="NON_CONTIGUOUS_LEAF_INDEX",
                        message="Merkle log indices are not strictly contiguous from zero.",
                    )
                computed_leaf_hash = leaf_hash(row.envelope_bytes)
                if not hmac.compare_digest(computed_leaf_hash, row.leaf_hash):
                    raise LogIntegrityError(
                        code="LEAF_HASH_MISMATCH",
                        message="Stored leaf hash does not match recomputed RFC 9162 leaf hash.",
                    )
                tree.append(row.envelope_bytes)

            checkpoints = active_cp_repo.list_all()
            for cp in checkpoints:
                if cp.tree_size < 0 or cp.tree_size > tree.size:
                    raise LogIntegrityError(
                        code="CHECKPOINT_AHEAD_OF_LOG",
                        message="Stored checkpoint references a tree size outside persisted log.",
                    )
                expected_root_b64 = tree.root_b64(cp.tree_size)
                if not hmac.compare_digest(expected_root_b64, cp.root_hash_b64):
                    raise LogIntegrityError(
                        code="CHECKPOINT_ROOT_MISMATCH",
                        message="Stored checkpoint root does not match recomputed Merkle root.",
                    )

            self._tree = tree

    def append_leaf_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        event_id: str,
        source: str,
        event_type: str,
        subject: str,
        canonical_hash: str,
        envelope_bytes: bytes,
        submission_class: str,
        decision_time: str | None,
        submission_time: str | None,
        accepted_at: str,
        log_repo: LogRepo | None = None,
        checkpoint_repo: CheckpointRepo | None = None,
    ) -> MerkleLeafRecord:
        """Append a single leaf inside an active ``write_tx(conn)`` transaction."""
        if not conn.in_transaction:
            raise RuntimeError("append_leaf_in_tx() must be called inside write_tx(conn).")

        active_log_repo = log_repo or SqliteLogRepo(conn)
        active_cp_repo = checkpoint_repo or SqliteCheckpointRepo(conn)
        with self._lock:
            db_max = active_log_repo.max_index()
            expected_next = 0 if db_max is None else db_max + 1
            if expected_next != self._tree.size:
                self.load_and_verify(log_repo=active_log_repo, checkpoint_repo=active_cp_repo)
                expected_next = self._tree.size

            computed_leaf_hash = leaf_hash(envelope_bytes)
            record = MerkleLeafRecord(
                leaf_index=expected_next,
                event_id=event_id,
                source=source,
                event_type=event_type,
                subject=subject,
                canonical_hash=canonical_hash,
                envelope_bytes=envelope_bytes,
                leaf_hash=computed_leaf_hash,
                submission_class=submission_class,
                decision_time=decision_time,
                submission_time=submission_time,
                accepted_at=accepted_at,
            )
            active_log_repo.append(record)
            self._tree.append(envelope_bytes)
            return record

    def sync_from_db(self, conn: sqlite3.Connection) -> None:
        """Refresh in-memory tree from ``conn`` (used after transaction rollbacks)."""
        self.load_and_verify(
            log_repo=SqliteLogRepo(conn),
            checkpoint_repo=SqliteCheckpointRepo(conn),
        )

    def get_entries(
        self,
        start: int,
        end: int,
        *,
        log_repo: LogRepo | None = None,
    ) -> list[MerkleLeafRecord]:
        """Return ordered leaf rows for inclusive range ``[start, end]`` (max 500)."""
        if not _is_strict_int(start) or not _is_strict_int(end):
            raise InvalidRangeError(
                code="INVALID_RANGE",
                message="start and end must be integers.",
            )
        if start < 0 or end < start:
            raise InvalidRangeError(
                code="INVALID_RANGE",
                message="Range must satisfy 0 <= start <= end.",
            )
        if (end - start + 1) > MAX_ENTRIES_PER_PAGE:
            raise InvalidRangeError(
                code="RANGE_TOO_LARGE",
                message=f"Requested range exceeds maximum page size of {MAX_ENTRIES_PER_PAGE}.",
            )
        with self._lock:
            if end >= self._tree.size:
                raise InvalidRangeError(
                    code="RANGE_OUT_OF_BOUNDS",
                    message="Requested range exceeds current Merkle tree size.",
                )
        active_log_repo = log_repo or self._log_repo
        return active_log_repo.get_range(start, end)

    def get_inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> list[bytes]:
        """Return RFC 9162 inclusion audit path for ``leaf_index`` in ``tree_size``."""
        with self._lock:
            return self._tree.inclusion_proof(leaf_index, tree_size)

    def get_consistency_proof(self, old_size: int, new_size: int) -> list[bytes]:
        """Return RFC 9162 consistency proof from ``old_size`` to ``new_size``."""
        with self._lock:
            return self._tree.consistency_proof(old_size, new_size)

    def publish_checkpoint_once(
        self,
        witness_client: WitnessClient,
        *,
        operator_private_key: Ed25519PrivateKey,
        operator_key_id: str,
        log_id: str,
        log_origin: str,
        pinned_witness_pubkeys: Mapping[str, Ed25519PublicKey | bytes | str],
        now_unix: int | None = None,
        min_quorum: int = MIN_WITNESS_QUORUM,
        max_clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC,
        checkpoint_repo: CheckpointRepo | None = None,
    ) -> CheckpointPublishResult | None:
        """Publish a monotonic checkpoint (DM-09) and verify witness C2SP cosignatures.

        Sets ``is_witnessed = True`` strictly when ``>= min_quorum`` distinct pinned
        witnesses return cryptographically valid C2SP tlog-cosignature v1.1.0 lines.
        """
        active_cp_repo = checkpoint_repo or self._checkpoint_repo
        with self._lock:
            latest = active_cp_repo.get_latest()
            current_size = self._tree.size
            if current_size == 0:
                return None
            if latest is not None and current_size <= latest.tree_size:
                return CheckpointPublishResult(
                    checkpoint=latest,
                    verified_witnesses=[],
                    created=False,
                )

            root_bytes = self._tree.root(current_size)
            root_b64 = base64.b64encode(root_bytes).decode("ascii")
            ts_unix = int(time.time()) if now_unix is None else int(now_unix)
            ext_lines = (f"time {ts_unix}",)
            checkpoint_text = format_checkpoint_body(
                origin=log_origin,
                tree_size=current_size,
                root_hash=root_bytes,
                extension_lines=ext_lines,
            ).decode("utf-8")
            operator_sig_line = sign_cosignature(
                witness_name=operator_key_id,
                private_key=operator_private_key,
                posix_sec=ts_unix,
                origin=log_origin,
                tree_size=current_size,
                root_hash=root_bytes,
                extension_lines=ext_lines,
            )

            consistency_path: list[bytes] = []
            if latest is not None and latest.tree_size > 0:
                consistency_path = self._tree.consistency_proof(latest.tree_size, current_size)
            consistency_b64 = [base64.b64encode(node).decode("ascii") for node in consistency_path]

        def _proof_for(old_size: int, new_size: int) -> list[str]:
            with self._lock:
                proof = self._tree.consistency_proof(old_size, new_size)
            return [base64.b64encode(node).decode("ascii") for node in proof]

        catchup_fn = getattr(witness_client, "request_cosign_with_proof_fn", None)
        if callable(catchup_fn):
            raw_cosigs = catchup_fn(
                checkpoint_text=checkpoint_text,
                operator_sig_line=operator_sig_line,
                tree_size=current_size,
                root_hash_b64=root_b64,
                consistency_proof=consistency_b64,
                consistency_proof_fn=_proof_for,
            )
        else:
            raw_cosigs = witness_client.request_cosign(
                checkpoint_text=checkpoint_text,
                operator_sig_line=operator_sig_line,
                tree_size=current_size,
                root_hash_b64=root_b64,
                consistency_proof=consistency_b64,
            )

        # Normalize pinned pubkeys and verify every returned cosignature cryptographically.
        decoded_pins: dict[str, Ed25519PublicKey] = {}
        for w_name, w_key in pinned_witness_pubkeys.items():
            decoded_pins[w_name] = decode_ed25519_public_key(w_key)

        verified_lines: list[str] = []
        verified_names: list[str] = []
        seen_names: set[str] = set()
        seen_key_ids: set[bytes] = set()

        for line in raw_cosigs:
            if not isinstance(line, str) or not line.startswith("\u2014 "):
                continue
            parts = line[2:].split(" ")
            if len(parts) != 2:
                continue
            w_name = parts[0]
            pinned_pub = decoded_pins.get(w_name)
            if pinned_pub is None:
                continue
            try:
                parsed = verify_cosignature_line(
                    line=line,
                    expected_witness_name=w_name,
                    pinned_pubkey=pinned_pub,
                    posix_sec=ts_unix,
                    origin=log_origin,
                    tree_size=current_size,
                    root_hash=root_bytes,
                    witness_now_sec=ts_unix,
                    max_clock_skew_sec=max_clock_skew_sec,
                )
            except CosignatureError:
                continue
            if parsed.witness_name not in seen_names and parsed.key_id not in seen_key_ids:
                seen_names.add(parsed.witness_name)
                seen_key_ids.add(parsed.key_id)
                verified_names.append(parsed.witness_name)
                verified_lines.append(line)

        is_witnessed = False
        if len(verified_names) >= min_quorum:
            try:
                quorum_names = verify_witness_quorum(
                    verified_lines,
                    decoded_pins,
                    log_origin,
                    current_size,
                    root_bytes,
                    expected_body_time=ts_unix,
                    witness_now_sec=ts_unix,
                    min_quorum=min_quorum,
                    max_clock_skew_sec=max_clock_skew_sec,
                )
                is_witnessed = len(quorum_names) >= min_quorum
            except CosignatureError:
                is_witnessed = False

        record = CheckpointRecord(
            tree_size=current_size,
            log_id=log_id,
            root_hash_b64=root_b64,
            timestamp_unix=ts_unix,
            checkpoint_text=checkpoint_text,
            operator_sig_line=operator_sig_line,
            cosignatures_json=json.dumps(verified_lines),
            is_witnessed=is_witnessed,
        )
        active_cp_repo.insert(record)
        return CheckpointPublishResult(
            checkpoint=record,
            verified_witnesses=verified_names,
            created=True,
        )

    def verify_bundle_online(
        self,
        *,
        event_id: str,
        record_doc: bytes | Mapping[str, Any],
        nonce_b64: str,
        pinned_witness_pubkeys: Mapping[str, Ed25519PublicKey | bytes | str],
        operator_public_key: Ed25519PublicKey | bytes | str,
        org_repo: OrgRepo,
        registry: TrustRegistry,
        operator_key_id: str = "btl-operator:operator:v1",
        min_quorum: int = MIN_WITNESS_QUORUM,
        now_utc: datetime | None = None,
        log_repo: LogRepo | None = None,
        checkpoint_repo: CheckpointRepo | None = None,
    ) -> dict[str, Any]:
        """Verify commitment, log-position signatures, inclusion, witnesses & metadata."""
        from btl_core.lifecycle import is_rti_overdue_30d

        active_log_repo = log_repo or self._log_repo
        active_cp_repo = checkpoint_repo or self._checkpoint_repo
        reasons: list[str] = []
        leaf = active_log_repo.get_by_event_id(event_id)
        if leaf is None:
            return {
                "verified": False,
                "reasons": ["EVENT_NOT_FOUND"],
                "disclaimer": NON_LEGAL_DISCLAIMER,
            }

        event_dict = json.loads(leaf.envelope_bytes.decode("utf-8"))
        data = event_dict.get("data", {})
        expected_commitment = _extract_event_commitment(event_dict)

        # 1. Verify BTL:v1 nonce commitment
        commitment_ok = False
        if expected_commitment is None:
            reasons.append("COMMITMENT_MISSING")
        else:
            try:
                nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
                commitment_ok = verify_commitment(record_doc, nonce, expected_commitment)
                if not commitment_ok:
                    reasons.append("COMMITMENT_MISMATCH")
            except (binascii.Error, UnicodeEncodeError, CommitmentError, CanonicalizationError):
                reasons.append("COMMITMENT_INVALID")

        # 2. Verify issuer signatures strictly at leaf.leaf_index
        org = org_repo.get_by_source_uri(leaf.source)
        sigs_ok = False
        suspect = False
        if org is not None:
            raw_sigs = event_dict.get("signatures", [])
            key_map: dict[str, Ed25519PublicKey] = {}
            all_keys_valid = True
            for sig_entry in raw_sigs:
                kid = sig_entry.get("key_id", "")
                role = sig_entry.get("role", "")
                check = registry.is_key_valid_at_index(org.org_id, kid, role, leaf.leaf_index)
                if not check.valid or check.key is None:
                    all_keys_valid = False
                    reasons.append(f"KEY_INVALID:{check.status}")
                else:
                    key_map[kid] = decode_ed25519_public_key(check.key.public_key_b64)
                if registry.is_leaf_suspect(org.org_id, kid, leaf.leaf_index):
                    suspect = True
            if all_keys_valid:
                try:
                    verify_envelope_signatures(event_dict, lambda kid: key_map.get(kid))
                    sigs_ok = True
                except (CryptoError, ValueError):
                    reasons.append("SIGNATURE_VERIFICATION_FAILED")
        elif leaf.event_type == "gov.record.dispute.raised":
            try:
                verify_envelope_signatures(
                    event_dict,
                    lambda _kid: data.get("holder_pubkey_b64"),
                )
                sigs_ok = True
            except (CryptoError, ValueError):
                reasons.append("DISPUTE_SIGNATURE_INVALID")
        else:
            reasons.append("ORG_NOT_FOUND")

        # 3. Verify RFC 9162 inclusion proof against latest witnessed checkpoint covering leaf
        checkpoints = [
            cp for cp in active_cp_repo.list_all() if cp.tree_size > leaf.leaf_index
        ]
        witnessed_checkpoints = [cp for cp in checkpoints if cp.is_witnessed]
        latest_cp = (
            witnessed_checkpoints[-1]
            if witnessed_checkpoints
            else (checkpoints[-1] if checkpoints else None)
        )
        inclusion_ok = False
        witness_ok = False
        operator_sig_ok = False
        if latest_cp is None:
            reasons.append("CHECKPOINT_MISSING")
        else:
            cp_root = base64.b64decode(latest_cp.root_hash_b64.encode("ascii"), validate=True)
            with self._lock:
                audit_path = self._tree.inclusion_proof(leaf.leaf_index, latest_cp.tree_size)
            inclusion_ok = verify_inclusion_proof(
                leaf.envelope_bytes,
                leaf.leaf_index,
                latest_cp.tree_size,
                audit_path,
                cp_root,
            )
            if not inclusion_ok:
                reasons.append("INCLUSION_PROOF_INVALID")

            ext_lines = (f"time {latest_cp.timestamp_unix}",)
            try:
                op_pub = decode_ed25519_public_key(operator_public_key)
                verify_cosignature_line(
                    line=latest_cp.operator_sig_line,
                    expected_witness_name=operator_key_id,
                    pinned_pubkey=op_pub,
                    posix_sec=latest_cp.timestamp_unix,
                    origin=latest_cp.checkpoint_text.splitlines()[0],
                    tree_size=latest_cp.tree_size,
                    root_hash=cp_root,
                    extension_lines=ext_lines,
                )
                operator_sig_ok = True
            except (CosignatureError, SignatureVerificationError, IndexError):
                reasons.append("OPERATOR_SIGNATURE_INVALID")

            decoded_pins = {
                name: decode_ed25519_public_key(pub)
                for name, pub in pinned_witness_pubkeys.items()
            }
            try:
                cosigs = json.loads(latest_cp.cosignatures_json)
                verify_witness_quorum(
                    cosigs,
                    decoded_pins,
                    latest_cp.checkpoint_text.splitlines()[0],
                    latest_cp.tree_size,
                    cp_root,
                    expected_body_time=latest_cp.timestamp_unix,
                    min_quorum=min_quorum,
                )
                witness_ok = True
            except (CosignatureError, ValueError, IndexError):
                reasons.append("WITNESS_QUORUM_NOT_MET")

        # 4. Collect parallel disputes & factual RTI 30-day elapsed indicator
        subject_history = active_log_repo.list_by_subject(leaf.subject)
        disputes = [
            {"event_id": row.event_id, "event_type": row.event_type, "accepted_at": row.accepted_at}
            for row in subject_history
            if row.event_type.startswith("gov.record.dispute.")
        ]
        rti_overdue = is_rti_overdue_30d(subject_history, now_utc or datetime.now(UTC))
        verified = commitment_ok and sigs_ok and inclusion_ok and operator_sig_ok and witness_ok

        return {
            "verified": verified,
            "reasons": reasons,
            "leaf_index": leaf.leaf_index,
            "event_id": leaf.event_id,
            "event_type": leaf.event_type,
            "submission_class": leaf.submission_class,
            "coverage_start_date": data.get("coverage_start_date")
            or (org.coverage_start_date if org is not None else None),
            "suspect": suspect,
            "disputes": disputes,
            "rti_overdue_30d": rti_overdue,
            "disclaimer": NON_LEGAL_DISCLAIMER,
        }

    def rebuild_projections(
        self,
        conn: sqlite3.Connection,
        replay_fn: Callable[[sqlite3.Connection, MerkleLeafRecord], None],
    ) -> int:
        """Truncate ``issuer_keys`` and ``lineage_heads``, then replay ``merkle_leaves``."""
        key_repo = SqliteKeyRepo(conn)
        lineage_repo = SqliteLineageRepo(conn)
        log_repo = SqliteLogRepo(conn)

        def _execute_rebuild() -> int:
            key_repo.clear_all()
            lineage_repo.clear_all()
            leaves = log_repo.iter_all_ordered()
            for leaf in leaves:
                replay_fn(conn, leaf)
            return len(leaves)

        with self._lock:
            if conn.in_transaction:
                return _execute_rebuild()
            with write_tx(conn):
                return _execute_rebuild()


def make_default_replay_fn(
    *,
    org_repo_factory: Callable[[sqlite3.Connection], OrgRepo],
    token_repo_factory: Callable[[sqlite3.Connection], Any],
    audit_repo_factory: Callable[[sqlite3.Connection], Any],
) -> Callable[[sqlite3.Connection, MerkleLeafRecord], None]:
    """Build a ``replay_fn`` wired to ``lifecycle.replay_leaf()`` for projection rebuilds."""
    from btl_core.lifecycle import replay_leaf

    def _replay(conn: sqlite3.Connection, leaf: MerkleLeafRecord) -> None:
        org_repo = org_repo_factory(conn)
        key_repo = SqliteKeyRepo(conn)
        lineage_repo = SqliteLineageRepo(conn)
        log_repo = SqliteLogRepo(conn)
        registry = TrustRegistry(
            org_repo=org_repo,
            token_repo=token_repo_factory(conn),
            key_repo=key_repo,
            audit_repo=audit_repo_factory(conn),
        )
        replay_leaf(
            leaf,
            org_repo=org_repo,
            key_repo=key_repo,
            lineage_repo=lineage_repo,
            log_repo=log_repo,
            registry=registry,
        )

    return _replay
