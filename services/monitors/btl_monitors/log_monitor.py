"""COMP-10 2nd Independent Log Monitor (TB-3, port 8302, tb3-log-monitor.db).

Maintains its own monotonic ``last_seen_checkpoint`` separate from TB-2 and witnesses.
Cross-checks TB-2 against all 3 witnesses' GET /witness/v1/latest endpoints and
verifies full RFC 9162 dual-root (fr/sr) consistency proofs, C2SP v1.1.0 witness
quorum, and operator-signed 60s inclusion receipts (FS-03).

Alert codes:
- split_view_detected (CRITICAL, TEST-19, FS-06, T05/T14)
- inconsistent_tree (CRITICAL, T02)
- unwitnessed_checkpoint (HIGH, C4)
- receipt_timeout_60s (CRITICAL, TEST-20, FS-03, C3)
- monitoring_degraded (HIGH; never reports OK/clean while blind)
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final

import httpx
from packages.btl_crypto.c2sp_witness import verify_inclusion_receipt, verify_witness_quorum
from packages.btl_crypto.canonical import canonicalize, decode_ed25519_public_key
from packages.btl_crypto.errors import CosignatureError
from packages.btl_crypto.merkle import verify_consistency_proof

from btl_monitors.alert_store import AlertStore, format_utc
from btl_monitors.config import LogMonitorSettings

ClockFn = Callable[[], datetime]
_PAGE_SIZE: Final[int] = 500


def _default_clock() -> datetime:
    return datetime.now(UTC)


def _parse_utc(value: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class LogMonitor:
    """Independent Log Monitor checking consistency, split-view, quorum & receipt SLAs."""

    def __init__(
        self,
        *,
        settings: LogMonitorSettings,
        clock_fn: ClockFn | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._clock_fn = clock_fn or _default_clock
        self._transport = transport
        self._store = AlertStore(settings.db_path)
        self._operator_pub = decode_ed25519_public_key(settings.pinned_operator_pubkey_b64)
        self._pinned_witnesses = {
            name: decode_ed25519_public_key(pub_b64)
            for name, pub_b64 in settings.pinned_witness_pubkeys.items()
        }
        self._last_status: str = "INITIALIZING"
        self._last_poll_utc: str | None = None
        self._last_degraded_sources: list[str] = []

    @property
    def store(self) -> AlertStore:
        return self._store

    def get_status(self) -> dict[str, Any]:
        last_seen = self._store.get_last_seen(self._settings.log_id)
        return {
            "monitor_type": "log",
            "status": self._last_status,
            "last_poll_utc": self._last_poll_utc,
            "degraded_sources": list(self._last_degraded_sources),
            "last_seen_tree_size": last_seen.tree_size if last_seen is not None else 0,
            "alert_count": self._store.count_alerts(),
            "disclaimer": (
                "Synthetic demo only. Log monitoring checks consistency and witness quorum; "
                "cannot defeat total collusion of operator + >=2 witnesses against unseen "
                "verifiers (T14, A02)."
            ),
        }

    def _fetch_all_entry_ids(self, client: httpx.Client) -> set[str]:
        base = self._settings.btl_core_url.rstrip("/")
        cp_resp = client.get(
            f"{base}/v1/checkpoints/latest",
            params={"include_unwitnessed": "true"},
        )
        if cp_resp.status_code == 404:
            return set()
        if cp_resp.status_code != 200:
            raise RuntimeError(f"checkpoint_http_{cp_resp.status_code}")
        total_size = int(cp_resp.json().get("tree_size", 0))
        if total_size <= 0:
            return set()

        ids: set[str] = set()
        start = 0
        while start < total_size:
            end = min(start + _PAGE_SIZE - 1, total_size - 1)
            resp = client.get(f"{base}/v1/entries", params={"start": start, "end": end})
            if resp.status_code != 200:
                raise RuntimeError(f"entries_http_{resp.status_code}")
            page = resp.json().get("entries", [])
            if not page:
                break
            for item in page:
                if isinstance(item.get("event_id"), str):
                    ids.add(item["event_id"])
            start = end + 1
        return ids

    def _audit_receipts(
        self,
        client: httpx.Client,
        *,
        now_dt: datetime,
        now_iso: str,
    ) -> int:
        feed_path = self._settings.receipt_feed_path
        if feed_path is None or not feed_path.exists():
            return 0
        try:
            receipts = json.loads(feed_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        if not isinstance(receipts, list) or not receipts:
            return 0
        try:
            entry_ids = self._fetch_all_entry_ids(client)
        except (httpx.HTTPError, RuntimeError, ValueError):
            return 0

        new_alerts = 0
        for receipt in receipts:
            if not isinstance(receipt, dict):
                continue
            if not verify_inclusion_receipt(receipt, self._operator_pub):
                continue
            event_id = str(receipt["event_id"])
            deadline_dt = _parse_utc(str(receipt["inclusion_deadline_utc"]))
            if now_dt > deadline_dt and event_id not in entry_ids:
                receipt_sha = "sha256:" + hashlib.sha256(canonicalize(receipt)).hexdigest()
                if self._store.record_alert(
                    dedup_key=f"receipt_timeout_60s:{event_id}",
                    monitor_type="log",
                    alert_code="receipt_timeout_60s",
                    severity="CRITICAL",
                    event_id=event_id,
                    mismatch_summary=(
                        "Operator-signed inclusion receipt passed its 60s deadline without "
                        "appearing in the public Merkle log (evidence of operator omission)."
                    ),
                    evidence={
                        "receipt_sha256": receipt_sha,
                        "accepted_at_utc": receipt["accepted_at_utc"],
                        "inclusion_deadline_utc": receipt["inclusion_deadline_utc"],
                        "evaluated_at_utc": now_iso,
                    },
                    created_at_utc=now_iso,
                ):
                    new_alerts += 1
        return new_alerts

    def poll_once(self) -> dict[str, Any]:
        """Poll TB-2 checkpoint, all 3 witnesses, consistency proofs, and receipt SLAs."""
        now_dt = self._clock_fn().astimezone(UTC)
        now_iso = format_utc(now_dt)
        degraded_sources: list[str] = []
        new_alerts = 0
        heads_by_size: dict[int, list[tuple[str, str]]] = {}

        last_seen = self._store.get_last_seen(self._settings.log_id)
        if last_seen is not None:
            heads_by_size.setdefault(last_seen.tree_size, []).append(
                ("monitor_last_seen", last_seen.root_hash_b64)
            )

        with httpx.Client(
            timeout=httpx.Timeout(self._settings.http_timeout_sec),
            transport=self._transport,
        ) as client:
            # 1. Fetch TB-2 latest checkpoint
            log_cp: dict[str, Any] | None = None
            base = self._settings.btl_core_url.rstrip("/")
            try:
                resp = client.get(f"{base}/v1/checkpoints/latest")
                if resp.status_code == 200:
                    log_cp = resp.json()
                    heads_by_size.setdefault(int(log_cp["tree_size"]), []).append(
                        ("tb2-btl", str(log_cp["root_hash_b64"]))
                    )
                elif resp.status_code != 404:
                    raise RuntimeError(f"checkpoint_http_{resp.status_code}")
            except (httpx.HTTPError, RuntimeError, ValueError, KeyError) as exc:
                degraded_sources.append("tb2-btl")
                if self._store.record_alert(
                    dedup_key=f"monitoring_degraded:tb2-btl:{now_iso[:16]}",
                    monitor_type="log",
                    alert_code="monitoring_degraded",
                    severity="HIGH",
                    mismatch_summary="TB-2 checkpoint endpoint unreachable; monitoring DEGRADED.",
                    evidence={"source": "tb2-btl", "error_class": type(exc).__name__},
                    created_at_utc=now_iso,
                ):
                    new_alerts += 1

            # 2. Fetch every witness's GET /witness/v1/latest (IF-EXT-19)
            for w_name, w_url in self._settings.witness_urls.items():
                try:
                    w_resp = client.get(f"{w_url.rstrip('/')}/witness/v1/latest")
                    if w_resp.status_code == 200:
                        w_cp = w_resp.json()
                        heads_by_size.setdefault(int(w_cp["tree_size"]), []).append(
                            (w_name, str(w_cp["root_hash_b64"]))
                        )
                    elif w_resp.status_code != 404:
                        raise RuntimeError(f"witness_http_{w_resp.status_code}")
                except (httpx.HTTPError, RuntimeError, ValueError, KeyError) as exc:
                    degraded_sources.append(w_name)
                    if self._store.record_alert(
                        dedup_key=f"monitoring_degraded:{w_name}:{now_iso[:16]}",
                        monitor_type="log",
                        alert_code="monitoring_degraded",
                        severity="HIGH",
                        mismatch_summary=(
                            f"Witness {w_name} unreachable; cannot confirm full quorum view."
                        ),
                        evidence={"source": w_name, "error_class": type(exc).__name__},
                        created_at_utc=now_iso,
                    ):
                        new_alerts += 1

            # 3. Split-view detection across TB-2, all witnesses & monitor's last seen head
            split_found = False
            for size, observed in heads_by_size.items():
                unique_roots = sorted({root for _, root in observed})
                if len(unique_roots) > 1:
                    split_found = True
                    conflicts = [{"source": src, "root_hash_b64": root} for src, root in observed]
                    if self._store.record_alert(
                        dedup_key=f"split_view:{size}:{'|'.join(unique_roots)}",
                        monitor_type="log",
                        alert_code="split_view_detected",
                        severity="CRITICAL",
                        checkpoint_size=size,
                        mismatch_summary=(
                            f"Conflicting Merkle roots observed at identical tree_size={size} "
                            "(split-view fork detected)."
                        ),
                        evidence={"tree_size": size, "conflicting_heads": conflicts},
                        created_at_utc=now_iso,
                    ):
                        new_alerts += 1

            # 4. Quorum + RFC 9162 dual-root consistency verification on TB-2 checkpoint
            can_advance = False
            if log_cp is not None:
                new_size = int(log_cp["tree_size"])
                new_root_b64 = str(log_cp["root_hash_b64"])
                ts_unix = int(log_cp.get("timestamp_unix", 0))
                cp_text = str(log_cp.get("checkpoint_text", ""))
                cosigs = [str(c) for c in log_cp.get("cosignatures", [])]

                try:
                    new_root_bytes = base64.b64decode(new_root_b64.encode("ascii"), validate=True)
                except (ValueError, binascii.Error):
                    new_root_bytes = b""

                # Witness quorum check (C4)
                try:
                    verify_witness_quorum(
                        cosigs,
                        self._pinned_witnesses,
                        self._settings.log_origin,
                        new_size,
                        new_root_bytes,
                        expected_body_time=ts_unix if ts_unix else None,
                        min_quorum=self._settings.min_witness_quorum,
                        max_clock_skew_sec=self._settings.witness_clock_skew_sec,
                    )
                except CosignatureError as exc:
                    if self._store.record_alert(
                        dedup_key=f"unwitnessed:{new_size}:{new_root_b64}",
                        monitor_type="log",
                        alert_code="unwitnessed_checkpoint",
                        severity="HIGH",
                        checkpoint_size=new_size,
                        mismatch_summary=(
                            f"Checkpoint at tree_size={new_size} lacks >= "
                            f"{self._settings.min_witness_quorum} distinct valid witness cosigs."
                        ),
                        evidence={
                            "tree_size": new_size,
                            "root_hash_b64": new_root_b64,
                            "cosig_count": len(cosigs),
                            "error_code": exc.code,
                        },
                        created_at_utc=now_iso,
                    ):
                        new_alerts += 1

                # Consistency check vs monitor's persisted monotonic head
                if last_seen is None:
                    can_advance = not split_found and len(new_root_bytes) == 32
                elif new_size < last_seen.tree_size:
                    if self._store.record_alert(
                        dedup_key=f"inconsistent_shrink:{last_seen.tree_size}:{new_size}",
                        monitor_type="log",
                        alert_code="inconsistent_tree",
                        severity="CRITICAL",
                        checkpoint_size=new_size,
                        mismatch_summary=(
                            f"Log tree shrank from {last_seen.tree_size} to {new_size}."
                        ),
                        evidence={
                            "old_size": last_seen.tree_size,
                            "new_size": new_size,
                            "old_root_hash_b64": last_seen.root_hash_b64,
                            "new_root_hash_b64": new_root_b64,
                        },
                        created_at_utc=now_iso,
                    ):
                        new_alerts += 1
                elif new_size == last_seen.tree_size:
                    can_advance = (not split_found) and (new_root_b64 == last_seen.root_hash_b64)
                else:
                    # Strictly growing: verify full RFC 9162 dual-root (fr/sr) consistency proof
                    old_root_bytes = base64.b64decode(last_seen.root_hash_b64.encode("ascii"))
                    ok = False
                    try:
                        c_resp = client.get(
                            f"{base}/v1/checkpoints/{last_seen.tree_size}/consistency/{new_size}"
                        )
                        if c_resp.status_code == 200:
                            proof_list = c_resp.json().get("consistency_proof", [])
                            proof_bytes = [
                                base64.b64decode(p.encode("ascii"), validate=True)
                                for p in proof_list
                            ]
                            ok = verify_consistency_proof(
                                last_seen.tree_size,
                                new_size,
                                old_root_bytes,
                                new_root_bytes,
                                proof_bytes,
                            )
                    except (httpx.HTTPError, ValueError, binascii.Error):
                        ok = False

                    if ok and not split_found:
                        can_advance = True
                    else:
                        if self._store.record_alert(
                            dedup_key=f"inconsistent_tree:{last_seen.tree_size}:{new_size}:{new_root_b64}",
                            monitor_type="log",
                            alert_code="inconsistent_tree",
                            severity="CRITICAL",
                            checkpoint_size=new_size,
                            mismatch_summary=(
                                "RFC 9162 dual-root consistency proof failed between "
                                f"{last_seen.tree_size} and {new_size}."
                            ),
                            evidence={
                                "old_size": last_seen.tree_size,
                                "new_size": new_size,
                                "old_root_hash_b64": last_seen.root_hash_b64,
                                "new_root_hash_b64": new_root_b64,
                            },
                            created_at_utc=now_iso,
                        ):
                            new_alerts += 1

                if can_advance:
                    self._store.upsert_last_seen(
                        log_id=self._settings.log_id,
                        origin=self._settings.log_origin,
                        tree_size=new_size,
                        root_hash_b64=new_root_b64,
                        timestamp_unix=ts_unix,
                        checkpoint_text=cp_text,
                        cosigs=cosigs,
                        updated_at_utc=now_iso,
                    )

            # 5. Inclusion receipt 60s omission SLA audit (FS-03 / TEST-20)
            new_alerts += self._audit_receipts(client, now_dt=now_dt, now_iso=now_iso)

        self._last_degraded_sources = degraded_sources
        self._last_poll_utc = now_iso
        if degraded_sources:
            self._last_status = "DEGRADED"
        elif self._store.count_alerts() > 0:
            self._last_status = "ALERTS"
        else:
            self._last_status = "OK"
        return self.get_status() | {"new_alerts": new_alerts}
