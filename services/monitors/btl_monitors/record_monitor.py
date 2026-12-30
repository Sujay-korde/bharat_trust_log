"""COMP-09 Record Monitor (TB-3, port 8301, tb3-record-monitor.db).

Independently polls:
1. Each department's confidential read-only export (IF-INT-01) using a scoped
   Record Monitor bearer token (nonces stay in ephemeral memory only; NEVER saved).
2. Public BTL log entries (GET /v1/entries) & latest checkpoint.

Detects all 6 required discrepancy classes + fail-closed export outage:
- tampered (CRITICAL, TEST-07)
- deleted (CRITICAL, TEST-22)
- unlogged (HIGH, TEST-33)
- backdated (CRITICAL, TEST-33)
- wrong_hmac_tag (CRITICAL, TEST-24)
- RTI_overdue_30d (MEDIUM, TEST-23; factual elapsed days only, non-legal)
- degraded_coverage (HIGH, FS-09; never reports OK/clean while blind)
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import httpx
from packages.btl_common.constants import BACKDATING_WINDOW_HOURS
from packages.btl_crypto.commitment import (
    compute_commitment,
    compute_uniqueness_tag,
)
from packages.btl_crypto.errors import CommitmentError

from btl_monitors.alert_store import AlertStore, format_utc
from btl_monitors.config import DeptExportTarget, RecordMonitorSettings, decode_hmac_secret_b64

ClockFn = Callable[[], datetime]
_PAGE_SIZE: Final[int] = 500
_RTI_OVERDUE_THRESHOLD: Final[timedelta] = timedelta(days=30)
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


def _default_clock() -> datetime:
    return datetime.now(UTC)


def _parse_utc(value: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _extract_commitment(event_obj: dict[str, Any]) -> str | None:
    data = event_obj.get("data")
    if not isinstance(data, dict):
        return None
    for field_name in _COMMITMENT_FIELDS:
        val = data.get(field_name)
        if isinstance(val, str) and val:
            return val
    return None


class RecordMonitor:
    """Independent Record Monitor diffing IF-INT-01 snapshots against public BTL entries."""

    def __init__(
        self,
        *,
        settings: RecordMonitorSettings,
        clock_fn: ClockFn | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._clock_fn = clock_fn or _default_clock
        self._transport = transport
        self._store = AlertStore(settings.db_path)
        self._hmac_secrets: dict[str, bytes] = {}
        for target in settings.dept_targets:
            decoded = decode_hmac_secret_b64(target.hmac_secret_b64)
            if decoded is not None:
                self._hmac_secrets[target.org_id] = decoded
        self._last_status: str = "INITIALIZING"
        self._last_poll_utc: str | None = None
        self._last_degraded_sources: list[str] = []

    @property
    def store(self) -> AlertStore:
        return self._store

    def get_status(self) -> dict[str, Any]:
        return {
            "monitor_type": "record",
            "status": self._last_status,
            "last_poll_utc": self._last_poll_utc,
            "degraded_sources": list(self._last_degraded_sources),
            "alert_count": self._store.count_alerts(),
            "disclaimer": (
                "Synthetic demo only. Alerts report cryptographic/timing mismatches only; "
                "not legal compliance rulings or factual truth findings (T14/T15/T17/T18, A02)."
            ),
        }

    def _fetch_all_entries(self, client: httpx.Client) -> tuple[list[dict[str, Any]], int]:
        base = self._settings.btl_core_url.rstrip("/")
        # Discover total committed tree_size (including unwitnessed leaves if any)
        any_cp = client.get(
            f"{base}/v1/checkpoints/latest",
            params={"include_unwitnessed": "true"},
        )
        if any_cp.status_code == 404:
            return [], 0
        if any_cp.status_code != 200:
            raise RuntimeError(f"checkpoint_http_{any_cp.status_code}")
        total_size = int(any_cp.json().get("tree_size", 0))
        if total_size <= 0:
            return [], 0

        entries: list[dict[str, Any]] = []
        start = 0
        while start < total_size:
            end = min(start + _PAGE_SIZE - 1, total_size - 1)
            resp = client.get(f"{base}/v1/entries", params={"start": start, "end": end})
            if resp.status_code != 200:
                raise RuntimeError(f"entries_http_{resp.status_code}")
            page = resp.json().get("entries", [])
            if not page:
                break
            entries.extend(page)
            start = end + 1
        return entries, total_size

    def _fetch_checkpoint_size(self, client: httpx.Client) -> int:
        base = self._settings.btl_core_url.rstrip("/")
        resp = client.get(f"{base}/v1/checkpoints/latest")
        if resp.status_code == 404:
            return 0
        if resp.status_code != 200:
            raise RuntimeError(f"checkpoint_http_{resp.status_code}")
        return int(resp.json().get("tree_size", 0))

    def _fetch_dept_snapshot(
        self,
        client: httpx.Client,
        target: DeptExportTarget,
    ) -> list[dict[str, Any]]:
        resp = client.get(
            target.export_url,
            headers={"Authorization": f"Bearer {target.export_token}"},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"export_http_{resp.status_code}")
        body = resp.json()
        records = body.get("records", [])
        if not isinstance(records, list):
            raise RuntimeError("export_invalid_shape")
        return records

    def poll_once(self) -> dict[str, Any]:
        """Execute one full read-only reconciliation pass across TB-2 and all dept exports."""
        now_dt = self._clock_fn().astimezone(UTC)
        now_iso = format_utc(now_dt)
        degraded_sources: list[str] = []
        new_alerts = 0

        with httpx.Client(
            timeout=httpx.Timeout(self._settings.http_timeout_sec),
            transport=self._transport,
        ) as client:
            try:
                raw_entries, total_size = self._fetch_all_entries(client)
                witnessed_size = self._fetch_checkpoint_size(client)
                checkpoint_size = witnessed_size if witnessed_size > 0 else total_size
            except (httpx.HTTPError, RuntimeError, ValueError) as exc:
                degraded_sources.append("tb2-btl")
                if self._store.record_alert(
                    dedup_key=f"degraded:tb2-btl:{now_iso[:16]}",
                    monitor_type="record",
                    alert_code="degraded_coverage",
                    severity="HIGH",
                    mismatch_summary=(
                        "Public BTL log feed unreachable; monitor coverage is DEGRADED."
                    ),
                    evidence={"source": "tb2-btl", "error_class": type(exc).__name__},
                    created_at_utc=now_iso,
                ):
                    new_alerts += 1
                self._last_status = "DEGRADED"
                self._last_poll_utc = now_iso
                self._last_degraded_sources = degraded_sources
                return self.get_status() | {"new_alerts": new_alerts}

            # Index public log entries (zero PII/nonces exist in public entries)
            logged_by_event_id: dict[str, dict[str, Any]] = {}
            logged_by_source: dict[str, list[dict[str, Any]]] = {}
            rti_by_subject: dict[str, list[dict[str, Any]]] = {}

            for entry in raw_entries:
                try:
                    env_bytes = base64.b64decode(entry["envelope_bytes_b64"])
                    event_obj = json.loads(env_bytes.decode("utf-8"))
                except (KeyError, ValueError, binascii.Error):
                    continue
                event_id = str(entry["event_id"])
                source = str(entry["source"])
                info = {
                    "leaf_index": int(entry["leaf_index"]),
                    "event_id": event_id,
                    "source": source,
                    "event_type": str(entry["event_type"]),
                    "submission_class": str(entry.get("submission_class", "NORMAL")),
                    "accepted_at": str(entry["accepted_at"]),
                    "event_obj": event_obj,
                    "subject": str(event_obj.get("subject", "")),
                    "data": event_obj.get("data", {})
                    if isinstance(event_obj.get("data"), dict)
                    else {},
                    "commitment": _extract_commitment(event_obj),
                }
                logged_by_event_id[event_id] = info
                logged_by_source.setdefault(source, []).append(info)
                if info["event_type"].startswith("gov.rti."):
                    rti_by_subject.setdefault(info["subject"], []).append(info)

            # Check each department IF-INT-01 snapshot
            for target in self._settings.dept_targets:
                try:
                    snapshot_rows = self._fetch_dept_snapshot(client, target)
                except (httpx.HTTPError, RuntimeError, ValueError) as exc:
                    degraded_sources.append(target.service_name)
                    if self._store.record_alert(
                        dedup_key=f"degraded:{target.service_name}:{now_iso[:16]}",
                        monitor_type="record",
                        alert_code="degraded_coverage",
                        severity="HIGH",
                        org_id=target.org_id,
                        mismatch_summary=(
                            f"IF-INT-01 export unreachable for {target.service_name}; "
                            "cannot claim records match while blind."
                        ),
                        evidence={
                            "source": target.service_name,
                            "error_class": type(exc).__name__,
                        },
                        checkpoint_size=checkpoint_size,
                        created_at_utc=now_iso,
                    ):
                        new_alerts += 1
                    continue

                exported_event_ids: set[str] = set()
                for row in snapshot_rows:
                    linked_evt_id = row.get("linked_event_id")
                    record_ref = str(row.get("record_ref", ""))
                    if isinstance(linked_evt_id, str) and linked_evt_id:
                        exported_event_ids.add(linked_evt_id)

                    logged = (
                        logged_by_event_id.get(linked_evt_id)
                        if isinstance(linked_evt_id, str)
                        else None
                    )

                    # 1. Unlogged record past grace window (TEST-33)
                    if logged is None:
                        created_raw = row.get("created_at_utc")
                        if isinstance(created_raw, str):
                            age_sec = (now_dt - _parse_utc(created_raw)).total_seconds()
                            if (
                                age_sec > self._settings.unlogged_grace_sec
                                and self._store.record_alert(
                                    dedup_key=(
                                        f"unlogged:{target.org_id}:{record_ref}:{row.get('version')}"
                                    ),
                                    monitor_type="record",
                                    alert_code="unlogged",
                                    severity="HIGH",
                                    org_id=target.org_id,
                                    record_ref=record_ref,
                                    event_id=(
                                        linked_evt_id if isinstance(linked_evt_id, str) else None
                                    ),
                                    checkpoint_size=checkpoint_size,
                                    mismatch_summary=(
                                        "Department record exists past grace window with no "
                                        "corresponding public Merkle log leaf."
                                    ),
                                    evidence={
                                        "record_version": row.get("version"),
                                        "age_sec": int(age_sec),
                                        "grace_sec": self._settings.unlogged_grace_sec,
                                    },
                                    created_at_utc=now_iso,
                                )
                            ):
                                new_alerts += 1
                        continue

                    # 2. Tampered commitment check (TEST-07, T01) — nonce stays ephemeral!
                    expected_c = logged["commitment"]
                    nonce_b64 = row.get("nonce_b64")
                    payload_json_raw = row.get("payload_json")
                    if (
                        isinstance(expected_c, str)
                        and isinstance(nonce_b64, str)
                        and isinstance(payload_json_raw, str)
                    ):
                        try:
                            nonce_bytes = base64.b64decode(nonce_b64)
                            payload_obj = json.loads(payload_json_raw)
                            recomputed_c = compute_commitment(payload_obj, nonce_bytes)
                            nonce_bytes = b""
                        except (ValueError, binascii.Error, CommitmentError):
                            recomputed_c = "INVALID_LOCAL_PAYLOAD"
                        if not hmac.compare_digest(recomputed_c, expected_c) and (
                            self._store.record_alert(
                                dedup_key=f"tampered:{logged['event_id']}",
                                monitor_type="record",
                                alert_code="tampered",
                                severity="CRITICAL",
                                org_id=target.org_id,
                                record_ref=record_ref,
                                event_id=logged["event_id"],
                                leaf_index=logged["leaf_index"],
                                checkpoint_size=checkpoint_size,
                                mismatch_summary=(
                                    "Recomputed BTL:v1 commitment from department export does not "
                                    "match committed hash in public Merkle log."
                                ),
                                evidence={
                                    "event_type": logged["event_type"],
                                    "expected_commitment": expected_c,
                                    "recomputed_commitment": recomputed_c,
                                    "leaf_index": logged["leaf_index"],
                                    "checkpoint_size": checkpoint_size,
                                },
                                created_at_utc=now_iso,
                            )
                        ):
                            new_alerts += 1

                    # 3. Backdated timestamp check (TEST-33, T19)
                    row_dec_raw = row.get("decision_time_utc")
                    logged_dec_raw = logged["data"].get("decision_time")
                    accepted_dt = _parse_utc(logged["accepted_at"])
                    if isinstance(row_dec_raw, str):
                        row_dec_dt = _parse_utc(row_dec_raw)
                        altered_backwards = (
                            isinstance(logged_dec_raw, str)
                            and row_dec_dt < _parse_utc(logged_dec_raw)
                        )
                        stale_normal = (
                            logged["submission_class"] == "NORMAL"
                            and (accepted_dt - row_dec_dt)
                            > timedelta(hours=BACKDATING_WINDOW_HOURS)
                        )
                        if (altered_backwards or stale_normal) and self._store.record_alert(
                            dedup_key=f"backdated:{logged['event_id']}",
                            monitor_type="record",
                            alert_code="backdated",
                            severity="CRITICAL",
                            org_id=target.org_id,
                            record_ref=record_ref,
                            event_id=logged["event_id"],
                            leaf_index=logged["leaf_index"],
                            checkpoint_size=checkpoint_size,
                            mismatch_summary=(
                                "Department DB decision_time_utc was altered backwards or "
                                "precedes logged acceptance by >24h on a NORMAL submission."
                            ),
                            evidence={
                                "db_decision_time_utc": row_dec_raw,
                                "logged_decision_time_utc": logged_dec_raw,
                                "logged_accepted_at_utc": logged["accepted_at"],
                                "submission_class": logged["submission_class"],
                                "altered_backwards": altered_backwards,
                                "stale_normal_gt_24h": stale_normal,
                            },
                            created_at_utc=now_iso,
                        ):
                            new_alerts += 1

                    # 4. Wrong HMAC uniqueness tag check (TEST-24, C6)
                    logged_tag = logged["data"].get("uniqueness_tag")
                    parcel_raw = row.get("parcel_raw")
                    hmac_secret = self._hmac_secrets.get(target.org_id)
                    if (
                        isinstance(logged_tag, str)
                        and logged_tag
                        and isinstance(parcel_raw, str)
                        and parcel_raw
                        and hmac_secret is not None
                    ):
                        try:
                            recomputed_tag = compute_uniqueness_tag(hmac_secret, parcel_raw)
                        except CommitmentError:
                            recomputed_tag = "INVALID_KEY_INPUT"
                        if not hmac.compare_digest(recomputed_tag, logged_tag) and (
                            self._store.record_alert(
                                dedup_key=f"wrong_hmac_tag:{logged['event_id']}",
                                monitor_type="record",
                                alert_code="wrong_hmac_tag",
                                severity="CRITICAL",
                                org_id=target.org_id,
                                record_ref=record_ref,
                                event_id=logged["event_id"],
                                leaf_index=logged["leaf_index"],
                                checkpoint_size=checkpoint_size,
                                mismatch_summary=(
                                    "Recomputed HMAC-SHA256 uniqueness tag does not match "
                                    "logged uniqueness_tag."
                                ),
                                evidence={
                                    "event_type": logged["event_type"],
                                    "expected_uniqueness_tag": logged_tag,
                                    "recomputed_uniqueness_tag": recomputed_tag,
                                },
                                created_at_utc=now_iso,
                            )
                        ):
                            new_alerts += 1

                # 5. Deleted logged record check (TEST-22, T01/T06)
                for logged in logged_by_source.get(target.source_uri, []):
                    etype = logged["event_type"]
                    if etype.startswith("gov.issuer.key.") or etype.startswith(
                        "gov.record.dispute."
                    ):
                        continue
                    if logged["event_id"] not in exported_event_ids and self._store.record_alert(
                        dedup_key=f"deleted:{logged['event_id']}",
                        monitor_type="record",
                        alert_code="deleted",
                        severity="CRITICAL",
                        org_id=target.org_id,
                        record_ref=logged["subject"],
                        event_id=logged["event_id"],
                        leaf_index=logged["leaf_index"],
                        checkpoint_size=checkpoint_size,
                        mismatch_summary=(
                            "Public Merkle log contains an event missing from the "
                            "department database export (possible deletion/omission)."
                        ),
                        evidence={
                            "event_type": etype,
                            "leaf_index": logged["leaf_index"],
                            "checkpoint_size": checkpoint_size,
                        },
                        created_at_utc=now_iso,
                    ):
                        new_alerts += 1

            # 6. RTI overdue >30d & responded-late factual evidence checks (TEST-23, ADR-08)
            for subject, rti_events in rti_by_subject.items():
                rcv_events = [
                    e for e in rti_events if e["event_type"] == "gov.rti.application.received"
                ]
                if not rcv_events:
                    continue
                received_dates = [
                    _parse_utc(
                        e["accepted_at"]
                        if e["submission_class"] == "NORMAL"
                        else str(e["data"].get("decision_time") or e["accepted_at"])
                    )
                    for e in rcv_events
                ]
                earliest_rcv = min(received_dates)
                rcv_evt = rcv_events[0]

                resp_events = [
                    e for e in rti_events if e["event_type"] == "gov.rti.response.issued"
                ]
                if resp_events:
                    resp_dates = [
                        _parse_utc(
                            e["accepted_at"]
                            if e["submission_class"] == "NORMAL"
                            else str(e["data"].get("decision_time") or e["accepted_at"])
                        )
                        for e in resp_events
                    ]
                    earliest_resp = min(resp_dates)
                    resp_elapsed = earliest_resp - earliest_rcv
                    if resp_elapsed > _RTI_OVERDUE_THRESHOLD:
                        resp_evt = resp_events[0]
                        if self._store.record_alert(
                            dedup_key=f"rti_responded_late:{subject}",
                            monitor_type="record",
                            alert_code="RTI_responded_late",
                            severity="MEDIUM",
                            org_id=str(resp_evt["data"].get("issuer_id", "mh-rti-demo")),
                            record_ref=subject,
                            event_id=resp_evt["event_id"],
                            leaf_index=resp_evt["leaf_index"],
                            checkpoint_size=checkpoint_size,
                            mismatch_summary=(
                                f"Logged RTI response appeared {resp_elapsed.days} days after "
                                "logged receipt; factual timing evidence only, not a legal "
                                "compliance ruling."
                            ),
                            evidence={
                                "received_at_utc": format_utc(earliest_rcv),
                                "responded_at_utc": format_utc(earliest_resp),
                                "elapsed_days": resp_elapsed.days,
                            },
                            created_at_utc=now_iso,
                        ):
                            new_alerts += 1
                    continue

                elapsed = now_dt - earliest_rcv
                if elapsed > _RTI_OVERDUE_THRESHOLD and self._store.record_alert(
                    dedup_key=f"rti_overdue_30d:{subject}",
                    monitor_type="record",
                    alert_code="RTI_overdue_30d",
                    severity="MEDIUM",
                    org_id=str(rcv_evt["data"].get("issuer_id", "mh-rti-demo")),
                    record_ref=subject,
                    event_id=rcv_evt["event_id"],
                    leaf_index=rcv_evt["leaf_index"],
                    checkpoint_size=checkpoint_size,
                    mismatch_summary=(
                        f"Elapsed {elapsed.days} days since logged RTI receipt with no logged "
                        "response; factual timing evidence only, not a legal compliance ruling."
                    ),
                    evidence={
                        "received_at_utc": format_utc(earliest_rcv),
                        "evaluated_at_utc": now_iso,
                        "elapsed_days": elapsed.days,
                    },
                    created_at_utc=now_iso,
                ):
                    new_alerts += 1

        self._last_degraded_sources = degraded_sources
        self._last_poll_utc = now_iso
        if degraded_sources:
            self._last_status = "DEGRADED"
        elif self._store.count_alerts() > 0:
            self._last_status = "ALERTS"
        else:
            self._last_status = "OK"
        return self.get_status() | {"new_alerts": new_alerts}
