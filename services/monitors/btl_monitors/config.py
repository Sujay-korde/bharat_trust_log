"""Typed configuration for TB-3 Record Monitor (COMP-09) & Log Monitor (COMP-10).

Strict Pydantic v2 (extra='forbid') config loaders. Zero issuer, operator, or
witness private keys are ever held by monitor processes (ADR-13 / ADR-17).
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from packages.btl_common.constants import INCLUSION_DEADLINE_SEC, WITNESS_CLOCK_SKEW_SEC
from pydantic import BaseModel, ConfigDict, Field


class DeptExportTarget(BaseModel):
    """Read-only IF-INT-01 export target configured for COMP-09 Record Monitor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    service_name: str = Field(min_length=1, max_length=64)
    org_id: str = Field(min_length=1, max_length=128)
    source_uri: str = Field(min_length=1, max_length=256)
    domain: str = Field(pattern=r"^(certificate|rti|land)$")
    export_url: str = Field(min_length=1, max_length=512)
    export_token: str = Field(min_length=1, max_length=512)
    hmac_secret_b64: str | None = Field(default=None, max_length=256)


class RecordMonitorSettings(BaseModel):
    """Immutable runtime config for COMP-09 Record Monitor (port 8301)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    db_path: Path = Path("data/tb3-record-monitor.db")
    port: int = Field(default=8301, ge=1, le=65535)
    btl_core_url: str = "http://127.0.0.1:8000"
    unlogged_grace_sec: int = Field(default=INCLUSION_DEADLINE_SEC, ge=1)
    poll_interval_sec: float = Field(default=5.0, gt=0.0, le=300.0)
    http_timeout_sec: float = Field(default=3.0, gt=0.0, le=30.0)
    dept_targets: list[DeptExportTarget] = Field(default_factory=list)


class LogMonitorSettings(BaseModel):
    """Immutable runtime config for COMP-10 2nd Independent Log Monitor (port 8302)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    db_path: Path = Path("data/tb3-log-monitor.db")
    port: int = Field(default=8302, ge=1, le=65535)
    btl_core_url: str = "http://127.0.0.1:8000"
    log_id: str = "btl-demo-log-v1"
    log_origin: str = "btl.demo.local/log/v1"
    pinned_operator_pubkey_b64: str
    pinned_operator_key_id: str = "btl-operator:operator:v1"
    pinned_witness_pubkeys: dict[str, str] = Field(default_factory=dict)
    witness_urls: dict[str, str] = Field(default_factory=dict)
    receipt_feed_path: Path | None = None
    witness_clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC
    min_witness_quorum: int = Field(default=2, ge=1)
    poll_interval_sec: float = Field(default=5.0, gt=0.0, le=300.0)
    http_timeout_sec: float = Field(default=3.0, gt=0.0, le=30.0)


def load_record_monitor_settings_from_env() -> RecordMonitorSettings:
    """Load COMP-09 settings from env, manifest, export token file, and HMAC audit keys."""
    db_path = Path(os.environ.get("BTL_DB_PATH", "data/tb3-record-monitor.db"))
    port = int(os.environ.get("BTL_MONITOR_PORT", "8301"))
    btl_core_url = os.environ.get("BTL_CORE_URL", "http://127.0.0.1:8000")
    unlogged_grace_sec = int(os.environ.get("BTL_UNLOGGED_GRACE_SEC", str(INCLUSION_DEADLINE_SEC)))
    poll_interval_sec = float(os.environ.get("BTL_MONITOR_POLL_INTERVAL_SEC", "5.0"))
    http_timeout_sec = float(os.environ.get("BTL_MONITOR_HTTP_TIMEOUT_SEC", "3.0"))

    targets: list[DeptExportTarget] = []
    manifest_raw = os.environ.get("BTL_PUBLIC_MANIFEST_PATH")
    tokens_file_raw = os.environ.get("BTL_DEPT_EXPORT_TOKENS_FILE")
    hmac_keys_file_raw = os.environ.get("BTL_DEPT_HMAC_AUDIT_KEYS_FILE")
    urls_json_raw = os.environ.get("BTL_DEPT_EXPORT_URLS_JSON")

    if manifest_raw and tokens_file_raw and urls_json_raw:
        manifest = json.loads(Path(manifest_raw).read_text(encoding="utf-8"))
        depts = manifest["trust_zones"]["TB-1"]["departments"]
        tokens_map = json.loads(Path(tokens_file_raw).read_text(encoding="utf-8"))
        urls_map = json.loads(urls_json_raw)
        hmac_map: dict[str, str] = {}
        if hmac_keys_file_raw and Path(hmac_keys_file_raw).exists():
            raw_hmac_map = json.loads(Path(hmac_keys_file_raw).read_text(encoding="utf-8"))
            if isinstance(raw_hmac_map, dict):
                hmac_map = {str(k): str(v) for k, v in raw_hmac_map.items()}
        domain_map = {"tb1-rev": "certificate", "tb1-rti": "rti", "tb1-land": "land"}
        for svc, entry in depts.items():
            if svc in urls_map and svc in tokens_map:
                org_id = str(entry["org_id"])
                targets.append(
                    DeptExportTarget(
                        service_name=str(svc),
                        org_id=org_id,
                        source_uri=f"urn:btl:dept:{org_id}",
                        domain=domain_map.get(str(svc), "certificate"),
                        export_url=str(urls_map[svc]),
                        export_token=str(tokens_map[svc]),
                        hmac_secret_b64=hmac_map.get(str(svc)),
                    )
                )

    return RecordMonitorSettings(
        db_path=db_path,
        port=port,
        btl_core_url=btl_core_url,
        unlogged_grace_sec=unlogged_grace_sec,
        poll_interval_sec=poll_interval_sec,
        http_timeout_sec=http_timeout_sec,
        dept_targets=targets,
    )


def load_log_monitor_settings_from_env() -> LogMonitorSettings:
    """Load COMP-10 settings from env and public-only pinned manifest."""
    manifest_raw = os.environ.get("BTL_PUBLIC_MANIFEST_PATH")
    if not manifest_raw:
        raise ValueError("BTL_PUBLIC_MANIFEST_PATH is required for COMP-10 Log Monitor.")
    manifest = json.loads(Path(manifest_raw).read_text(encoding="utf-8"))
    op_entry = manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]
    witness_entries = manifest["trust_zones"]["TB-3"]["witnesses"]
    pinned_witnesses = {
        str(name): str(entry["public_key_b64"]) for name, entry in witness_entries.items()
    }
    witness_urls_raw = os.environ.get("BTL_WITNESS_URLS_JSON", "{}")
    witness_urls = {str(k): str(v) for k, v in json.loads(witness_urls_raw).items()}
    receipt_feed_raw = os.environ.get("BTL_RECEIPT_FEED_PATH")

    return LogMonitorSettings(
        db_path=Path(os.environ.get("BTL_DB_PATH", "data/tb3-log-monitor.db")),
        port=int(os.environ.get("BTL_MONITOR_PORT", "8302")),
        btl_core_url=os.environ.get("BTL_CORE_URL", "http://127.0.0.1:8000"),
        log_id=os.environ.get("BTL_LOG_ID", "btl-demo-log-v1"),
        log_origin=os.environ.get("BTL_LOG_ORIGIN", "btl.demo.local/log/v1"),
        pinned_operator_pubkey_b64=str(op_entry["public_key_b64"]),
        pinned_operator_key_id=str(op_entry["key_id"]),
        pinned_witness_pubkeys=pinned_witnesses,
        witness_urls=witness_urls,
        receipt_feed_path=Path(receipt_feed_raw) if receipt_feed_raw else None,
        poll_interval_sec=float(os.environ.get("BTL_MONITOR_POLL_INTERVAL_SEC", "5.0")),
        http_timeout_sec=float(os.environ.get("BTL_MONITOR_HTTP_TIMEOUT_SEC", "3.0")),
    )


def decode_hmac_secret_b64(value: str | None) -> bytes | None:
    """Decode base64 HMAC audit key strictly for COMP-09 tag verification."""
    if not value:
        return None
    return base64.b64decode(value.encode("ascii"), validate=True)
