"""Per-department immutable configuration (TB-1, COMP-01/02/12).

Each mock department uses its own isolated SQLite WAL database, Ed25519 role keys,
HMAC uniqueness secret, TB-2 submission token, and hashed Record Monitor export token.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Final, Literal

from packages.btl_common.constants import (
    INCLUSION_DEADLINE_SEC,
    MAX_PAYLOAD_BYTES,
    QUEUE_AGE_ALERT_SEC,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator

_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
DeptDomain = Literal["certificate", "rti", "land"]


class DeptSettings(BaseModel):
    """Immutable runtime settings for a single isolated TB-1 mock department."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    service_name: str = Field(min_length=1, max_length=64)
    org_id: str = Field(min_length=1, max_length=128)
    source_uri: str = Field(min_length=1, max_length=128)
    domain: DeptDomain
    db_path: Path
    port: int = Field(default=8201, ge=1, le=65535)

    # TB-2 endpoint & auth (never shared with witnesses or monitors)
    btl_core_url: str = "http://127.0.0.1:8000"
    btl_bearer_token: str = ""
    btl_timeout_sec: float = Field(default=3.0, gt=0.0, le=30.0)

    # IF-INT-01 Record Monitor read-export auth (hash-only; ADR-17)
    monitor_token_sha256: str

    # Isolated local secrets (git-ignored files)
    hmac_secret_path: Path
    role_key_paths: dict[str, Path]
    holder_keys_dir: Path = Path("data/holder-keys")

    # Pinned TB-2 & TB-3 public keys for local DM-12 proof-bundle verification
    pinned_log_origin: str = "btl.demo.local/log/v1"
    pinned_operator_key_id: str = "btl-operator:operator:v1"
    pinned_operator_pubkey_b64: str
    pinned_witness_pubkeys: dict[str, str] = Field(default_factory=dict)

    # Policy & SLA constants (single source from packages.btl_common.constants)
    coverage_start_date: str = "2026-12-30"
    reinstatement_allowed: bool = False
    attack_lab_enabled: bool = False
    queue_age_alert_sec: int = QUEUE_AGE_ALERT_SEC
    inclusion_deadline_sec: int = INCLUSION_DEADLINE_SEC
    max_payload_bytes: int = MAX_PAYLOAD_BYTES
    worker_poll_interval_sec: float = Field(default=2.0, gt=0.0, le=60.0)
    backoff_base_sec: float = Field(default=0.5, gt=0.0, le=10.0)
    backoff_cap_sec: float = Field(default=30.0, gt=0.0, le=300.0)

    @field_validator("monitor_token_sha256")
    @classmethod
    def _validate_monitor_hash(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(normalized):
            raise ValueError("monitor_token_sha256 must be a 64-char hex SHA-256 digest.")
        return normalized


def _load_manifest_pins(manifest_path: Path) -> tuple[str, dict[str, str]]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    op_pub = str(manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]["public_key_b64"])
    w_map = manifest["trust_zones"]["TB-3"]["witnesses"]
    witness_pubs = {str(k): str(v["public_key_b64"]) for k, v in w_map.items()}
    return op_pub, witness_pubs


def load_dept_settings_from_env() -> DeptSettings:
    """Build ``DeptSettings`` from environment variables (for Docker / CLI runs)."""
    service_name = os.environ.get("BTL_SERVICE", "tb1-rev")
    org_id = os.environ.get("BTL_DEPT_ORG_ID", "mh-revenue-demo")
    source_uri = os.environ.get("BTL_DEPT_SOURCE_URI", f"urn:btl:dept:{org_id}")
    domain_raw = os.environ.get("BTL_DEPT_DOMAIN", "certificate")
    if domain_raw not in {"certificate", "rti", "land"}:
        raise ValueError(f"Unsupported BTL_DEPT_DOMAIN: {domain_raw}")
    db_path = Path(os.environ.get("BTL_DB_PATH", f"data/{service_name}.db"))
    port = int(os.environ.get("BTL_DEPT_PORT", "8201"))
    keys_dir = Path(os.environ.get("BTL_DEPT_KEYS_DIR", f"keys/private/{service_name}"))
    hmac_path = Path(os.environ.get("BTL_DEPT_HMAC_SECRET_PATH", str(keys_dir / "hmac_secret.key")))

    mon_sha = os.environ.get("BTL_DEPT_MONITOR_TOKEN_SHA256")
    if not mon_sha:
        mon_file = os.environ.get(
            "BTL_DEPT_MONITOR_TOKEN_SHA256_FILE",
            str(keys_dir / "monitor_export_token.sha256"),
        )
        mon_sha = Path(mon_file).read_text(encoding="utf-8").strip()

    manifest_path = Path(os.environ.get("BTL_PUBLIC_MANIFEST_PATH", "keys/public-manifest.json"))
    op_pub, witness_pubs = _load_manifest_pins(manifest_path)

    role_key_paths: dict[str, Path] = {}
    for pem in sorted(keys_dir.glob("*.pem")):
        role_key_paths[pem.stem] = pem

    btl_token = os.environ.get("BTL_DEPT_BEARER_TOKEN", "")
    if not btl_token:
        tok_file = os.environ.get("BTL_DEPT_BEARER_TOKEN_FILE")
        if tok_file and Path(tok_file).exists():
            btl_token = Path(tok_file).read_text(encoding="utf-8").strip()

    return DeptSettings(
        service_name=service_name,
        org_id=org_id,
        source_uri=source_uri,
        domain=domain_raw,  # type: ignore[arg-type]
        db_path=db_path,
        port=port,
        btl_core_url=os.environ.get("BTL_CORE_URL", "http://127.0.0.1:8000"),
        btl_bearer_token=btl_token,
        monitor_token_sha256=mon_sha,
        hmac_secret_path=hmac_path,
        role_key_paths=role_key_paths,
        holder_keys_dir=db_path.parent / f"{service_name}-holders",
        pinned_log_origin=os.environ.get("BTL_PINNED_LOG_ORIGIN", "btl.demo.local/log/v1"),
        pinned_operator_key_id=os.environ.get(
            "BTL_PINNED_OPERATOR_KEY_ID", "btl-operator:operator:v1"
        ),
        pinned_operator_pubkey_b64=op_pub,
        pinned_witness_pubkeys=witness_pubs,
        reinstatement_allowed=os.environ.get("BTL_REINSTATEMENT_ALLOWED", "0") == "1",
        attack_lab_enabled=os.environ.get("BTL_ENABLE_ATTACK_LAB", "0") == "1",
        queue_age_alert_sec=int(os.environ.get("QUEUE_AGE_ALERT_SEC", str(QUEUE_AGE_ALERT_SEC))),
    )
