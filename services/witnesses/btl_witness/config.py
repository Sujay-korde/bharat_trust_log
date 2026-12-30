"""Per-witness immutable configuration (COMP-08, TB-3).

Each witness loads its OWN isolated Ed25519 private key, SQLite WAL database,
and hashed operator-to-witness bearer token (never shared with TB-2 or peers).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Final

from packages.btl_common.constants import MAX_PAYLOAD_BYTES, WITNESS_CLOCK_SKEW_SEC
from pydantic import BaseModel, ConfigDict, Field, field_validator

_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")


class WitnessSettings(BaseModel):
    """Immutable runtime settings for a single independent witness instance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    witness_name: str = Field(min_length=1, max_length=64)
    witness_key_path: Path
    db_path: Path
    pinned_log_id: str = "btl-demo-log-v1"
    pinned_log_origin: str = Field(min_length=1, max_length=256)
    pinned_log_pubkey_b64: str = Field(min_length=1, max_length=128)
    pinned_operator_key_id: str = "btl-operator:operator:v1"
    operator_token_sha256: str
    clock_skew_sec: int = Field(default=WITNESS_CLOCK_SKEW_SEC, ge=0, le=WITNESS_CLOCK_SKEW_SEC)
    max_payload_bytes: int = Field(default=MAX_PAYLOAD_BYTES, ge=1024, le=MAX_PAYLOAD_BYTES)
    port: int = Field(default=8101, ge=1, le=65535)

    @field_validator("witness_name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if any(ch.isspace() for ch in value) or "\x00" in value:
            raise ValueError("witness_name must not contain whitespace or NUL bytes.")
        return value

    @field_validator("operator_token_sha256")
    @classmethod
    def _validate_token_hash(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _SHA256_HEX_RE.fullmatch(normalized):
            raise ValueError("operator_token_sha256 must be a 64-char hex SHA-256 digest.")
        return normalized


def _load_operator_pubkey_from_manifest(manifest_path: Path) -> str:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    op_entry = manifest["trust_zones"]["TB-2"]["btl_operator"]["operator"]
    pub_b64 = op_entry["public_key_b64"]
    if not isinstance(pub_b64, str) or not pub_b64:
        raise ValueError("Manifest missing TB-2 operator public_key_b64.")
    return pub_b64


def load_witness_settings_from_env() -> WitnessSettings:
    """Build ``WitnessSettings`` from environment variables (no plaintext tokens stored)."""
    witness_name = os.environ.get("BTL_WITNESS_NAME", "btl-witness-1")
    key_path_raw = os.environ.get("BTL_WITNESS_KEY_PATH")
    if not key_path_raw:
        raise ValueError("BTL_WITNESS_KEY_PATH is required.")

    db_path_raw = os.environ.get("BTL_DB_PATH", f"data/{witness_name}.db")
    pinned_log_origin = os.environ.get("BTL_PINNED_LOG_ORIGIN", "btl.demo.local/log/v1")
    pinned_log_id = os.environ.get("BTL_PINNED_LOG_ID", "btl-demo-log-v1")
    pinned_op_key_id = os.environ.get("BTL_PINNED_OPERATOR_KEY_ID", "btl-operator:operator:v1")

    pinned_log_pubkey_b64 = os.environ.get("BTL_PINNED_LOG_PUBKEY_B64")
    if not pinned_log_pubkey_b64:
        manifest_raw = os.environ.get("BTL_PUBLIC_MANIFEST_PATH")
        if not manifest_raw:
            raise ValueError(
                "Either BTL_PINNED_LOG_PUBKEY_B64 or BTL_PUBLIC_MANIFEST_PATH is required."
            )
        pinned_log_pubkey_b64 = _load_operator_pubkey_from_manifest(Path(manifest_raw))

    token_sha256 = os.environ.get("BTL_WITNESS_OPERATOR_TOKEN_SHA256")
    if not token_sha256:
        hash_file_raw = os.environ.get("BTL_WITNESS_OPERATOR_TOKEN_SHA256_FILE")
        if not hash_file_raw:
            raise ValueError(
                "Either BTL_WITNESS_OPERATOR_TOKEN_SHA256 or "
                "BTL_WITNESS_OPERATOR_TOKEN_SHA256_FILE is required."
            )
        token_sha256 = Path(hash_file_raw).read_text(encoding="utf-8").strip()

    clock_skew_raw = os.environ.get("WITNESS_CLOCK_SKEW_SEC")
    clock_skew_sec = int(clock_skew_raw) if clock_skew_raw else WITNESS_CLOCK_SKEW_SEC
    port_raw = os.environ.get("BTL_WITNESS_PORT")
    port = int(port_raw) if port_raw else 8101

    return WitnessSettings(
        witness_name=witness_name,
        witness_key_path=Path(key_path_raw),
        db_path=Path(db_path_raw),
        pinned_log_id=pinned_log_id,
        pinned_log_origin=pinned_log_origin,
        pinned_log_pubkey_b64=pinned_log_pubkey_b64,
        pinned_operator_key_id=pinned_op_key_id,
        operator_token_sha256=token_sha256,
        clock_skew_sec=clock_skew_sec,
        port=port,
    )
