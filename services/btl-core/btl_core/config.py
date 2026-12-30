"""Typed configuration for BTL Core Service (TB-2).

All locked demo parameters are referenced directly from
``packages.btl_common.constants`` (single source of truth; no magic numbers).
Never hardcode production secrets or commit private keys (NF05).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Final

from packages.btl_common.constants import (
    BACKDATING_WINDOW_HOURS,
    CHECKPOINT_INTERVAL_SEC,
    INCLUSION_DEADLINE_SEC,
    MAX_JSON_DEPTH,
    MAX_PAYLOAD_BYTES,
    MAX_STRING_LEN,
    QUEUE_AGE_ALERT_SEC,
    STALE_CHECKPOINT_HOURS,
    WITNESS_CLOCK_SKEW_SEC,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator

_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")


class BootstrapConfig(BaseModel):
    """Synthetic dev/test genesis onboarding_auth bootstrap config (no plaintext secrets)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    onboarding_org_id: str = "btl-onboarding-auth"
    onboarding_source_uri: str = "urn:btl:onboarding-auth"
    onboarding_key_id: str = "btl-operator:onboarding_auth:v1"
    onboarding_public_key_b64: str | None = None
    onboarding_token_id: str | None = None
    onboarding_token_sha256: str | None = None
    coverage_start_date: str = "2026-12-30"

    @field_validator("onboarding_token_sha256")
    @classmethod
    def _validate_token_sha256(cls, value: str | None) -> str | None:
        if value is not None and not _SHA256_HEX_RE.fullmatch(value):
            raise ValueError("onboarding_token_sha256 must be a 64-char lowercase hex SHA-256.")
        return value


class BtlCoreSettings(BaseModel):
    """Immutable runtime settings for BTL Core (TB-2)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    # Storage & identity
    db_path: Path = Path("data/btl_core.db")
    log_id: str = "btl-demo-log-v1"
    log_origin: str = "btl.demo.local/log/v1"

    # Operator signing key metadata (private PEM path stays git-ignored)
    operator_key_path: Path | None = None
    operator_key_id: str = "btl-operator:operator:v1"

    # Bootstrap config path (BTL_BOOTSTRAP_CONFIG)
    bootstrap_config_path: Path | None = None

    # Fault injection toggle (BTL_TEST_FAULTS=1, default False)
    test_faults_enabled: bool = False

    # Pinned witness public keys (witness_name -> canonical base64 Ed25519 pubkey)
    pinned_witness_pubkeys: dict[str, str] = Field(default_factory=dict)

    # HTTP witness fanout config (TB-2 -> TB-3 COMP-08, IF-EXT-18)
    witness_urls: list[str] = Field(default_factory=list)
    witness_timeout_sec: float = Field(default=2.0, gt=0.0, le=30.0)
    witness_operator_tokens: dict[str, str] = Field(default_factory=dict)

    # Locked demo parameters (imported from packages.btl_common.constants)
    checkpoint_interval_sec: int = CHECKPOINT_INTERVAL_SEC
    inclusion_deadline_sec: int = INCLUSION_DEADLINE_SEC
    backdating_window_hours: int = BACKDATING_WINDOW_HOURS
    witness_clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC
    stale_checkpoint_hours: int = STALE_CHECKPOINT_HOURS
    queue_age_alert_sec: int = QUEUE_AGE_ALERT_SEC
    max_payload_bytes: int = MAX_PAYLOAD_BYTES
    max_json_depth: int = MAX_JSON_DEPTH
    max_string_len: int = MAX_STRING_LEN


def load_bootstrap_config(path: Path) -> BootstrapConfig:
    """Load and strictly validate a genesis bootstrap JSON file (hash-only token)."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return BootstrapConfig.model_validate(raw)


def load_settings_from_env() -> BtlCoreSettings:
    """Build ``BtlCoreSettings`` from environment variables with safe defaults."""
    db_path_raw = os.environ.get("BTL_DB_PATH")
    operator_key_raw = os.environ.get("BTL_OPERATOR_KEY_PATH")
    bootstrap_raw = os.environ.get("BTL_BOOTSTRAP_CONFIG")
    witness_json_raw = os.environ.get("BTL_WITNESS_PUBKEYS_JSON")
    manifest_raw = os.environ.get("BTL_PUBLIC_MANIFEST_PATH")
    witness_urls_raw = os.environ.get("BTL_WITNESS_URLS", "")
    witness_timeout_raw = os.environ.get("BTL_WITNESS_TIMEOUT_SEC")
    witness_tokens_file_raw = os.environ.get("BTL_WITNESS_TOKENS_FILE")
    witness_tokens_json_raw = os.environ.get("BTL_WITNESS_OPERATOR_TOKENS_JSON")

    pinned_witnesses: dict[str, str] = {}
    if witness_json_raw:
        parsed = json.loads(witness_json_raw)
        if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
        ):
            raise ValueError("BTL_WITNESS_PUBKEYS_JSON must be a JSON object of string pairs.")
        pinned_witnesses = parsed
    elif manifest_raw:
        manifest = json.loads(Path(manifest_raw).read_text(encoding="utf-8"))
        w_map = manifest["trust_zones"]["TB-3"]["witnesses"]
        pinned_witnesses = {
            str(name): str(entry["public_key_b64"]) for name, entry in w_map.items()
        }

    witness_urls = [u.strip() for u in witness_urls_raw.split(",") if u.strip()]
    witness_timeout_sec = float(witness_timeout_raw) if witness_timeout_raw else 2.0

    witness_tokens: dict[str, str] = {}
    if witness_tokens_json_raw:
        parsed_tok = json.loads(witness_tokens_json_raw)
        if not isinstance(parsed_tok, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed_tok.items()
        ):
            raise ValueError(
                "BTL_WITNESS_OPERATOR_TOKENS_JSON must be a JSON object of string pairs."
            )
        witness_tokens = parsed_tok
    elif witness_tokens_file_raw:
        parsed_tok = json.loads(Path(witness_tokens_file_raw).read_text(encoding="utf-8"))
        if not isinstance(parsed_tok, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed_tok.items()
        ):
            raise ValueError("BTL_WITNESS_TOKENS_FILE must contain a JSON object of string pairs.")
        witness_tokens = parsed_tok

    return BtlCoreSettings(
        db_path=Path(db_path_raw) if db_path_raw else Path("data/btl_core.db"),
        log_id=os.environ.get("BTL_LOG_ID", "btl-demo-log-v1"),
        log_origin=os.environ.get("BTL_LOG_ORIGIN", "btl.demo.local/log/v1"),
        operator_key_path=Path(operator_key_raw) if operator_key_raw else None,
        operator_key_id=os.environ.get("BTL_OPERATOR_KEY_ID", "btl-operator:operator:v1"),
        bootstrap_config_path=Path(bootstrap_raw) if bootstrap_raw else None,
        test_faults_enabled=os.environ.get("BTL_TEST_FAULTS", "0") == "1",
        pinned_witness_pubkeys=pinned_witnesses,
        witness_urls=witness_urls,
        witness_timeout_sec=witness_timeout_sec,
        witness_operator_tokens=witness_tokens,
    )
