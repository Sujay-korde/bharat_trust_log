"""Generate synthetic isolated development keypairs and HMAC dept secrets.

Writes:
- Private Ed25519 PEM keys (``*.pem``) and 32-byte HMAC secrets (``*.key``) ONLY
  into ``keys/private/<service>/`` (git-ignored via ``keys/``, ``*.pem``, ``*.key``).
- Public-only pinned manifest JSON into ``keys/public-manifest.json`` (no private
  key material or HMAC secrets ever written or printed; NF05).

Mode: SYNTHETIC DEMO ONLY (ADR-12, ADR-13, A02).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any, Final

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
KEYS_ROOT: Final[Path] = REPO_ROOT / "keys"
PRIVATE_ROOT: Final[Path] = KEYS_ROOT / "private"
PUBLIC_MANIFEST_PATH: Final[Path] = KEYS_ROOT / "public-manifest.json"
DEFAULT_COVERAGE_START_DATE: Final[str] = "2026-12-30"

DEPT_SPECS: Final[dict[str, dict[str, Any]]] = {
    "tb1-rev": {
        "org_id": "mh-revenue-demo",
        "roles": [
            "preparer",
            "approver",
            "service",
            "officer",
            "key_admin",
            "security_auth",
            "reviewer",
        ],
        "allowed_event_types": [
            "gov.record.issued",
            "gov.record.corrected",
            "gov.record.revoked",
            "gov.record.reinstated",
            "gov.record.dispute.resolved",
            "gov.issuer.key.registered",
            "gov.issuer.key.rotated",
            "gov.issuer.key.revoked",
        ],
    },
    "tb1-rti": {
        "org_id": "mh-rti-demo",
        "roles": ["preparer", "approver", "service", "officer", "key_admin", "security_auth"],
        "allowed_event_types": [
            "gov.rti.application.received",
            "gov.rti.application.assigned",
            "gov.rti.application.transferred",
            "gov.rti.response.issued",
            "gov.rti.response.supplemented",
            "gov.rti.appeal.received",
            "gov.rti.appeal.decided",
            "gov.issuer.key.registered",
            "gov.issuer.key.rotated",
            "gov.issuer.key.revoked",
        ],
    },
    "tb1-land": {
        "org_id": "mh-land-demo",
        "roles": ["preparer", "approver", "service", "officer", "key_admin", "security_auth"],
        "allowed_event_types": [
            "gov.land.registration.recorded",
            "gov.land.mutation.initiated",
            "gov.land.notice.issued",
            "gov.land.notice.served",
            "gov.land.objection.recorded",
            "gov.land.mutation.certified",
            "gov.land.ror.updated",
            "gov.land.mutation.corrected",
            "gov.issuer.key.registered",
            "gov.issuer.key.rotated",
            "gov.issuer.key.revoked",
        ],
    },
}

WITNESS_SERVICES: Final[tuple[str, ...]] = (
    "tb3-witness-1",
    "tb3-witness-2",
    "tb3-witness-3",
)


def _write_private_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    with contextlib.suppress(OSError):
        # Windows ACLs handle user-scoped permissions differently than POSIX chmod.
        os.chmod(path, 0o600)


def _generate_ed25519_pair(private_path: Path) -> tuple[str, bytes]:
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_private_bytes(private_path, pem)
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(raw_pub).decode("ascii")
    return pub_b64, raw_pub


def _c2sp_witness_key_id(witness_name: str, raw_pubkey: bytes) -> bytes:
    """Compute C2SP tlog-cosignature v1.1.0 4-byte witness key ID."""
    digest = hashlib.sha256(witness_name.encode("utf-8") + b"\n" + b"\x04" + raw_pubkey).digest()
    return digest[:4]


def generate_dev_keys(
    private_root: Path = PRIVATE_ROOT,
    manifest_path: Path = PUBLIC_MANIFEST_PATH,
) -> dict[str, Any]:
    """Generate isolated synthetic keys for TB-1, TB-2, TB-3 (x3), and TB-4 template."""
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "synthetic_demo_only": True,
        "warning": "SYNTHETIC DEMO KEYS ONLY — NEVER USE IN PRODUCTION (ADR-12/A02).",
        "coverage_start_date": DEFAULT_COVERAGE_START_DATE,
        "trust_zones": {
            "TB-1": {"departments": {}},
            "TB-2": {"btl_operator": {}},
            "TB-3": {"witnesses": {}},
            "TB-4": {"ephemeral_holder_template": {}},
        },
    }

    # TB-1: Departments (Ed25519 role keys + isolated 32-byte HMAC secret per dept
    # + isolated Record Monitor read-export token hash per dept for IF-INT-01)
    monitor_export_tokens: dict[str, str] = {}
    monitor_hmac_audit_keys: dict[str, str] = {}
    for service, spec in DEPT_SPECS.items():
        org_id: str = spec["org_id"]
        dept_keys: list[dict[str, str]] = []
        for role in spec["roles"]:
            key_id = f"{org_id}:{role}:v1"
            priv_path = private_root / service / f"{role}.pem"
            pub_b64, _ = _generate_ed25519_pair(priv_path)
            dept_keys.append(
                {
                    "key_id": key_id,
                    "role": role,
                    "alg": "Ed25519",
                    "public_key_b64": pub_b64,
                }
            )
        # Isolated 32-byte HMAC-SHA256 secret (NEVER placed in public manifest!)
        hmac_secret = secrets.token_bytes(32)
        _write_private_bytes(private_root / service / "hmac_secret.key", hmac_secret)
        monitor_hmac_audit_keys[service] = base64.b64encode(hmac_secret).decode("ascii")

        # Isolated IF-INT-01 Record Monitor read-export token (hash-only in dept dir)
        export_token = secrets.token_urlsafe(32)
        export_token_sha256 = hashlib.sha256(export_token.encode("utf-8")).hexdigest()
        _write_private_bytes(
            private_root / service / "monitor_export_token.sha256",
            (export_token_sha256 + "\n").encode("ascii"),
        )
        monitor_export_tokens[service] = export_token

        manifest["trust_zones"]["TB-1"]["departments"][service] = {
            "org_id": org_id,
            "coverage_start_date": DEFAULT_COVERAGE_START_DATE,
            "allowed_event_types": spec["allowed_event_types"],
            "keys": dept_keys,
            "hmac_secret_present": True,
            "monitor_export_token_present": True,
        }

    _write_private_bytes(
        private_root / "tb3-record-monitor" / "export_tokens.json",
        (json.dumps(monitor_export_tokens, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    _write_private_bytes(
        private_root / "tb3-record-monitor" / "hmac_audit_keys.json",
        (json.dumps(monitor_hmac_audit_keys, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    # TB-2: BTL Operator + Onboarding Authority
    for role in ("operator", "onboarding_auth"):
        key_id = f"btl-operator:{role}:v1"
        priv_path = private_root / "tb2-btl" / f"{role}.pem"
        pub_b64, _ = _generate_ed25519_pair(priv_path)
        manifest["trust_zones"]["TB-2"]["btl_operator"][role] = {
            "key_id": key_id,
            "role": role,
            "alg": "Ed25519",
            "public_key_b64": pub_b64,
        }

    # TB-3: 3 Independent Witnesses (distinct Ed25519 keys + distinct operator bearer tokens)
    witness_operator_tokens: dict[str, str] = {}
    for witness_name in WITNESS_SERVICES:
        priv_path = private_root / witness_name / "witness.pem"
        pub_b64, raw_pub = _generate_ed25519_pair(priv_path)
        c2sp_id = _c2sp_witness_key_id(witness_name, raw_pub)

        # Distinct operator->witness bearer token: plaintext ONLY in TB-2 private dir;
        # SHA-256 hex digest ONLY in that witness's private dir (never in public manifest!).
        op_token = secrets.token_urlsafe(32)
        op_token_sha256 = hashlib.sha256(op_token.encode("utf-8")).hexdigest()
        _write_private_bytes(
            private_root / witness_name / "operator_token.sha256",
            (op_token_sha256 + "\n").encode("ascii"),
        )
        witness_operator_tokens[witness_name] = op_token

        manifest["trust_zones"]["TB-3"]["witnesses"][witness_name] = {
            "witness_name": witness_name,
            "key_id": f"{witness_name}:v1",
            "c2sp_key_id_hex": c2sp_id.hex(),
            "alg": "Ed25519",
            "public_key_b64": pub_b64,
            "operator_token_present": True,
        }

    # Write per-witness raw operator tokens strictly into TB-2 private dir (git-ignored)
    _write_private_bytes(
        private_root / "tb2-btl" / "witness_tokens.json",
        (json.dumps(witness_operator_tokens, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    # TB-4: Ephemeral holder template (demo fixture only; prod generates fresh per bundle)
    holder_priv_path = private_root / "tb4-holder-template" / "ephemeral_holder.pem"
    holder_pub_b64, _ = _generate_ed25519_pair(holder_priv_path)
    manifest["trust_zones"]["TB-4"]["ephemeral_holder_template"] = {
        "key_id": "holder-ephemeral:template:v1",
        "role": "holder",
        "alg": "Ed25519",
        "public_key_b64": holder_pub_b64,
        "note": "Template fixture only. Generate a fresh keypair per issued VC bundle.",
    }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    manifest = generate_dev_keys()
    dept_count = len(manifest["trust_zones"]["TB-1"]["departments"])
    witness_count = len(manifest["trust_zones"]["TB-3"]["witnesses"])
    print(
        f"Generated synthetic dev keys for {dept_count} depts, TB-2 operator, "
        f"{witness_count} witnesses, and TB-4 template."
    )
    print(f"Private material (git-ignored): {PRIVATE_ROOT}")
    print(f"Public-only manifest: {PUBLIC_MANIFEST_PATH}")


if __name__ == "__main__":
    main()
