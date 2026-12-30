"""Generate deterministic golden cross-language crypto vectors for Phase E4 PWA.

Writes ``tests/vectors/btl_e4_golden_vectors.json`` using fixed synthetic seeds
(ZERO real keys, ZERO real PII; NF02/NF05) so the TypeScript @noble/ed25519
offline verifier can prove byte-exact parity against Python across:
- RFC 8785 JCS canonical envelope
- BTL:v1 nonce commitment
- HMAC-SHA256 normalized uniqueness_tag
- RFC 9162 Merkle root, inclusion proof, and dual-root consistency proof
- C2SP tlog-cosignature v1.1.0 checkpoint + 2-of-3 witness cosignatures
- W3C VC 2.0 eddsa-jcs-2022 proof bundle (DM-12)
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from packages.btl_crypto.c2sp_witness import (  # noqa: E402
    compute_c2sp_key_id,
    format_checkpoint_body,
    format_cosignature_body,
    sign_cosignature,
)
from packages.btl_crypto.canonical import (  # noqa: E402
    canonicalize,
    public_key_raw_bytes,
    sign_envelope_role,
)
from packages.btl_crypto.commitment import (  # noqa: E402
    compute_commitment,
    compute_uniqueness_tag,
)
from packages.btl_crypto.merkle import MerkleTree  # noqa: E402
from packages.btl_crypto.vc_eddsa_jcs import assemble_proof_bundle, create_proof  # noqa: E402


def _det_ed25519(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"BTL-SYNTH-E4-VECTOR:{label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def _pub_b64(priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(public_key_raw_bytes(priv.public_key())).decode("ascii")


def main() -> None:
    prep = _det_ed25519("preparer")
    appr = _det_ed25519("approver")
    op = _det_ed25519("operator")
    holder = _det_ed25519("holder")
    w1 = _det_ed25519("witness-1")
    w2 = _det_ed25519("witness-2")
    w3 = _det_ed25519("witness-3")

    nonce = hashlib.sha256(b"BTL-SYNTH-E4-NONCE-01").digest()
    hmac_secret = hashlib.sha256(b"BTL-SYNTH-E4-HMAC-KEY-01").digest()
    origin = "btl.demo.local/log/v1"
    ts_unix = 1798627200  # 2026-12-30T10:40:00Z
    issued_at = "2026-12-30T10:40:00Z"

    holder_pub_b64 = _pub_b64(holder)
    holder_pub_sha256 = (
        "sha256:" + hashlib.sha256(public_key_raw_bytes(holder.public_key())).hexdigest()
    )
    vc_unsecured = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://btl.demo/contexts/v1",
        ],
        "id": "urn:btl:cert:e4-vector-01:v1",
        "type": ["VerifiableCredential", "SyntheticGovRecord"],
        "issuer": "urn:btl:dept:mh-revenue-demo",
        "validFrom": issued_at,
        "credentialSubject": {
            "id": "urn:btl:cert:e4-vector-01",
            "recordType": "income_certificate",
            "version": 1,
            "syntheticClaims": {"band": "SYNTH_BAND_A", "cohort": 42},
            "holderPublicKeyB64": holder_pub_b64,
        },
    }
    vc_doc = create_proof(
        vc_unsecured,
        {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": "urn:btl:dept:mh-revenue-demo#mh-revenue-demo:approver:v1",
            "proofPurpose": "assertionMethod",
            "created": issued_at,
        },
        appr,
    )
    commitment = compute_commitment(vc_doc, nonce)
    u_tag = compute_uniqueness_tag(hmac_secret, "  Parcel-MH-42  ")

    base_env = {
        "specversion": "1.0",
        "id": "evt-e4-vector-01",
        "source": "urn:btl:dept:mh-revenue-demo",
        "type": "gov.record.issued",
        "subject": "urn:btl:cert:e4-vector-01",
        "time": issued_at,
        "datacontenttype": "application/json",
        "data": {
            "schema_version": "1.0",
            "issuer_id": "mh-revenue-demo",
            "decision_time": issued_at,
            "submission_time": issued_at,
            "submission_class": "NORMAL",
            "coverage_start_date": "2026-12-30",
            "record_type": "income_certificate",
            "record_commitment": commitment,
            "uniqueness_tag": u_tag,
            "holder_pubkey_sha256": holder_pub_sha256,
            "record_version": 1,
            "previous_event_id": None,
        },
    }
    signed_env = {
        **base_env,
        "signatures": [
            sign_envelope_role(
                base_env, role="preparer", key_id="mh-revenue-demo:preparer:v1", private_key=prep
            ),
            sign_envelope_role(
                base_env, role="approver", key_id="mh-revenue-demo:approver:v1", private_key=appr
            ),
        ],
    }
    canon_env_bytes = canonicalize(signed_env)

    # 7-leaf Merkle tree matching RFC 9162 consistency proof jump 3 -> 7
    tree = MerkleTree()
    tree.append(canon_env_bytes)
    for idx in range(1, 7):
        tree.append(f'{{"synthetic_leaf":{idx}}}'.encode())
    root_3 = tree.root(3)
    root_7 = tree.root(7)
    inc_proof_0_7 = tree.inclusion_proof(0, 7)
    cons_proof_3_7 = tree.consistency_proof(3, 7)

    cp_text = format_checkpoint_body(origin, 7, root_7, ()).decode("utf-8")
    cosig_body = format_cosignature_body(ts_unix, origin, 7, root_7, ()).decode("utf-8")
    cosig_w1 = sign_cosignature("tb3-witness-1", w1, ts_unix, origin, 7, root_7)
    cosig_w2 = sign_cosignature("tb3-witness-2", w2, ts_unix, origin, 7, root_7)
    bundle = assemble_proof_bundle(
        origin=origin,
        event=signed_env,
        nonce=nonce,
        record_doc=vc_doc,
        leaf_index=0,
        tree_size=7,
        root_hash=root_7,
        inclusion_proof=inc_proof_0_7,
        checkpoint_ts=ts_unix,
        witness_cosigs=[cosig_w1, cosig_w2],
        pinned_witnesses={
            "tb3-witness-1": w1.public_key(),
            "tb3-witness-2": w2.public_key(),
            "tb3-witness-3": w3.public_key(),
        },
        operator_signing_key=op,
        operator_key_id="btl-operator:operator:v1",
        created_utc=issued_at,
        holder_pubkey_b64=holder_pub_b64,
    )

    out_obj = {
        "schema_version": "1.0",
        "synthetic_demo_only": True,
        "note": "Deterministic synthetic vectors for E4 TypeScript @noble/ed25519 parity.",
        "pinned_public_keys": {
            "preparer": _pub_b64(prep),
            "approver": _pub_b64(appr),
            "operator": _pub_b64(op),
            "holder": holder_pub_b64,
            "witnesses": {
                "tb3-witness-1": {
                    "public_key_b64": _pub_b64(w1),
                    "c2sp_key_id_hex": compute_c2sp_key_id("tb3-witness-1", w1.public_key()).hex(),
                },
                "tb3-witness-2": {
                    "public_key_b64": _pub_b64(w2),
                    "c2sp_key_id_hex": compute_c2sp_key_id("tb3-witness-2", w2.public_key()).hex(),
                },
                "tb3-witness-3": {
                    "public_key_b64": _pub_b64(w3),
                    "c2sp_key_id_hex": compute_c2sp_key_id("tb3-witness-3", w3.public_key()).hex(),
                },
            },
        },
        "jcs_canonical_event_utf8": canon_env_bytes.decode("utf-8"),
        "commitment": {
            "domain_tag_utf8": "BTL:v1",
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "expected_commitment": commitment,
            "holder_pubkey_sha256": holder_pub_sha256,
        },
        "hmac_uniqueness_tag": {
            "normalized_input": "parcel-mh-42",
            "raw_input": "  Parcel-MH-42  ",
            "hmac_secret_b64": base64.b64encode(hmac_secret).decode("ascii"),
            "expected_tag": u_tag,
        },
        "merkle_rfc9162": {
            "leaf_index": 0,
            "old_size": 3,
            "new_size": 7,
            "root_3_b64": base64.b64encode(root_3).decode("ascii"),
            "root_7_b64": base64.b64encode(root_7).decode("ascii"),
            "inclusion_proof_0_7_b64": [base64.b64encode(h).decode("ascii") for h in inc_proof_0_7],
            "consistency_proof_3_7_b64": [
                base64.b64encode(h).decode("ascii") for h in cons_proof_3_7
            ],
        },
        "c2sp_v110": {
            "origin": origin,
            "timestamp_unix": ts_unix,
            "checkpoint_text": cp_text,
            "cosignature_body": cosig_body,
            "cosignature_lines": [cosig_w1, cosig_w2],
        },
        "vc_document": vc_doc,
        "proof_bundle_dm12": bundle,
    }
    out_path = REPO_ROOT / "tests" / "vectors" / "btl_e4_golden_vectors.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote golden E4 crypto vectors to {out_path}")


if __name__ == "__main__":
    main()
