"""Real-crypto in-process mock WitnessClient for E2.2 checkpoint quorum tests.

Signs genuine C2SP tlog-cosignature v1.1.0 notes using 3 distinct Ed25519 keys
and verifies RFC 9162 consistency proofs against each witness's last head.
Never uses fake booleans.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from packages.btl_crypto.c2sp_witness import (
    sign_cosignature,
    validate_checkpoint_for_witness,
)
from packages.btl_crypto.canonical import public_key_raw_bytes
from packages.btl_crypto.merkle import EMPTY_ROOT


@dataclass
class _WitnessState:
    name: str
    private_key: Ed25519PrivateKey
    last_tree_size: int = 0
    last_root: bytes = EMPTY_ROOT
    last_timestamp: int = 0


@dataclass
class MockWitnessPool:
    """In-process 3-witness pool implementing ``btl_core.log_engine.WitnessClient``."""

    witnesses: list[_WitnessState] = field(default_factory=list)
    respond_count: int = 3
    duplicate_first: bool = False
    clock_provider: int | None = None
    _last_signed_lines: list[str] = field(default_factory=list)

    @classmethod
    def create_default(cls) -> MockWitnessPool:
        return cls(
            witnesses=[
                _WitnessState(name="witness-1", private_key=Ed25519PrivateKey.generate()),
                _WitnessState(name="witness-2", private_key=Ed25519PrivateKey.generate()),
                _WitnessState(name="witness-3", private_key=Ed25519PrivateKey.generate()),
            ]
        )

    @property
    def pinned_pubkeys_b64(self) -> dict[str, str]:
        return {
            w.name: base64.b64encode(public_key_raw_bytes(w.private_key.public_key())).decode(
                "ascii"
            )
            for w in self.witnesses
        }

    def request_cosign(
        self,
        checkpoint_text: str,
        operator_sig_line: str,
        tree_size: int,
        root_hash_b64: str,
        consistency_proof: list[str],
    ) -> list[str]:
        del operator_sig_line
        lines = checkpoint_text.rstrip("\n").split("\n")
        if len(lines) < 3:
            raise ValueError("Malformed checkpoint text.")
        origin = lines[0]
        parsed_size = int(lines[1])
        if parsed_size != tree_size or lines[2] != root_hash_b64:
            raise ValueError("Checkpoint text fields do not match arguments.")
        # Extract checkpoint timestamp from optional extension line if provided.
        checkpoint_ts = 0
        for ext in lines[3:]:
            if ext.startswith("time "):
                checkpoint_ts = int(ext.split(" ", 1)[1])
                break
        if checkpoint_ts == 0:
            checkpoint_ts = self.clock_provider or 1_700_000_000
        now_sec = self.clock_provider if self.clock_provider is not None else checkpoint_ts

        root_bytes = base64.b64decode(root_hash_b64.encode("ascii"), validate=True)
        path_bytes = [
            base64.b64decode(node.encode("ascii"), validate=True) for node in consistency_proof
        ]

        selected = self.witnesses[: self.respond_count]
        out: list[str] = []
        for w in selected:
            if w.last_tree_size > 0:
                validate_checkpoint_for_witness(
                    prev_tree_size=w.last_tree_size,
                    prev_root=w.last_root,
                    new_tree_size=tree_size,
                    new_root=root_bytes,
                    consistency_path=path_bytes,
                    checkpoint_ts=checkpoint_ts,
                    witness_now_sec=now_sec,
                )
            cosig = sign_cosignature(
                witness_name=w.name,
                private_key=w.private_key,
                posix_sec=checkpoint_ts,
                origin=origin,
                tree_size=tree_size,
                root_hash=root_bytes,
            )
            w.last_tree_size = tree_size
            w.last_root = root_bytes
            w.last_timestamp = checkpoint_ts
            out.append(cosig)

        if self.duplicate_first and out:
            out.append(out[0])
        self._last_signed_lines = list(out)
        return out
