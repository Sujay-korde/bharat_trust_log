"""Concurrent HTTP WitnessClient (TB-2 -> TB-3 COMP-08, IF-EXT-18).

Calls all configured independent witness services concurrently using
``httpx.AsyncClient`` with a short bounded timeout (default 2.0s) so a hung or
down witness never stalls BTL Core. Strictly verifies every returned C2SP
``tlog-cosignature`` v1.1.0 line against pinned public keys and deduplicates by
both witness name and 4-byte key ID.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import concurrent.futures
import time
from collections.abc import Mapping, Sequence
from typing import Any, Final

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from packages.btl_common.constants import WITNESS_CLOCK_SKEW_SEC
from packages.btl_crypto.c2sp_witness import parse_cosignature_line, verify_cosignature_line
from packages.btl_crypto.canonical import decode_ed25519_public_key
from packages.btl_crypto.errors import CosignatureError

_COSIGN_PATH: Final[str] = "/witness/v1/cosign"
_EM_DASH_PREFIX: Final[str] = "\u2014 "


def _normalize_cosign_url(raw_url: str) -> str:
    stripped = raw_url.strip().rstrip("/")
    if stripped.endswith(_COSIGN_PATH):
        return stripped
    return f"{stripped}{_COSIGN_PATH}"


def _extract_checkpoint_fields(checkpoint_text: str) -> tuple[str, int, str, bytes, int]:
    """Parse origin, tree_size, root_b64, raw root bytes, and timestamp_unix."""
    lines = checkpoint_text.rstrip("\n").split("\n")
    if len(lines) < 3:
        raise ValueError("Malformed checkpoint text: expected at least 3 lines.")
    origin = lines[0]
    tree_size = int(lines[1])
    root_b64 = lines[2]
    try:
        root_bytes = base64.b64decode(root_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError("Checkpoint root_hash_b64 is not valid base64.") from exc
    ts_unix = 0
    for ext in lines[3:]:
        if ext.startswith("time "):
            ts_unix = int(ext[5:])
            break
    if ts_unix == 0:
        ts_unix = int(time.time())
    return origin, tree_size, root_b64, root_bytes, ts_unix


class HttpWitnessClient:
    """Production-styled HTTP implementation of ``btl_core.log_engine.WitnessClient``."""

    def __init__(
        self,
        *,
        witness_urls: Sequence[str],
        pinned_witness_pubkeys: Mapping[str, Ed25519PublicKey | bytes | str],
        operator_tokens: Mapping[str, str] | None = None,
        default_operator_token: str | None = None,
        timeout_sec: float = 2.0,
        clock_skew_sec: int = WITNESS_CLOCK_SKEW_SEC,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive.")
        self._urls: tuple[str, ...] = tuple(
            u.strip().rstrip("/") for u in witness_urls if u.strip()
        )
        self._cosign_urls: tuple[str, ...] = tuple(_normalize_cosign_url(u) for u in self._urls)
        self._pinned_keys: dict[str, Ed25519PublicKey] = {
            name: decode_ed25519_public_key(pub) for name, pub in pinned_witness_pubkeys.items()
        }
        self._operator_tokens: dict[str, str] = dict(operator_tokens or {})
        self._default_token = default_operator_token
        self._timeout_sec = float(timeout_sec)
        self._clock_skew_sec = int(clock_skew_sec)
        self._transport = transport

    def _token_for_url(self, base_url: str, cosign_url: str) -> str | None:
        token = self._operator_tokens.get(base_url) or self._operator_tokens.get(cosign_url)
        if token:
            return token
        for key, val in self._operator_tokens.items():
            if key and key in base_url:
                return val
        return self._default_token

    def _verify_witness_latest_head(
        self,
        latest_body: Any,
        *,
        expected_origin: str,
        new_tree_size: int,
    ) -> int | None:
        """Verify pinned C2SP cosignature & origin on GET /witness/v1/latest before catch-up."""
        if not isinstance(latest_body, dict):
            return None
        w_name = latest_body.get("witness_name")
        w_origin = latest_body.get("origin")
        w_old_size = latest_body.get("tree_size")
        w_root_b64 = latest_body.get("root_hash_b64")
        w_ts = latest_body.get("timestamp_unix")
        w_cosig = latest_body.get("cosignature_line")
        if (
            not isinstance(w_name, str)
            or w_name not in self._pinned_keys
            or w_origin != expected_origin
            or not isinstance(w_old_size, int)
            or isinstance(w_old_size, bool)
            or not (0 < w_old_size < new_tree_size)
            or not isinstance(w_root_b64, str)
            or not isinstance(w_ts, int)
            or isinstance(w_ts, bool)
            or not isinstance(w_cosig, str)
        ):
            return None
        try:
            w_root_bytes = base64.b64decode(w_root_b64.encode("ascii"), validate=True)
            if len(w_root_bytes) != 32:
                return None
            verify_cosignature_line(
                line=w_cosig,
                expected_witness_name=w_name,
                pinned_pubkey=self._pinned_keys[w_name],
                posix_sec=w_ts,
                origin=w_origin,
                tree_size=w_old_size,
                root_hash=w_root_bytes,
                witness_now_sec=w_ts,
                max_clock_skew_sec=self._clock_skew_sec,
            )
        except (UnicodeEncodeError, binascii.Error, CosignatureError):
            return None
        return w_old_size

    async def _post_one(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        cosign_url: str,
        payload: dict[str, Any],
        tree_size: int,
        consistency_proof_fn: Any | None = None,
    ) -> str | None:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        token = self._token_for_url(base_url, cosign_url)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            response = await client.post(cosign_url, json=payload, headers=headers)
        except httpx.HTTPError:
            return None

        # Lagging witness catch-up (C2SP tlog-witness old_size negotiation):
        # On 409 INCONSISTENT_TREE or 400 INVALID_CONSISTENCY_PROOF (fresh witness),
        # query public GET /witness/v1/latest once and retry with the exact RFC 9162
        # SUBPROOF(witness_old_size, tree_size). Forged/forked trees still fail 409!
        if response.status_code in {400, 409} and consistency_proof_fn is not None:
            retry_proof: list[str] | None = None
            try:
                err_code = response.json().get("error_code", "")
            except ValueError:
                err_code = ""
            if response.status_code == 409 and err_code == "INCONSISTENT_TREE":
                try:
                    latest_resp = await client.get(f"{base_url}/witness/v1/latest")
                    if latest_resp.status_code == 200:
                        expected_origin, _, _, _, _ = _extract_checkpoint_fields(
                            str(payload["checkpoint_text"])
                        )
                        w_old_size = self._verify_witness_latest_head(
                            latest_resp.json(),
                            expected_origin=expected_origin,
                            new_tree_size=tree_size,
                        )
                        if w_old_size is not None:
                            retry_proof = list(consistency_proof_fn(w_old_size, tree_size))
                except (httpx.HTTPError, ValueError, RuntimeError):
                    retry_proof = None
            elif (
                response.status_code == 400
                and err_code == "INVALID_CONSISTENCY_PROOF"
                and payload.get("consistency_proof")
            ):
                try:
                    latest_resp = await client.get(f"{base_url}/witness/v1/latest")
                    if latest_resp.status_code == 404:
                        retry_proof = []
                except httpx.HTTPError:
                    retry_proof = None

            if retry_proof is not None:
                retry_payload = {**payload, "consistency_proof": retry_proof}
                try:
                    response = await client.post(cosign_url, json=retry_payload, headers=headers)
                except httpx.HTTPError:
                    return None

        if response.status_code != 200:
            return None
        try:
            body = response.json()
        except ValueError:
            return None
        if not isinstance(body, dict):
            return None
        cosig_line = body.get("cosignature_line")
        if not isinstance(cosig_line, str) or not cosig_line.startswith(_EM_DASH_PREFIX):
            return None
        return cosig_line

    async def _request_all_async(
        self,
        payload: dict[str, Any],
        tree_size: int,
        consistency_proof_fn: Any | None = None,
    ) -> list[str]:
        timeout = httpx.Timeout(self._timeout_sec)
        async with httpx.AsyncClient(timeout=timeout, transport=self._transport) as client:
            tasks = [
                self._post_one(
                    client,
                    base_url,
                    cosign_url,
                    payload,
                    tree_size,
                    consistency_proof_fn,
                )
                for base_url, cosign_url in zip(self._urls, self._cosign_urls, strict=True)
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
        out: list[str] = []
        for item in results:
            if isinstance(item, str):
                out.append(item)
        return out

    def _run_concurrent(
        self,
        payload: dict[str, Any],
        tree_size: int,
        consistency_proof_fn: Any | None = None,
    ) -> list[str]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(
                self._request_all_async(payload, tree_size, consistency_proof_fn)
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(
                asyncio.run,
                self._request_all_async(payload, tree_size, consistency_proof_fn),
            ).result()

    def request_cosign(
        self,
        checkpoint_text: str,
        operator_sig_line: str,
        tree_size: int,
        root_hash_b64: str,
        consistency_proof: list[str],
    ) -> list[str]:
        """Request cosignatures from all configured witnesses and verify against pinned keys."""
        return self.request_cosign_with_proof_fn(
            checkpoint_text=checkpoint_text,
            operator_sig_line=operator_sig_line,
            tree_size=tree_size,
            root_hash_b64=root_hash_b64,
            consistency_proof=consistency_proof,
            consistency_proof_fn=None,
        )

    def request_cosign_with_proof_fn(
        self,
        checkpoint_text: str,
        operator_sig_line: str,
        tree_size: int,
        root_hash_b64: str,
        consistency_proof: list[str],
        consistency_proof_fn: Any | None = None,
    ) -> list[str]:
        """Request cosignatures with optional thread-safe per-witness catch-up proof lookup."""
        if not self._urls:
            return []
        origin, parsed_size, parsed_root_b64, root_bytes, ts_unix = _extract_checkpoint_fields(
            checkpoint_text
        )
        if parsed_size != tree_size or parsed_root_b64 != root_hash_b64:
            raise ValueError("Checkpoint text fields do not match request parameters.")

        payload: dict[str, Any] = {
            "checkpoint_text": checkpoint_text,
            "operator_sig_line": operator_sig_line,
            "timestamp_unix": ts_unix,
            "consistency_proof": list(consistency_proof),
        }
        raw_lines = self._run_concurrent(payload, tree_size, consistency_proof_fn)

        # Cryptographically validate & deduplicate against pinned witness keys (fail-closed).
        verified_lines: list[str] = []
        seen_names: set[str] = set()
        seen_key_ids: set[bytes] = set()
        for line in raw_lines:
            try:
                parsed = parse_cosignature_line(line)
            except CosignatureError:
                continue
            pinned_pub = self._pinned_keys.get(parsed.witness_name)
            if pinned_pub is None:
                continue
            try:
                verified = verify_cosignature_line(
                    line=line,
                    expected_witness_name=parsed.witness_name,
                    pinned_pubkey=pinned_pub,
                    posix_sec=ts_unix,
                    origin=origin,
                    tree_size=tree_size,
                    root_hash=root_bytes,
                    witness_now_sec=ts_unix,
                    max_clock_skew_sec=self._clock_skew_sec,
                )
            except CosignatureError:
                continue
            if verified.witness_name not in seen_names and verified.key_id not in seen_key_ids:
                seen_names.add(verified.witness_name)
                seen_key_ids.add(verified.key_id)
                verified_lines.append(line)
        return verified_lines
