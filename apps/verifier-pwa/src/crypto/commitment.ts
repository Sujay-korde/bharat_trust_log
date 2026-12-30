/**
 * BTL:v1 salted SHA-256 record commitments, HMAC-SHA256 uniqueness tag helper,
 * and holder_pubkey_sha256 binding helper (AUDIT-01 parity). Zero network calls.
 */

import {
  base64ToBytesStrict,
  bytesToHex,
  concatBytes,
  constantTimeEqualStr,
  isBytes,
  sha256,
  toArrayBuffer,
  utf8Encode,
} from "./encoding";
import { canonicalize } from "./rfc8785";
import { BtlCryptoError } from "./types";

export const COMMITMENT_DOMAIN_TAG = utf8Encode("BTL:v1");
export const NONCE_BYTE_LEN = 32;
export const SHA256_PREFIXED_RE = /^sha256:[0-9a-f]{64}$/;
export const HMAC_SHA256_PREFIXED_RE = /^hmac-sha256:[0-9a-f]{64}$/;

export async function computeCommitment(
  docBytesOrObj: Uint8Array | Record<string, unknown> | unknown[],
  nonce: Uint8Array
): Promise<string> {
  if (!isBytes(nonce) || nonce.length !== NONCE_BYTE_LEN) {
    throw new BtlCryptoError(
      "INVALID_NONCE_LENGTH",
      `Nonce must be exactly ${NONCE_BYTE_LEN} raw bytes.`
    );
  }
  const docBytes = isBytes(docBytesOrObj) ? docBytesOrObj : canonicalize(docBytesOrObj);
  const docDigest = await sha256(docBytes);
  const commitmentDigest = await sha256(concatBytes(COMMITMENT_DOMAIN_TAG, nonce, docDigest));
  return `sha256:${bytesToHex(commitmentDigest)}`;
}

export async function verifyCommitment(
  docBytesOrObj: Uint8Array | Record<string, unknown> | unknown[],
  nonce: Uint8Array,
  expectedCommitment: string
): Promise<boolean> {
  if (!isBytes(nonce) || nonce.length !== NONCE_BYTE_LEN) {
    return false;
  }
  if (typeof expectedCommitment !== "string" || !SHA256_PREFIXED_RE.test(expectedCommitment)) {
    return false;
  }
  try {
    const computed = await computeCommitment(docBytesOrObj, nonce);
    return constantTimeEqualStr(computed, expectedCommitment);
  } catch {
    return false;
  }
}

/**
 * Compute holder_pubkey_sha256 = "sha256:" + lowercase hex SHA-256(raw_32b_pubkey).
 * Matches AUDIT-01 / ADR-02 Option B in workflows.py.
 */
export async function computeHolderPubkeySha256(
  rawOrBase64Pubkey: Uint8Array | string
): Promise<string> {
  const raw = isBytes(rawOrBase64Pubkey)
    ? rawOrBase64Pubkey
    : base64ToBytesStrict(rawOrBase64Pubkey);
  if (raw.length !== 32) {
    throw new BtlCryptoError("INVALID_HOLDER_KEY", "Holder public key must be 32 raw bytes.");
  }
  const digest = await sha256(raw);
  return `sha256:${bytesToHex(digest)}`;
}

export function normalizeUniquenessKey(rawKey: string): string {
  if (typeof rawKey !== "string" || rawKey.includes("\x00")) {
    throw new BtlCryptoError("INVALID_UNIQUENESS_KEY", "Invalid uniqueness key.");
  }
  const normalized = rawKey.normalize("NFC").trim().toLowerCase();
  if (normalized.length === 0) {
    throw new BtlCryptoError("EMPTY_UNIQUENESS_KEY", "Uniqueness key must not be empty.");
  }
  return normalized;
}

/** Display/parity helper for HMAC-SHA256 uniqueness tags (Web Crypto API). */
export async function computeUniquenessTag(
  hmacSecret: Uint8Array,
  rawKey: string
): Promise<string> {
  if (!isBytes(hmacSecret) || hmacSecret.length === 0) {
    throw new BtlCryptoError("INVALID_HMAC_SECRET", "HMAC secret must be non-empty bytes.");
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new BtlCryptoError("WEB_CRYPTO_UNAVAILABLE", "Web Crypto API unavailable.");
  }
  const normalized = normalizeUniquenessKey(rawKey);
  const cryptoKey = await subtle.importKey(
    "raw",
    toArrayBuffer(hmacSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await subtle.sign("HMAC", cryptoKey, toArrayBuffer(utf8Encode(normalized)));
  return `hmac-sha256:${bytesToHex(new Uint8Array(mac))}`;
}

export function formatShortHash(value: string | null | undefined, keep = 10): string {
  if (!value) return "—";
  if (value.length <= keep * 2 + 4) return value;
  return `${value.slice(0, keep + 7)}…${value.slice(-keep)}`;
}
