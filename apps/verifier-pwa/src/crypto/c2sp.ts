/**
 * C2SP tlog-cosignature v1.1.0 formatting, parsing, and pinned witness quorum verifier.
 * Matches packages/btl_crypto/c2sp_witness.py byte-for-byte. Zero network calls.
 *
 * - Exact LF-terminated 5-line signing body:
 *     cosignature/v1
 *     time {posix_sec}
 *     {origin}
 *     {tree_size}
 *     {root_hash_b64}
 *     [extension_lines...]
 * - 4-byte key ID: SHA-256(witness_name_utf8 || 0x0a || 0x04 || raw_32b_pubkey)[0..4]
 * - 72-byte timestamped_signature: uint64_be(posix_sec) || raw_64b_ed25519_sig
 * - Signed-note line: "— {witness_name} " + base64(key_id || timestamped_signature)
 */

import * as ed from "@noble/ed25519";
import {
  base64ToBytesStrict,
  bytesToBase64,
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  isBytes,
  sha256,
  utf8Encode,
} from "./encoding";
import { HASH_LEN } from "./merkle";
import { BtlCryptoError, type PinnedWitness } from "./types";

const EM_DASH_PREFIX = "\u2014 ";
const KEY_ID_LEN = 4;
const TIMESTAMP_LEN = 8;
const SIG_LEN = 64;
const COSIG_BLOB_LEN = KEY_ID_LEN + TIMESTAMP_LEN + SIG_LEN; // 76 bytes
const ED25519_PUB_LEN = 32;
const ASCII_UINT_RE = /^(?:0|[1-9][0-9]*)$/;
const UINT64_MAX = (1n << 64n) - 1n;

export const DEFAULT_WITNESS_CLOCK_SKEW_SEC = 300;

export interface ParsedCosignature {
  witnessName: string;
  keyId: Uint8Array;
  timestampBigInt: bigint;
  timestamp: number;
  signature: Uint8Array;
}

function validateAsciiUint(value: number | string | bigint, fieldName: string): bigint {
  if (typeof value === "boolean") {
    throw new BtlCryptoError("INVALID_UNSIGNED_INT", `${fieldName} must be an integer.`);
  }
  let big: bigint;
  if (typeof value === "bigint") {
    big = value;
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new BtlCryptoError("INVALID_UNSIGNED_INT", `${fieldName} must be a non-negative safe integer.`);
    }
    big = BigInt(value);
  } else if (typeof value === "string" && ASCII_UINT_RE.test(value)) {
    big = BigInt(value);
  } else {
    throw new BtlCryptoError(
      "INVALID_UNSIGNED_INT",
      `${fieldName} must be an ASCII decimal integer without leading zeros.`
    );
  }
  if (big < 0n || big > UINT64_MAX) {
    throw new BtlCryptoError("INVALID_UNSIGNED_INT", `${fieldName} exceeds uint64 range.`);
  }
  return big;
}

function validateLineText(value: string, fieldName: string, allowWhitespace = true): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new BtlCryptoError("INVALID_LINE_TEXT", `${fieldName} must be a non-empty string.`);
  }
  if (value.includes("\n") || value.includes("\r") || value.includes("\x00")) {
    throw new BtlCryptoError("INVALID_LINE_TEXT", `${fieldName} contains disallowed control chars.`);
  }
  if (!allowWhitespace && /\s/.test(value)) {
    throw new BtlCryptoError("INVALID_WITNESS_NAME", `${fieldName} must not contain whitespace.`);
  }
  return value;
}

export function formatCheckpointBody(
  origin: string,
  treeSize: number | string | bigint,
  rootHash: Uint8Array,
  extensionLines: readonly string[] = []
): Uint8Array {
  const cleanOrigin = validateLineText(origin, "origin", true);
  const cleanSize = validateAsciiUint(treeSize, "tree_size");
  if (!isBytes(rootHash) || rootHash.length !== HASH_LEN) {
    throw new BtlCryptoError("INVALID_ROOT_HASH", "root_hash must be 32 raw bytes.");
  }
  const cleanExts = extensionLines.map((line) => validateLineText(line, "extension_line", true));
  const lines = [cleanOrigin, cleanSize.toString(10), bytesToBase64(rootHash), ...cleanExts];
  return utf8Encode(lines.join("\n") + "\n");
}

export function formatCosignatureBody(
  posixSec: number | string | bigint,
  origin: string,
  treeSize: number | string | bigint,
  rootHash: Uint8Array,
  extensionLines: readonly string[] = []
): Uint8Array {
  const cleanTs = validateAsciiUint(posixSec, "posix_sec");
  const cleanOrigin = validateLineText(origin, "origin", true);
  const cleanSize = validateAsciiUint(treeSize, "tree_size");
  if (!isBytes(rootHash) || rootHash.length !== HASH_LEN) {
    throw new BtlCryptoError("INVALID_ROOT_HASH", "root_hash must be 32 raw bytes.");
  }
  const cleanExts = extensionLines.map((line) => validateLineText(line, "extension_line", true));
  const lines = [
    "cosignature/v1",
    `time ${cleanTs.toString(10)}`,
    cleanOrigin,
    cleanSize.toString(10),
    bytesToBase64(rootHash),
    ...cleanExts,
  ];
  return utf8Encode(lines.join("\n") + "\n");
}

export async function computeC2spKeyId(
  witnessName: string,
  rawPubkey: Uint8Array
): Promise<Uint8Array> {
  const cleanName = validateLineText(witnessName, "witness_name", false);
  if (!isBytes(rawPubkey) || rawPubkey.length !== ED25519_PUB_LEN) {
    throw new BtlCryptoError("INVALID_WITNESS_KEY", "Witness public key must be 32 raw bytes.");
  }
  const digest = await sha256(
    concatBytes(utf8Encode(cleanName), new Uint8Array([0x0a, 0x04]), rawPubkey)
  );
  return digest.slice(0, KEY_ID_LEN);
}

export function parseCosignatureLine(line: string): ParsedCosignature {
  if (typeof line !== "string" || line.includes("\n") || line.includes("\r")) {
    throw new BtlCryptoError("MALFORMED_COSIG_LINE", "Cosignature line must be a single line.");
  }
  if (!line.startsWith(EM_DASH_PREFIX)) {
    throw new BtlCryptoError(
      "MALFORMED_COSIG_LINE",
      "Cosignature line must begin with em-dash U+2014 and space."
    );
  }
  const rest = line.slice(EM_DASH_PREFIX.length);
  const parts = rest.split(" ");
  if (parts.length !== 2) {
    throw new BtlCryptoError(
      "MALFORMED_COSIG_LINE",
      "Cosignature line must contain witness name and base64 payload."
    );
  }
  const witnessName = validateLineText(parts[0]!, "witness_name", false);
  const b64Blob = parts[1]!;
  if (b64Blob.length === 0) {
    throw new BtlCryptoError("MALFORMED_COSIG_LINE", "Cosignature base64 payload is empty.");
  }
  const blob = base64ToBytesStrict(b64Blob);
  if (blob.length !== COSIG_BLOB_LEN) {
    throw new BtlCryptoError(
      "INVALID_COSIG_LENGTH",
      "Cosignature payload must decode canonically to 76 bytes."
    );
  }
  const keyId = blob.slice(0, KEY_ID_LEN);
  const view = new DataView(blob.buffer, blob.byteOffset + KEY_ID_LEN, TIMESTAMP_LEN);
  const timestampBigInt = view.getBigUint64(0, false);
  const timestamp =
    timestampBigInt <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(timestampBigInt) : -1;
  const signature = blob.slice(KEY_ID_LEN + TIMESTAMP_LEN);
  return { witnessName, keyId, timestampBigInt, timestamp, signature };
}

export async function verifyCosignatureLine(
  line: string,
  expectedWitnessName: string,
  pinnedPubkeyBytes: Uint8Array,
  posixSec: number | string | bigint,
  origin: string,
  treeSize: number | string | bigint,
  rootHash: Uint8Array,
  extensionLines: readonly string[] = [],
  options?: {
    witnessNowSec?: number;
    maxClockSkewSec?: number;
  }
): Promise<ParsedCosignature> {
  const parsed = parseCosignatureLine(line);
  if (parsed.witnessName !== expectedWitnessName) {
    throw new BtlCryptoError(
      "WITNESS_NAME_MISMATCH",
      "Cosignature witness name does not match expected pinned witness."
    );
  }
  const cleanTs = validateAsciiUint(posixSec, "posix_sec");
  if (parsed.timestampBigInt !== cleanTs) {
    throw new BtlCryptoError(
      "COSIG_TIMESTAMP_MISMATCH",
      "Cosignature binary timestamp does not match signed body time."
    );
  }
  if (options?.witnessNowSec !== undefined) {
    const cleanNow = validateAsciiUint(options.witnessNowSec, "witness_now_sec");
    const maxSkew = BigInt(options.maxClockSkewSec ?? DEFAULT_WITNESS_CLOCK_SKEW_SEC);
    const diff = cleanTs >= cleanNow ? cleanTs - cleanNow : cleanNow - cleanTs;
    if (diff > maxSkew) {
      throw new BtlCryptoError(
        "CLOCK_SKEW_EXCEEDED",
        "Cosignature timestamp exceeds allowed clock skew."
      );
    }
  }

  const expectedKeyId = await computeC2spKeyId(expectedWitnessName, pinnedPubkeyBytes);
  if (!constantTimeEqual(parsed.keyId, expectedKeyId)) {
    throw new BtlCryptoError(
      "WITNESS_KEY_ID_MISMATCH",
      "Cosignature key ID does not match pinned witness key."
    );
  }

  const body = formatCosignatureBody(cleanTs, origin, treeSize, rootHash, extensionLines);
  let ok = false;
  try {
    ok = await ed.verifyAsync(parsed.signature, body, pinnedPubkeyBytes);
  } catch {
    ok = false;
  }
  if (!ok) {
    throw new BtlCryptoError(
      "INVALID_COSIG_SIGNATURE",
      "Witness Ed25519 cosignature verification failed."
    );
  }
  return parsed;
}

export async function verifyWitnessQuorum(
  cosignatureLines: readonly string[],
  pinnedWitnesses: Record<string, PinnedWitness>,
  origin: string,
  treeSize: number | string | bigint,
  rootHash: Uint8Array,
  extensionLines: readonly string[] = [],
  options?: {
    expectedBodyTime?: number | string | bigint;
    witnessNowSec?: number;
    minQuorum?: number;
    maxClockSkewSec?: number;
  }
): Promise<string[]> {
  const minQuorum = options?.minQuorum ?? 2;
  if (!Number.isSafeInteger(minQuorum) || minQuorum < 1) {
    throw new BtlCryptoError("INVALID_QUORUM", "Minimum witness quorum must be >= 1.");
  }

  const validNames = new Set<string>();
  const seenKeyIds = new Set<string>();
  const orderedNames: string[] = [];

  for (const line of cosignatureLines) {
    let parsed: ParsedCosignature;
    try {
      parsed = parseCosignatureLine(line);
    } catch {
      continue;
    }
    const pinned = Object.hasOwn(pinnedWitnesses, parsed.witnessName)
      ? pinnedWitnesses[parsed.witnessName]
      : undefined;
    if (!pinned) {
      continue;
    }

    let pubBytes: Uint8Array;
    try {
      pubBytes = base64ToBytesStrict(pinned.public_key_b64);
    } catch {
      continue;
    }
    const bodyTs = options?.expectedBodyTime ?? parsed.timestampBigInt;
    try {
      const verifyOpts =
        options?.witnessNowSec !== undefined || options?.maxClockSkewSec !== undefined
          ? {
              ...(options.witnessNowSec !== undefined
                ? { witnessNowSec: options.witnessNowSec }
                : {}),
              ...(options.maxClockSkewSec !== undefined
                ? { maxClockSkewSec: options.maxClockSkewSec }
                : {}),
            }
          : undefined;
      const verified = await verifyCosignatureLine(
        line,
        parsed.witnessName,
        pubBytes,
        bodyTs,
        origin,
        treeSize,
        rootHash,
        extensionLines,
        verifyOpts
      );
      const keyIdHex = bytesToHex(verified.keyId);
      if (!validNames.has(verified.witnessName) && !seenKeyIds.has(keyIdHex)) {
        validNames.add(verified.witnessName);
        seenKeyIds.add(keyIdHex);
        orderedNames.push(verified.witnessName);
      }
    } catch {
      continue;
    }
  }

  if (orderedNames.length < minQuorum) {
    throw new BtlCryptoError(
      "WITNESS_QUORUM_NOT_MET",
      `Checkpoint requires at least ${minQuorum} distinct valid pinned witnesses (got ${orderedNames.length}).`
    );
  }
  return orderedNames;
}
