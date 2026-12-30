/**
 * RFC 9162 Merkle tree hashing, inclusion proof verifier, and full dual-root
 * (fr & sr) consistency proof verifier matching packages/btl_crypto/merkle.py.
 *
 * - MTH({}) = SHA-256(b"")
 * - leaf_hash(d) = SHA-256(0x00 || d)
 * - node_hash(l, r) = SHA-256(0x01 || l || r)
 * - Enforces <= 2 * ceil(log2(secondSize)) consistency proof length (TEST-39 parity)
 */

import { concatBytes, constantTimeEqual, isBytes, sha256 } from "./encoding";
import { BtlCryptoError } from "./types";

export const HASH_LEN = 32;
const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

let cachedEmptyRoot: Uint8Array | null = null;

export async function emptyRoot(): Promise<Uint8Array> {
  if (cachedEmptyRoot === null) {
    cachedEmptyRoot = await sha256(new Uint8Array(0));
  }
  return cachedEmptyRoot;
}

export async function leafHash(data: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes(LEAF_PREFIX, data));
}

export async function nodeHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  if (left.length !== HASH_LEN || right.length !== HASH_LEN) {
    throw new BtlCryptoError("INVALID_NODE_HASH", "Interior node inputs must be 32-byte digests.");
  }
  return sha256(concatBytes(NODE_PREFIX, left, right));
}

function isStrictSafeNonNegativeInt(n: number): boolean {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

function isPowerOf2(n: number): boolean {
  return n > 0 && (n & (n - 1)) === 0;
}

/** Exact integer ceil(log2(n)) for safe positive integers (avoids float inaccuracy). */
export function ceilLog2(n: number): number {
  if (n <= 1) return 0;
  let k = 0;
  let p = 1;
  while (p < n) {
    p *= 2;
    k += 1;
  }
  return k;
}

/**
 * Verify RFC 9162 §2.1.3.2 inclusion proof. Returns false on any mismatch or malformed input.
 */
export async function verifyInclusionProof(
  leafBytes: Uint8Array,
  leafIndex: number,
  treeSize: number,
  auditPath: readonly Uint8Array[],
  expectedRoot: Uint8Array
): Promise<boolean> {
  if (!isBytes(leafBytes)) return false;
  if (!isStrictSafeNonNegativeInt(leafIndex) || !isStrictSafeNonNegativeInt(treeSize)) return false;
  if (treeSize <= 0 || leafIndex >= treeSize) return false;
  if (!isBytes(expectedRoot) || expectedRoot.length !== HASH_LEN) return false;

  const maxLen = ceilLog2(treeSize);
  if (auditPath.length > maxLen) return false;
  for (const elem of auditPath) {
    if (!isBytes(elem) || elem.length !== HASH_LEN) return false;
  }

  let fn = leafIndex;
  let sn = treeSize - 1;
  let acc = await leafHash(leafBytes);

  for (const sibling of auditPath) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      acc = await nodeHash(sibling, acc);
      while (fn !== 0 && (fn & 1) === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      acc = await nodeHash(acc, sibling);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  return sn === 0 && constantTimeEqual(acc, expectedRoot);
}

/**
 * Verify RFC 9162 §2.1.4.2 dual-root (fr & sr) consistency proof.
 * Rejects empty/zero-size mismatches, m > n, oversized paths (> 2*ceil(log2(n))),
 * malformed/trailing hashes, and fake (4 -> 8) paths (TEST-39 parity).
 */
export async function verifyConsistencyProof(
  firstSize: number,
  secondSize: number,
  firstRoot: Uint8Array,
  secondRoot: Uint8Array,
  consistencyPath: readonly Uint8Array[]
): Promise<boolean> {
  if (!isStrictSafeNonNegativeInt(firstSize) || !isStrictSafeNonNegativeInt(secondSize)) {
    return false;
  }
  if (secondSize < firstSize) return false;
  if (!isBytes(firstRoot) || firstRoot.length !== HASH_LEN) return false;
  if (!isBytes(secondRoot) || secondRoot.length !== HASH_LEN) return false;
  for (const elem of consistencyPath) {
    if (!isBytes(elem) || elem.length !== HASH_LEN) return false;
  }

  if (firstSize === 0) {
    if (consistencyPath.length !== 0) return false;
    const empty = await emptyRoot();
    if (!constantTimeEqual(firstRoot, empty)) return false;
    return secondSize !== 0 || constantTimeEqual(secondRoot, empty);
  }

  if (firstSize === secondSize) {
    return consistencyPath.length === 0 && constantTimeEqual(firstRoot, secondRoot);
  }

  const maxLen = 2 * ceilLog2(secondSize);
  if (consistencyPath.length === 0 || consistencyPath.length > maxLen) return false;

  const path = isPowerOf2(firstSize) ? [firstRoot, ...consistencyPath] : [...consistencyPath];

  let fn = firstSize - 1;
  let sn = secondSize - 1;

  while ((fn & 1) === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  let fr = path[0]!;
  let sr = path[0]!;

  for (let i = 1; i < path.length; i += 1) {
    const elem = path[i]!;
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = await nodeHash(elem, fr);
      sr = await nodeHash(elem, sr);
      while (fn !== 0 && (fn & 1) === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      sr = await nodeHash(sr, elem);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }

  return (
    sn === 0 &&
    constantTimeEqual(fr, firstRoot) &&
    constantTimeEqual(sr, secondRoot)
  );
}
