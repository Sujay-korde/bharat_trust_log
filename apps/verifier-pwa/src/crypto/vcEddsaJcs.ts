/**
 * W3C VC 2.0 DataIntegrityProof (eddsa-jcs-2022) verifier & Base58-BTC Multibase codec.
 * Matches packages/btl_crypto/vc_eddsa_jcs.py byte-for-byte. Zero network calls.
 *
 * - Context-injection defense: secured_doc["@context"] must start with exact proof["@context"]
 * - Base58-BTC Multibase ('z' prefix) decoding/encoding
 * - hashData = SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsecuredDoc))
 */

import * as ed from "@noble/ed25519";
import { concatBytes, isBytes, sha256 } from "./encoding";
import { canonicalize, canonicalizeJsonString } from "./rfc8785";
import { isPlainObject } from "./safeJson";
import { BtlCryptoError } from "./types";

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map<string, number>();
for (let i = 0; i < B58_ALPHABET.length; i += 1) {
  B58_MAP.set(B58_ALPHABET[i]!, i);
}

const REQUIRED_PROOF_TYPE = "DataIntegrityProof";
const REQUIRED_CRYPTOSUITE = "eddsa-jcs-2022";
const ED25519_SIG_LEN = 64;

export function base58btcEncode(data: Uint8Array): string {
  if (data.length === 0) return "";
  let leadingZeros = 0;
  while (leadingZeros < data.length && data[leadingZeros] === 0) {
    leadingZeros += 1;
  }
  let value = 0n;
  for (let i = 0; i < data.length; i += 1) {
    value = value * 256n + BigInt(data[i]!);
  }
  const chars: string[] = [];
  while (value > 0n) {
    const rem = Number(value % 58n);
    value /= 58n;
    chars.push(B58_ALPHABET[rem]!);
  }
  return "1".repeat(leadingZeros) + chars.reverse().join("");
}

export function base58btcDecode(text: string): Uint8Array {
  if (typeof text !== "string") {
    throw new BtlCryptoError("INVALID_MULTIBASE", "Base58 input must be a string.");
  }
  if (text.length === 0) return new Uint8Array(0);
  let leadingZeros = 0;
  while (leadingZeros < text.length && text[leadingZeros] === "1") {
    leadingZeros += 1;
  }
  let value = 0n;
  for (let i = 0; i < text.length; i += 1) {
    const digit = B58_MAP.get(text[i]!);
    if (digit === undefined) {
      throw new BtlCryptoError("INVALID_MULTIBASE", "Invalid character in base58-btc string.");
    }
    value = value * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[leadingZeros + i] = bytes[i]!;
  }
  return out;
}

export function multibaseEncodeB58btc(data: Uint8Array): string {
  return "z" + base58btcEncode(data);
}

export function multibaseDecodeB58btc(value: string): Uint8Array {
  if (typeof value !== "string" || value.length < 2 || !value.startsWith("z")) {
    throw new BtlCryptoError(
      "INVALID_MULTIBASE",
      "proofValue must use base58-btc Multibase ('z' prefix)."
    );
  }
  return base58btcDecode(value.slice(1));
}

function asContextList(ctx: unknown): unknown[] {
  if (typeof ctx === "string") return [ctx];
  if (Array.isArray(ctx)) return ctx;
  throw new BtlCryptoError("INVALID_CONTEXT", "@context must be a string or array.");
}

export async function verifyDataIntegrityProof(
  securedDoc: unknown,
  publicKeyBytes: Uint8Array
): Promise<boolean> {
  if (!isPlainObject(securedDoc)) return false;
  const proof = securedDoc.proof;
  if (!isPlainObject(proof)) return false;
  if (proof.type !== REQUIRED_PROOF_TYPE || proof.cryptosuite !== REQUIRED_CRYPTOSUITE) {
    return false;
  }
  if (typeof proof.proofValue !== "string") return false;
  if (!isBytes(publicKeyBytes) || publicKeyBytes.length !== 32) return false;

  try {
    // Context-injection defense per W3C VC-DI-EdDSA (eddsa-jcs-2022)
    const docHasCtx = Object.hasOwn(securedDoc, "@context");
    const proofHasCtx = Object.hasOwn(proof, "@context");
    if (docHasCtx !== proofHasCtx) {
      return false;
    }
    if (docHasCtx && proofHasCtx) {
      const docCtx = asContextList(securedDoc["@context"]);
      const proofCtx = asContextList(proof["@context"]);
      if (docCtx.length < proofCtx.length) {
        return false;
      }
      for (let i = 0; i < proofCtx.length; i += 1) {
        if (canonicalizeJsonString(docCtx[i]) !== canonicalizeJsonString(proofCtx[i])) {
          return false;
        }
      }
    }

    const sigBytes = multibaseDecodeB58btc(proof.proofValue);
    if (sigBytes.length !== ED25519_SIG_LEN) {
      return false;
    }

    const unsecuredDoc: Record<string, unknown> = {};
    for (const key of Object.keys(securedDoc)) {
      if (key !== "proof") {
        unsecuredDoc[key] = securedDoc[key];
      }
    }
    const proofConfig: Record<string, unknown> = {};
    for (const key of Object.keys(proof)) {
      if (key !== "proofValue") {
        proofConfig[key] = proof[key];
      }
    }

    const configHash = await sha256(canonicalize(proofConfig));
    const docHash = await sha256(canonicalize(unsecuredDoc));
    const hashData = concatBytes(configHash, docHash);

    return await ed.verifyAsync(sigBytes, hashData, publicKeyBytes);
  } catch {
    return false;
  }
}
