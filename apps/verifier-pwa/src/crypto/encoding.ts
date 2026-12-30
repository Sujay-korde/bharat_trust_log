/**
 * Strict binary, UTF-8, base64, hex, and Web Crypto SHA-256 helpers.
 * Zero network calls.
 */

import { BtlCryptoError } from "./types";

const textEncoder = new TextEncoder();
const textDecoderStrict = new TextDecoder("utf-8", { fatal: true });

/** Realm-safe Uint8Array check (works across browsers, workers, Node, and jsdom). */
export function isBytes(value: unknown): value is Uint8Array {
  return (
    ArrayBuffer.isView(value) &&
    Object.prototype.toString.call(value) === "[object Uint8Array]"
  );
}

export function utf8Encode(text: string): Uint8Array {
  return textEncoder.encode(text);
}

export function utf8DecodeStrict(bytes: Uint8Array): string {
  try {
    return textDecoderStrict.decode(bytes);
  } catch {
    throw new BtlCryptoError("INVALID_UTF8", "Input bytes are not valid UTF-8.");
  }
}

export function hasLoneSurrogateOrNull(text: string): string | null {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0) {
      return "NULL_BYTE_NOT_ALLOWED";
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return "INVALID_UNICODE";
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return "INVALID_UNICODE";
    }
  }
  return null;
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new BtlCryptoError(
      "WEB_CRYPTO_UNAVAILABLE",
      "Browser Web Crypto API (crypto.subtle) is unavailable."
    );
  }
  const digest = await subtle.digest("SHA-256", toArrayBuffer(data));
  return new Uint8Array(digest);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new BtlCryptoError("INVALID_HEX", "Input is not valid hexadecimal.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

const CANONICAL_B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * Strictly decode canonical RFC 4648 standard base64.
 * Rejects whitespace, URL-safe chars, invalid length, and non-zero padding bits.
 */
export function base64ToBytesStrict(b64: string): Uint8Array {
  if (typeof b64 !== "string") {
    throw new BtlCryptoError("INVALID_BASE64", "Base64 input must be a string.");
  }
  if (b64.length === 0) {
    return new Uint8Array(0);
  }
  if (b64.length % 4 !== 0 || !CANONICAL_B64_RE.test(b64)) {
    throw new BtlCryptoError("INVALID_BASE64", "Input is not valid canonical base64.");
  }
  let binary: string;
  try {
    binary = atob(b64);
  } catch {
    throw new BtlCryptoError("INVALID_BASE64", "Base64 decoding failed.");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  // Enforce canonical encoding (rejects non-zero trailing padding bits)
  if (bytesToBase64(out) !== b64) {
    throw new BtlCryptoError("NON_CANONICAL_BASE64", "Base64 padding bits are non-canonical.");
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function constantTimeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
