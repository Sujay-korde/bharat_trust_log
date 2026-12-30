/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * Matches Python `rfc8785.dumps` + BTL `canonical.py` byte-for-byte.
 *
 * - UTF-16 code-unit lexicographic key ordering
 * - Exact IEEE-754 ECMAScript Number::toString serialization (when allowFloats=true)
 * - Default allowFloats=false enforces BTL's strict no-float policy
 * - Rejects NaN, Infinity, lone surrogates, prototype-pollution keys, and unsafe ints
 */

import { hasLoneSurrogateOrNull, utf8Encode } from "./encoding";
import { isPlainObject, MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT } from "./safeJson";
import { BtlCryptoError } from "./types";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface CanonicalizeOptions {
  /** Reject floating-point numbers by default to match BTL canonical.py. */
  allowFloats?: boolean;
}

function escapeJcsString(value: string): string {
  const err = hasLoneSurrogateOrNull(value);
  if (err !== null) {
    throw new BtlCryptoError(err, "String contains lone surrogate or NUL byte.");
  }
  let out = '"';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x08) out += "\\b";
    else if (code === 0x09) out += "\\t";
    else if (code === 0x0a) out += "\\n";
    else if (code === 0x0c) out += "\\f";
    else if (code === 0x0d) out += "\\r";
    else if (code === 0x22) out += '\\"';
    else if (code === 0x5c) out += "\\\\";
    else if (code < 0x20) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else {
      out += value[i]!;
    }
  }
  out += '"';
  return out;
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i += 1) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function serializeValue(value: unknown, allowFloats: boolean): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new BtlCryptoError("NON_FINITE_NUMBER", "Non-finite number rejected in JCS.");
    }
    if (!Number.isInteger(value)) {
      if (!allowFloats) {
        throw new BtlCryptoError(
          "FLOAT_NOT_ALLOWED",
          "Floating-point numbers are rejected under BTL JCS policy."
        );
      }
      return value === 0 ? "0" : value.toString();
    }
    if (value < MIN_SAFE_JSON_INT || value > MAX_SAFE_JSON_INT) {
      throw new BtlCryptoError(
        "INTEGER_OUT_OF_RANGE",
        "Integer exceeds IEEE-754 safe precision range."
      );
    }
    return value === 0 ? "0" : String(value);
  }
  if (typeof value === "string") {
    return escapeJcsString(value);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      if (!(i in value) || value[i] === undefined) {
        throw new BtlCryptoError("UNSUPPORTED_TYPE", "Array contains undefined/hole.");
      }
      parts.push(serializeValue(value[i], allowFloats));
    }
    return "[" + parts.join(",") + "]";
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort(compareUtf16CodeUnits);
    const parts: string[] = [];
    for (const key of keys) {
      if (FORBIDDEN_KEYS.has(key)) {
        throw new BtlCryptoError("FORBIDDEN_JSON_KEY", "Forbidden object key rejected in JCS.");
      }
      const item = value[key];
      if (item === undefined) {
        throw new BtlCryptoError("UNSUPPORTED_TYPE", "Object property is undefined.");
      }
      parts.push(escapeJcsString(key) + ":" + serializeValue(item, allowFloats));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new BtlCryptoError("UNSUPPORTED_TYPE", "Unsupported value type for RFC 8785 JCS.");
}

export function canonicalizeJsonString(value: unknown, options: CanonicalizeOptions = {}): string {
  return serializeValue(value, options.allowFloats ?? false);
}

export function canonicalize(value: unknown, options: CanonicalizeOptions = {}): Uint8Array {
  return utf8Encode(canonicalizeJsonString(value, options));
}
