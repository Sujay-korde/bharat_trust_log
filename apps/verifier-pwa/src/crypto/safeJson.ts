/**
 * Hostile-input strict JSON parser mirroring BTL E0 safe_json.py.
 * Enforces:
 * - Max UTF-8 byte length (default 16384 for raw CloudEvents; configurable for bundles)
 * - Valid UTF-8, no NUL bytes, no lone UTF-16 surrogates
 * - Duplicate object key rejection (prevents JCS/parser differentials)
 * - Prototype-pollution key rejection (__proto__, constructor, prototype)
 * - Floating-point & non-finite literal rejection (default strict BTL policy)
 * - IEEE-754 safe integer bounds (±(2^53 - 1))
 * - Nesting depth cap (default 6)
 * - String length cap (default 256)
 */

import { hasLoneSurrogateOrNull, isBytes, utf8DecodeStrict, utf8Encode } from "./encoding";
import { BtlCryptoError } from "./types";

export const DEFAULT_MAX_PAYLOAD_BYTES = 16384;
export const DEFAULT_MAX_JSON_DEPTH = 6;
export const DEFAULT_MAX_STRING_LEN = 256;
export const MAX_SAFE_JSON_INT = Number.MAX_SAFE_INTEGER;
export const MIN_SAFE_JSON_INT = Number.MIN_SAFE_INTEGER;

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface SafeJsonOptions {
  maxBytes?: number;
  maxDepth?: number;
  maxStringLen?: number;
  allowFloats?: boolean;
}

class StrictJsonParser {
  private readonly text: string;
  private readonly len: number;
  private pos = 0;
  private readonly maxDepth: number;
  private readonly maxStringLen: number;
  private readonly allowFloats: boolean;

  constructor(text: string, maxDepth: number, maxStringLen: number, allowFloats: boolean) {
    this.text = text;
    this.len = text.length;
    this.maxDepth = maxDepth;
    this.maxStringLen = maxStringLen;
    this.allowFloats = allowFloats;
  }

  parse(): unknown {
    this.skipWhitespace();
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.pos !== this.len) {
      throw new BtlCryptoError("MALFORMED_JSON", "Unexpected trailing content after JSON value.");
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.len) {
      const ch = this.text.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): unknown {
    if (this.pos >= this.len) {
      throw new BtlCryptoError("MALFORMED_JSON", "Unexpected end of JSON input.");
    }
    const ch = this.text[this.pos];
    if (ch === "{") return this.parseObject(depth + 1);
    if (ch === "[") return this.parseArray(depth + 1);
    if (ch === '"') return this.parseString();
    if (ch === "t") return this.parseLiteral("true", true);
    if (ch === "f") return this.parseLiteral("false", false);
    if (ch === "n") return this.parseLiteral("null", null);
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
      return this.parseNumber();
    }
    throw new BtlCryptoError("MALFORMED_JSON", "Unexpected token in JSON input.");
  }

  private parseLiteral<T>(literal: string, result: T): T {
    if (this.text.slice(this.pos, this.pos + literal.length) !== literal) {
      throw new BtlCryptoError("MALFORMED_JSON", "Invalid literal in JSON input.");
    }
    this.pos += literal.length;
    return result;
  }

  private parseObject(depth: number): Record<string, unknown> {
    if (depth > this.maxDepth) {
      throw new BtlCryptoError("MAX_DEPTH_EXCEEDED", `JSON nesting depth exceeds ${this.maxDepth}.`);
    }
    this.pos += 1; // '{'
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const seen = new Set<string>();
    this.skipWhitespace();
    if (this.text[this.pos] === "}") {
      this.pos += 1;
      return this.toPlainSafeObject(obj);
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text[this.pos] !== '"') {
        throw new BtlCryptoError("MALFORMED_JSON", "Object key must be a quoted string.");
      }
      const key = this.parseString();
      if (FORBIDDEN_KEYS.has(key)) {
        throw new BtlCryptoError("FORBIDDEN_JSON_KEY", "Forbidden object key rejected.");
      }
      if (seen.has(key)) {
        throw new BtlCryptoError("DUPLICATE_JSON_KEY", "Duplicate JSON object key rejected.");
      }
      seen.add(key);

      this.skipWhitespace();
      if (this.text[this.pos] !== ":") {
        throw new BtlCryptoError("MALFORMED_JSON", "Expected ':' after object key.");
      }
      this.pos += 1;
      this.skipWhitespace();
      obj[key] = this.parseValue(depth);

      this.skipWhitespace();
      const next = this.text[this.pos];
      if (next === "}") {
        this.pos += 1;
        return this.toPlainSafeObject(obj);
      }
      if (next !== ",") {
        throw new BtlCryptoError("MALFORMED_JSON", "Expected ',' or '}' in JSON object.");
      }
      this.pos += 1;
    }
  }

  private toPlainSafeObject(nullProto: Record<string, unknown>): Record<string, unknown> {
    const plain: Record<string, unknown> = {};
    for (const key of Object.keys(nullProto)) {
      plain[key] = nullProto[key];
    }
    return plain;
  }

  private parseArray(depth: number): unknown[] {
    if (depth > this.maxDepth) {
      throw new BtlCryptoError("MAX_DEPTH_EXCEEDED", `JSON nesting depth exceeds ${this.maxDepth}.`);
    }
    this.pos += 1; // '['
    const arr: unknown[] = [];
    this.skipWhitespace();
    if (this.text[this.pos] === "]") {
      this.pos += 1;
      return arr;
    }
    for (;;) {
      this.skipWhitespace();
      arr.push(this.parseValue(depth));
      this.skipWhitespace();
      const next = this.text[this.pos];
      if (next === "]") {
        this.pos += 1;
        return arr;
      }
      if (next !== ",") {
        throw new BtlCryptoError("MALFORMED_JSON", "Expected ',' or ']' in JSON array.");
      }
      this.pos += 1;
    }
  }

  private parseString(): string {
    this.pos += 1; // opening '"'
    let out = "";
    while (this.pos < this.len) {
      const ch = this.text[this.pos]!;
      const code = ch.charCodeAt(0);
      if (ch === '"') {
        this.pos += 1;
        if (out.length > this.maxStringLen) {
          throw new BtlCryptoError("STRING_TOO_LONG", `JSON string length exceeds ${this.maxStringLen}.`);
        }
        const uniErr = hasLoneSurrogateOrNull(out);
        if (uniErr !== null) {
          throw new BtlCryptoError(uniErr, "JSON string contains disallowed Unicode or NUL byte.");
        }
        return out;
      }
      if (code < 0x20) {
        throw new BtlCryptoError("MALFORMED_JSON", "Unescaped control character in JSON string.");
      }
      if (ch === "\\") {
        this.pos += 1;
        if (this.pos >= this.len) {
          throw new BtlCryptoError("MALFORMED_JSON", "Unterminated escape sequence in JSON string.");
        }
        const esc = this.text[this.pos]!;
        this.pos += 1;
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = this.text.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new BtlCryptoError("MALFORMED_JSON", "Invalid \\uXXXX escape sequence.");
            }
            this.pos += 4;
            const unit = Number.parseInt(hex, 16);
            out += String.fromCharCode(unit);
            break;
          }
          default:
            throw new BtlCryptoError("MALFORMED_JSON", "Invalid escape character in JSON string.");
        }
      } else {
        out += ch;
        this.pos += 1;
      }
    }
    throw new BtlCryptoError("MALFORMED_JSON", "Unterminated JSON string.");
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.text[this.pos] === "-") this.pos += 1;
    if (this.pos >= this.len) {
      throw new BtlCryptoError("MALFORMED_JSON", "Incomplete JSON number.");
    }
    if (this.text[this.pos] === "0") {
      this.pos += 1;
      const next = this.text[this.pos];
      if (next !== undefined && next >= "0" && next <= "9") {
        throw new BtlCryptoError("MALFORMED_JSON", "Leading zeros are not allowed in JSON numbers.");
      }
    } else if (this.text[this.pos]! >= "1" && this.text[this.pos]! <= "9") {
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
      }
    } else {
      throw new BtlCryptoError("MALFORMED_JSON", "Invalid JSON number.");
    }

    let isFloat = false;
    if (this.text[this.pos] === ".") {
      isFloat = true;
      this.pos += 1;
      if (this.pos >= this.len || this.text[this.pos]! < "0" || this.text[this.pos]! > "9") {
        throw new BtlCryptoError("MALFORMED_JSON", "Invalid fractional part in JSON number.");
      }
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
      }
    }

    if (this.text[this.pos] === "e" || this.text[this.pos] === "E") {
      isFloat = true;
      this.pos += 1;
      if (this.text[this.pos] === "+" || this.text[this.pos] === "-") {
        this.pos += 1;
      }
      if (this.pos >= this.len || this.text[this.pos]! < "0" || this.text[this.pos]! > "9") {
        throw new BtlCryptoError("MALFORMED_JSON", "Invalid exponent in JSON number.");
      }
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
      }
    }

    const raw = this.text.slice(start, this.pos);
    if (isFloat && !this.allowFloats) {
      throw new BtlCryptoError("FLOAT_NOT_ALLOWED", "Floating-point numbers are rejected.");
    }
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new BtlCryptoError("NON_FINITE_NUMBER", "Non-finite number rejected.");
    }
    if (!isFloat && (num < MIN_SAFE_JSON_INT || num > MAX_SAFE_JSON_INT)) {
      throw new BtlCryptoError("INTEGER_OUT_OF_RANGE", "Integer exceeds IEEE-754 safe range.");
    }
    return num === 0 ? 0 : num;
  }
}

export function safeParseJson(input: string | Uint8Array, options: SafeJsonOptions = {}): unknown {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_JSON_DEPTH;
  const maxStringLen = options.maxStringLen ?? DEFAULT_MAX_STRING_LEN;
  const allowFloats = options.allowFloats ?? false;

  let text: string;
  let byteLen: number;
  if (isBytes(input)) {
    byteLen = input.byteLength;
    if (byteLen > maxBytes) {
      throw new BtlCryptoError("PAYLOAD_TOO_LARGE", `Payload exceeds ${maxBytes} bytes.`);
    }
    text = utf8DecodeStrict(input);
  } else if (typeof input === "string") {
    const encoded = utf8Encode(input);
    byteLen = encoded.byteLength;
    if (byteLen > maxBytes) {
      throw new BtlCryptoError("PAYLOAD_TOO_LARGE", `Payload exceeds ${maxBytes} bytes.`);
    }
    const uniErr = hasLoneSurrogateOrNull(input);
    if (uniErr !== null) {
      throw new BtlCryptoError(uniErr, "Input contains disallowed Unicode or NUL byte.");
    }
    text = input;
  } else {
    throw new BtlCryptoError("MALFORMED_JSON", "JSON input must be string or Uint8Array.");
  }

  // Strip reject? Reject BOM explicitly
  if (text.charCodeAt(0) === 0xfeff) {
    throw new BtlCryptoError("INVALID_UTF8", "UTF-8 BOM is not allowed.");
  }

  // Linear bracket pre-scan before recursion
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
      if (depth > maxDepth) {
        throw new BtlCryptoError("MAX_DEPTH_EXCEEDED", `JSON nesting depth exceeds ${maxDepth}.`);
      }
    } else if ((ch === "}" || ch === "]") && depth > 0) {
      depth -= 1;
    }
  }

  const parser = new StrictJsonParser(text, maxDepth, maxStringLen, allowFloats);
  return parser.parse();
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}
