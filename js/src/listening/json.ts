/**
 * The strict JSON reader and canonical writer behind the `now-playing` payloads (sessions §S12, docs/now-playing.md
 * §2). It reads the whole RFC 8259 grammar so that every input gets one well-defined verdict, refuses what 0.5 §2.3
 * refuses (duplicate member names at any depth, lone surrogates, nesting deeper than 64, anything after the value),
 * and keeps each number as its token so that integers are judged exactly, never through a binary64 value.
 */

/** A parsed value. Numbers keep their token as written. */
export type JsonValue =
  | { type: 'object'; members: [string, JsonValue][] }
  | { type: 'array'; items: JsonValue[] }
  | { type: 'string'; value: string }
  | { type: 'number'; token: string }
  | { type: 'bool'; value: boolean }
  | { type: 'null' };

/** Why bytes are not one JSON value: `duplicate` only when the input is otherwise well formed. */
export type JsonFailure = 'syntax' | 'duplicate';

class Failure extends Error {
  constructor(readonly kind: JsonFailure) { super(kind); }
}

const MAXIMUM_DEPTH = 64;
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8 = new TextEncoder();

/**
 * Parses exactly one JSON value from `bytes` (UTF-8). A syntax error anywhere, the bytes after the value included,
 * wins over a duplicate member name: the whole input is read before a duplicate is reported.
 */
export function parseJson(bytes: Uint8Array): { value: JsonValue } | { failure: JsonFailure } {
  const reader = new Reader(bytes);
  try {
    const value = reader.value(0);
    reader.whitespace();
    if (reader.at !== bytes.length) return { failure: 'syntax' };
    return reader.duplicate ? { failure: 'duplicate' } : { value };
  } catch (error) {
    if (error instanceof Failure) return { failure: error.kind };
    throw error;
  }
}

class Reader {
  at = 0;
  duplicate = false;
  constructor(private readonly bytes: Uint8Array) {}

  private peek(): number | undefined { return this.bytes[this.at]; }
  private fail(): never { throw new Failure('syntax'); }

  whitespace(): void {
    for (;;) {
      const b = this.peek();
      if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) this.at++; else return;
    }
  }
  value(depth: number): JsonValue {
    this.whitespace();
    const b = this.peek();
    if (b === undefined) this.fail();
    switch (b) {
      case 0x7b: // {
        if (depth >= MAXIMUM_DEPTH) this.fail();
        return this.object(depth + 1);
      case 0x5b: // [
        if (depth >= MAXIMUM_DEPTH) this.fail();
        return this.array(depth + 1);
      case 0x22: return { type: 'string', value: this.string() };
      case 0x74: this.literal('true'); return { type: 'bool', value: true };
      case 0x66: this.literal('false'); return { type: 'bool', value: false };
      case 0x6e: this.literal('null'); return { type: 'null' };
      default: return { type: 'number', token: this.number() };
    }
  }
  private literal(word: string): void {
    for (let i = 0; i < word.length; i++) if (this.bytes[this.at + i] !== word.charCodeAt(i)) this.fail();
    this.at += word.length;
  }
  private object(depth: number): JsonValue {
    this.at++;
    const members: [string, JsonValue][] = [];
    const names = new Set<string>();
    this.whitespace();
    if (this.peek() === 0x7d) { this.at++; return { type: 'object', members }; }
    for (;;) {
      this.whitespace();
      if (this.peek() !== 0x22) this.fail();
      const name = this.string();
      if (names.has(name)) this.duplicate = true; else names.add(name);
      this.whitespace();
      if (this.peek() !== 0x3a) this.fail();
      this.at++;
      members.push([name, this.value(depth)]);
      this.whitespace();
      const b = this.peek();
      if (b === 0x2c) { this.at++; continue; }
      if (b !== 0x7d) this.fail();
      this.at++;
      return { type: 'object', members };
    }
  }
  private array(depth: number): JsonValue {
    this.at++;
    const items: JsonValue[] = [];
    this.whitespace();
    if (this.peek() === 0x5d) { this.at++; return { type: 'array', items }; }
    for (;;) {
      items.push(this.value(depth));
      this.whitespace();
      const b = this.peek();
      if (b === 0x2c) { this.at++; continue; }
      if (b !== 0x5d) this.fail();
      this.at++;
      return { type: 'array', items };
    }
  }
  private digits(): number {
    const start = this.at;
    for (;;) { const b = this.peek(); if (b !== undefined && b >= 0x30 && b <= 0x39) this.at++; else break; }
    return this.at - start;
  }
  private number(): string {
    const start = this.at;
    if (this.peek() === 0x2d) this.at++;
    const first = this.peek();
    if (first === undefined || first < 0x30 || first > 0x39) this.fail();
    if (first === 0x30) this.at++; else this.digits();
    if (this.peek() === 0x2e) {
      this.at++;
      if (this.digits() === 0) this.fail();
    }
    const e = this.peek();
    if (e === 0x65 || e === 0x45) {
      this.at++;
      const sign = this.peek();
      if (sign === 0x2b || sign === 0x2d) this.at++;
      if (this.digits() === 0) this.fail();
    }
    let token = '';
    for (let i = start; i < this.at; i++) token += String.fromCharCode(this.bytes[i] as number);
    return token;
  }
  private hex4(): number {
    if (this.at + 4 > this.bytes.length) this.fail();
    let v = 0;
    for (let i = 0; i < 4; i++) {
      const b = this.bytes[this.at + i] as number;
      let d: number;
      if (b >= 0x30 && b <= 0x39) d = b - 0x30;
      else if (b >= 0x41 && b <= 0x46) d = b - 0x41 + 10;
      else if (b >= 0x61 && b <= 0x66) d = b - 0x61 + 10;
      else this.fail();
      v = v * 16 + d;
    }
    this.at += 4;
    return v;
  }
  /** A string token; its bytes must be valid UTF-8 and its escapes must not leave a lone surrogate. */
  private string(): string {
    this.at++;
    const out: number[] = [];
    for (;;) {
      const b = this.peek();
      if (b === undefined) this.fail();
      if (b === 0x22) { this.at++; break; }
      if (b < 0x20) this.fail();
      if (b !== 0x5c) { out.push(b); this.at++; continue; }
      this.at++;
      const e = this.peek();
      if (e === undefined) this.fail();
      this.at++;
      switch (e) {
        case 0x22: out.push(0x22); break;
        case 0x5c: out.push(0x5c); break;
        case 0x2f: out.push(0x2f); break;
        case 0x62: out.push(0x08); break;
        case 0x66: out.push(0x0c); break;
        case 0x6e: out.push(0x0a); break;
        case 0x72: out.push(0x0d); break;
        case 0x74: out.push(0x09); break;
        case 0x75: {
          let scalar = this.hex4();
          if (scalar >= 0xd800 && scalar <= 0xdbff) {
            if (this.bytes[this.at] !== 0x5c || this.bytes[this.at + 1] !== 0x75) this.fail();
            this.at += 2;
            const low = this.hex4();
            if (low < 0xdc00 || low > 0xdfff) this.fail();
            scalar = 0x10000 + ((scalar - 0xd800) << 10) + (low - 0xdc00);
          } else if (scalar >= 0xdc00 && scalar <= 0xdfff) {
            this.fail();
          }
          for (const byte of utf8.encode(String.fromCodePoint(scalar))) out.push(byte);
          break;
        }
        default: this.fail();
      }
    }
    try { return strictUtf8.decode(Uint8Array.from(out)); } catch { this.fail(); }
  }
}

/** `s` as a canonical JSON string (0.5 §2.1): the minimal escapes JSON requires, lowercase hex, non-ASCII as itself. */
export function quoted(s: string): string {
  let out = '"';
  for (const ch of s) {
    const u = ch.codePointAt(0) as number;
    switch (u) {
      case 0x22: out += '\\"'; break;
      case 0x5c: out += '\\\\'; break;
      case 0x08: out += '\\b'; break;
      case 0x0c: out += '\\f'; break;
      case 0x0a: out += '\\n'; break;
      case 0x0d: out += '\\r'; break;
      case 0x09: out += '\\t'; break;
      default: out += u < 0x20 ? `\\u${u.toString(16).padStart(4, '0')}` : ch;
    }
  }
  return `${out}"`;
}

/** Whether a number token is an integer token (`-?(0|[1-9][0-9]*)`: no fraction, no exponent). */
export function isIntegerToken(token: string): boolean { return !/[.eE]/.test(token); }

/** The exact value of an integer token when it lies in 0 … 2^53 − 1, else undefined. */
export function safeInteger(token: string): number | undefined {
  if (!isIntegerToken(token)) return undefined;
  const negative = token.startsWith('-');
  const digits = negative ? token.slice(1) : token;
  // Longer than 16 digits is beyond 2^53 − 1 (9007199254740991, 16 digits).
  if (digits.length > 16) return undefined;
  const magnitude = BigInt(digits);
  if (negative) return magnitude === 0n ? 0 : undefined;
  return magnitude <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(magnitude) : undefined;
}

/** The UTF-8 bytes of `s`. */
export function utf8Bytes(s: string): Uint8Array { return utf8.encode(s); }
