/**
 * The anchor and presence of the `listening.podcasts/now-playing` cell (sessions §S12), their strict canonical
 * coding, and the exact integer translation of an anchor to this device's clock.
 *
 * Every anchor field and every translation result lies within 0 … 2^53 − 1 (results within ±(2^53 − 1)), so the API
 * uses `number`, always a safe integer. Translation inputs are signed 64-bit values (an offset is, §S7): they are taken
 * as `number` or `bigint`, and the arithmetic runs in `BigInt`, because some intermediate products exceed 2^53.
 */
import { isIntegerToken, parseJson, quoted, safeInteger, utf8Bytes, type JsonValue } from './json.js';

/**
 * Why bytes are not a `now-playing` anchor or presence value. The checks run in this order, and the first that fails
 * is the answer; within one check fields are taken in canonical (sorted) order.
 */
export const NOW_PLAYING_ERROR_ORDER = ['tooLarge', 'syntax', 'duplicateField', 'notObject', 'unknownField', 'missingField', 'wrongType', 'outOfRange', 'badText', 'notCanonical'] as const;
export type NowPlayingCodingErrorCode = typeof NOW_PLAYING_ERROR_ORDER[number];

/** A value that breaks the anchor or presence format. `code` is one of `NOW_PLAYING_ERROR_ORDER`. */
export class NowPlayingCodingError extends Error {
  constructor(readonly code: NowPlayingCodingErrorCode) { super(`now-playing: ${code}`); this.name = 'NowPlayingCodingError'; }
}

/** The largest integer any field or translation result holds: 2^53 − 1. */
export const MAXIMUM_INTEGER = Number.MAX_SAFE_INTEGER;
/** The largest encoded anchor or presence value (the cell's `maxPayload` by default). */
export const MAXIMUM_BYTES = 8_192;

const MAX = BigInt(MAXIMUM_INTEGER);
const clamp = (v: bigint, lo: bigint, hi: bigint): bigint => v < lo ? lo : v > hi ? hi : v;
const ceilDiv = (a: bigint, b: bigint): bigint => a / b + (a % b > 0n ? 1n : 0n);
/** A signed 64-bit input: an integer `number` (exact as given) or a `bigint`, clamped to that range. */
function wide(v: number | bigint, what: string): bigint {
  if (typeof v === 'bigint') return clamp(v, -(2n ** 63n), 2n ** 63n - 1n);
  if (!Number.isInteger(v)) throw new RangeError(`${what} is not an integer`);
  return clamp(BigInt(v), -(2n ** 63n), 2n ** 63n - 1n);
}

/** Unicode `White_Space`, spelled out so every language applies the same set. */
const WHITE_SPACE = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
  0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000]);

/**
 * The listening-ID rule (§S12 "text"): 1 … 1,024 bytes of UTF-8, not only `White_Space`, no control character (`Cc`:
 * U+0000–U+001F, U+007F–U+009F). A string holding a lone surrogate has no UTF-8 form and is refused too.
 */
export function isValidText(s: string): boolean {
  if (typeof s !== 'string') return false;
  let bytes = 0;
  let allSpace = true;
  for (const ch of s) {
    const u = ch.codePointAt(0) as number;
    if (u >= 0xd800 && u <= 0xdfff) return false;
    if (u < 0x20 || (u >= 0x7f && u <= 0x9f)) return false;
    if (!WHITE_SPACE.has(u)) allSpace = false;
    bytes += u < 0x80 ? 1 : u < 0x800 ? 2 : u < 0x10000 ? 3 : 4;
    if (bytes > 1_024) return false;
  }
  return bytes >= 1 && !allSpace;
}
const validInteger = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/** An anchor's fields. */
export interface NowPlayingAnchorFields {
  /** The episode's ID. */
  episode: string;
  /** The show's ID. */
  show: string;
  /** The position, in milliseconds, at `at`. */
  positionMs: number;
  /** The playback rate in thousandths (1,000 is normal speed, 1,250 is 1.25×, 0 does not move). */
  ratePermille: number;
  /** Whether audio was playing at `at`; a paused anchor does not move. */
  playing: boolean;
  /** The publishing device's monotonic clock (§S7), in milliseconds, when `positionMs` was true. */
  at: number;
}

/**
 * The measured relation between this device's clock and the clock an anchor was stamped on (§S7):
 * `publisherClock ≈ localClock + offsetMs`, true within `errorMs` when measured, `sampleAgeMs` ago (on this clock).
 * Signed 64-bit values: `number` or `bigint`.
 */
export interface NowPlayingClockOffset { offsetMs: number | bigint; errorMs: number | bigint; sampleAgeMs: number | bigint }
/** An anchor this device stamped itself: no offset and no error. */
export const LOCAL_CLOCK: NowPlayingClockOffset = Object.freeze({ offsetMs: 0, errorMs: 0, sampleAgeMs: 0 });

/** Where an anchor puts playback now, on this device's clock, and what that rests on. Every value is a safe integer. */
export interface NowPlayingProjection {
  /** The position to start from now. */
  positionMs: number;
  /** The anchor's age on the publisher's clock (`now + offset − at`), clamped to ±(2^53 − 1); may be negative. */
  ageMs: number;
  /** The time projected forward: 0 for a paused anchor, else `ageMs` clamped to 0 … the limit. */
  elapsedMs: number;
  /** The anchor was playing and older than the limit: the projection stopped there. */
  capped: boolean;
  /** How far `positionMs` can be from the publisher's own projection now (0 for a paused anchor). */
  errorBoundMs: number;
}

/**
 * The default longest projection for a cell policy's `holderTimeoutMs` (§S12 `limit`): the 60 s a playing holder may
 * go between anchors plus the time it takes to lapse (75,000 ms with the default policy).
 */
export function defaultMaximumProjectionMs(holderTimeoutMs = 15_000): number { return 60_000 + Math.max(0, holderTimeoutMs); }

/**
 * The anchor of the cell (§S12): where playback was on the publishing device's clock. It is the cell's snapshot and the
 * payload of each ordered message. Immutable; `new NowPlayingAnchor(fields)` throws `NowPlayingCodingError`
 * (`outOfRange` or `badText`) when a value breaks the format.
 */
export class NowPlayingAnchor implements NowPlayingAnchorFields {
  readonly episode: string;
  readonly show: string;
  readonly positionMs: number;
  readonly ratePermille: number;
  readonly playing: boolean;
  readonly at: number;

  constructor(fields: NowPlayingAnchorFields) {
    for (const v of [fields.at, fields.positionMs, fields.ratePermille]) if (!validInteger(v)) throw new NowPlayingCodingError('outOfRange');
    for (const s of [fields.episode, fields.show]) if (!isValidText(s)) throw new NowPlayingCodingError('badText');
    if (typeof fields.playing !== 'boolean') throw new NowPlayingCodingError('wrongType');
    this.episode = fields.episode; this.show = fields.show; this.positionMs = fields.positionMs;
    this.ratePermille = fields.ratePermille; this.playing = fields.playing; this.at = fields.at;
    Object.freeze(this);
  }

  /** The canonical text. */
  get text(): string {
    return `{"at":${this.at},"episode":${quoted(this.episode)},"playing":${this.playing},"positionMs":${this.positionMs},`
      + `"ratePermille":${this.ratePermille},"show":${quoted(this.show)}}`;
  }
  /** The canonical bytes. */
  encode(): Uint8Array { return utf8Bytes(this.text); }

  /** Reads an anchor from exactly these bytes; anything else throws `NowPlayingCodingError`. */
  static decode(bytes: Uint8Array): NowPlayingAnchor {
    const object = strictObject(bytes, ['at', 'episode', 'playing', 'positionMs', 'ratePermille', 'show']);
    // Types, in canonical order; then ranges; then text; then the canonical bytes.
    const kinds: [string, 'integer' | 'string' | 'bool'][] = [['at', 'integer'], ['episode', 'string'], ['playing', 'bool'], ['positionMs', 'integer'],
      ['ratePermille', 'integer'], ['show', 'string']];
    for (const [k, kind] of kinds) if (!matches(kind, object.get(k))) throw new NowPlayingCodingError('wrongType');
    const integer = (k: string): number => {
      const v = object.get(k);
      const n = v?.type === 'number' ? safeInteger(v.token) : undefined;
      if (n === undefined) throw new NowPlayingCodingError('outOfRange');
      return n;
    };
    const at = integer('at'); const positionMs = integer('positionMs'); const ratePermille = integer('ratePermille');
    const text = (k: string): string => { const v = object.get(k); return v?.type === 'string' ? v.value : ''; };
    const playing = object.get('playing');
    const anchor = new NowPlayingAnchor({ at, episode: text('episode'), playing: playing?.type === 'bool' && playing.value, positionMs, ratePermille, show: text('show') });
    if (!sameBytes(anchor.encode(), bytes)) throw new NowPlayingCodingError('notCanonical');
    return anchor;
  }
  /** `decode`, or undefined for bytes it refuses. */
  static tryDecode(bytes: Uint8Array | undefined): NowPlayingAnchor | undefined {
    if (!bytes) return undefined;
    try { return NowPlayingAnchor.decode(bytes); } catch { return undefined; }
  }

  /** Whether `other` holds the same six values. */
  equals(other: NowPlayingAnchorFields | undefined): boolean {
    return !!other && other.episode === this.episode && other.show === this.show && other.positionMs === this.positionMs
      && other.ratePermille === this.ratePermille && other.playing === this.playing && other.at === this.at;
  }
  /** A copy with some fields replaced (validated again). */
  with(fields: Partial<NowPlayingAnchorFields>): NowPlayingAnchor { return new NowPlayingAnchor({ ...this.fields(), ...fields }); }
  /** The six values as a plain object. */
  fields(): NowPlayingAnchorFields {
    return { episode: this.episode, show: this.show, positionMs: this.positionMs, ratePermille: this.ratePermille, playing: this.playing, at: this.at };
  }
  toJSON(): NowPlayingAnchorFields { return this.fields(); }

  /**
   * §S12's projection, computed exactly in integers. Before anything else `nowMs`, the offset's error, its sample age
   * and `maximumProjectionMs` are clamped to 0 … 2^53 − 1 and the offset to ±(2^53 − 1); then
   *
   * - `ageMs = now + offset − at`, exact, clamped to ±(2^53 − 1);
   * - paused: `positionMs`, with `elapsedMs` 0 and `errorBoundMs` 0, never capped;
   * - playing: `elapsedMs = clamp(ageMs, 0, limit)`, `capped = ageMs > limit`, and
   *   `positionMs + floor(ratePermille × elapsedMs / 1000)`, saturating at 2^53 − 1;
   * - `errorBoundMs = ceil(ratePermille × (error + ceil(2 × sampleAge / 1999)) / 1000)`, saturating at 2^53 − 1.
   */
  projected(nowMs: number | bigint, clock: NowPlayingClockOffset = LOCAL_CLOCK, maximumProjectionMs: number | bigint = defaultMaximumProjectionMs()): NowPlayingProjection {
    const now = clamp(wide(nowMs, 'nowMs'), 0n, MAX);
    const offset = clamp(wide(clock.offsetMs, 'offsetMs'), -MAX, MAX);
    const age = clamp(now + offset - BigInt(this.at), -MAX, MAX);
    if (!this.playing) return { positionMs: this.positionMs, ageMs: Number(age), elapsedMs: 0, capped: false, errorBoundMs: 0 };
    const limit = clamp(wide(maximumProjectionMs, 'maximumProjectionMs'), 0n, MAX);
    const elapsed = clamp(age, 0n, limit);
    const rate = BigInt(this.ratePermille);
    const position = clamp(BigInt(this.positionMs) + rate * elapsed / 1000n, 0n, MAX);
    const drift = ceilDiv(2n * clamp(wide(clock.sampleAgeMs, 'sampleAgeMs'), 0n, MAX), 1_999n);
    const error = clamp(wide(clock.errorMs, 'errorMs'), 0n, MAX) + drift;
    const bound = clamp(ceilDiv(rate * error, 1000n), 0n, MAX);
    return { positionMs: Number(position), ageMs: Number(age), elapsedMs: Number(elapsed), capped: age > limit, errorBoundMs: Number(bound) };
  }

  /**
   * The same trajectory re-stamped on this device's clock at `nowMs` (§S12 "re-stamped"): the projected position, the
   * same rate and playing flag, `at = nowMs`.
   */
  restamped(nowMs: number, clock: NowPlayingClockOffset = LOCAL_CLOCK, maximumProjectionMs: number | bigint = defaultMaximumProjectionMs()): NowPlayingAnchor {
    const p = this.projected(nowMs, clock, maximumProjectionMs);
    return this.with({ positionMs: p.positionMs, at: clampClock(nowMs) });
  }
  /** This anchor stopped at `nowMs` (on its own clock): its projected position, `playing: false`, `at = nowMs`. */
  paused(nowMs: number, maximumProjectionMs: number | bigint = defaultMaximumProjectionMs()): NowPlayingAnchor {
    const p = this.projected(nowMs, LOCAL_CLOCK, maximumProjectionMs);
    return this.with({ positionMs: p.positionMs, playing: false, at: clampClock(nowMs) });
  }
}

/** A clock reading as an anchor's `at`: an integer within 0 … 2^53 − 1. */
export function clampClock(ms: number): number { return Math.min(Math.max(Math.floor(ms), 0), MAXIMUM_INTEGER); }

/** A member's presence in the cell (§S12): `{"label":…,"playing":…}`, canonical, strict like the anchor. */
export class NowPlayingPresence {
  readonly label: string;
  readonly playing: boolean;
  constructor(fields: { label: string; playing: boolean }) {
    if (!isValidText(fields.label)) throw new NowPlayingCodingError('badText');
    if (typeof fields.playing !== 'boolean') throw new NowPlayingCodingError('wrongType');
    this.label = fields.label; this.playing = fields.playing;
    Object.freeze(this);
  }
  get text(): string { return `{"label":${quoted(this.label)},"playing":${this.playing}}`; }
  encode(): Uint8Array { return utf8Bytes(this.text); }
  static decode(bytes: Uint8Array): NowPlayingPresence {
    const object = strictObject(bytes, ['label', 'playing']);
    const label = object.get('label'); const playing = object.get('playing');
    if (label?.type !== 'string' || playing?.type !== 'bool') throw new NowPlayingCodingError('wrongType');
    const p = new NowPlayingPresence({ label: label.value, playing: playing.value });
    if (!sameBytes(p.encode(), bytes)) throw new NowPlayingCodingError('notCanonical');
    return p;
  }
  static tryDecode(bytes: Uint8Array | undefined): NowPlayingPresence | undefined {
    if (!bytes) return undefined;
    try { return NowPlayingPresence.decode(bytes); } catch { return undefined; }
  }
}

// Shared reading rules

/** The fields of one strict, flat object, after the size, syntax, duplicate, object and field-set checks. */
function strictObject(bytes: Uint8Array, fields: string[]): Map<string, JsonValue> {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('now-playing values are read from a Uint8Array');
  if (bytes.length > MAXIMUM_BYTES) throw new NowPlayingCodingError('tooLarge');
  const parsed = parseJson(bytes);
  if ('failure' in parsed) throw new NowPlayingCodingError(parsed.failure === 'duplicate' ? 'duplicateField' : 'syntax');
  if (parsed.value.type !== 'object') throw new NowPlayingCodingError('notObject');
  const object = new Map(parsed.value.members);
  for (const k of object.keys()) if (!fields.includes(k)) throw new NowPlayingCodingError('unknownField');
  for (const k of fields) if (!object.has(k)) throw new NowPlayingCodingError('missingField');
  return object;
}
function matches(kind: 'integer' | 'string' | 'bool', v: JsonValue | undefined): boolean {
  switch (kind) {
    case 'integer': return v?.type === 'number' && isIntegerToken(v.token);
    case 'string': return v?.type === 'string';
    case 'bool': return v?.type === 'bool';
  }
}
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
