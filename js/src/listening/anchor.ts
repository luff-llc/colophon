/**
 * The anchor and presence of the `listening.podcasts/now-playing` cell (sessions §S12), for display. The codec and
 * the translation are the core's (`now_playing_decode_anchor`, `now_playing_decode_presence`, `now_playing_projection`
 * in the wasm module, docs/now-playing-core.md): nothing here reads JSON or computes a position.
 *
 * Every anchor field and every translation result lies within 0 … 2^53 − 1 (results within ±(2^53 − 1)), so they are
 * `number`, always safe integers. Translation inputs are signed 64-bit values: `number` or `bigint`.
 */
import { glue, isAccountFault, plain } from '../session/wasm.js';

/** The order of the core's verdicts (§S12): the first check that fails is the answer. */
export const NOW_PLAYING_ERROR_ORDER = ['tooLarge', 'syntax', 'duplicateField', 'notObject', 'unknownField', 'missingField', 'wrongType', 'outOfRange', 'badText', 'notCanonical'] as const;
export type NowPlayingCodingErrorCode = typeof NOW_PLAYING_ERROR_ORDER[number];

/** Bytes or a value the core refused as a `now-playing` anchor or presence value; `code` is the core's verdict. */
export class NowPlayingCodingError extends Error {
  constructor(readonly code: NowPlayingCodingErrorCode) { super(`now-playing: ${code}`); this.name = 'NowPlayingCodingError'; }
}
/** The core's `nowPlaying:<code>` fault as a `NowPlayingCodingError`; anything else unchanged. */
export function codingError(error: unknown): unknown {
  if (!isAccountFault(error) || !error.code.startsWith('nowPlaying:')) return error;
  const code = error.code.slice('nowPlaying:'.length);
  return (NOW_PLAYING_ERROR_ORDER as readonly string[]).includes(code) ? new NowPlayingCodingError(code as NowPlayingCodingErrorCode) : error;
}

/** An anchor's six values, as the core reports them. */
export interface NowPlayingAnchor {
  readonly at: number;
  readonly episode: string;
  readonly playing: boolean;
  readonly positionMs: number;
  readonly ratePermille: number;
  readonly show: string;
}
/** A presence value's two fields. */
export interface NowPlayingPresence { readonly label: string; readonly playing: boolean }

/** The relation between this device's clock and the anchor's publisher's (§S7), signed 64-bit values. */
export interface NowPlayingClockOffset { offsetMs: number | bigint; errorMs: number | bigint; sampleAgeMs: number | bigint }
export const LOCAL_CLOCK: NowPlayingClockOffset = Object.freeze({ offsetMs: 0, errorMs: 0, sampleAgeMs: 0 });

/** Where an anchor puts playback now, on this device's clock. */
export interface NowPlayingProjection {
  readonly positionMs: number;
  readonly ageMs: number;
  readonly elapsedMs: number;
  readonly capped: boolean;
  readonly errorBoundMs: number;
}

/** The default longest projection for a policy's `holderTimeoutMs` (§S12 `limit`): 60,000 + `holderTimeoutMs`. */
export function defaultMaximumProjectionMs(holderTimeoutMs = 15_000): number { return 60_000 + Math.max(0, holderTimeoutMs); }

const I64_MIN = -(2n ** 63n); const I64_MAX = 2n ** 63n - 1n;
function i64(v: number | bigint, what: string): bigint {
  if (typeof v === 'number' && !Number.isInteger(v)) throw new RangeError(`${what} is not an integer`);
  const b = BigInt(v);
  return b < I64_MIN ? I64_MIN : b > I64_MAX ? I64_MAX : b;
}
const n = (v: unknown): number => Number(v as bigint);

/** The anchor in exactly these canonical bytes; anything else throws `NowPlayingCodingError`. */
export function decodeNowPlayingAnchor(bytes: Uint8Array): NowPlayingAnchor {
  let a: { at: bigint; episode: string; playing: boolean; positionMs: bigint; ratePermille: bigint; show: string };
  try { a = plain(glue.now_playing_decode_anchor(bytes)); } catch (error) { throw codingError(error); }
  return Object.freeze({ at: n(a.at), episode: a.episode, playing: a.playing, positionMs: n(a.positionMs), ratePermille: n(a.ratePermille), show: a.show });
}
/** The presence value in exactly these canonical bytes; anything else throws `NowPlayingCodingError`. */
export function decodeNowPlayingPresence(bytes: Uint8Array): NowPlayingPresence {
  let p: { label: string; playing: boolean };
  try { p = plain(glue.now_playing_decode_presence(bytes)); } catch (error) { throw codingError(error); }
  return Object.freeze({ label: p.label, playing: p.playing });
}
/** §S12's translation of the anchor `bytes` to this clock at `nowMs`. */
export function nowPlayingProjection(bytes: Uint8Array, nowMs: number | bigint, clock: NowPlayingClockOffset = LOCAL_CLOCK,
  maximumProjectionMs: number | bigint = defaultMaximumProjectionMs()): NowPlayingProjection {
  let p: { positionMs: bigint; ageMs: bigint; elapsedMs: bigint; capped: boolean; errorBoundMs: bigint };
  try {
    p = plain(glue.now_playing_projection(bytes, i64(nowMs, 'nowMs'), i64(clock.offsetMs, 'offsetMs'), i64(clock.errorMs, 'errorMs'),
      i64(clock.sampleAgeMs, 'sampleAgeMs'), i64(maximumProjectionMs, 'maximumProjectionMs')));
  } catch (error) { throw codingError(error); }
  return Object.freeze({ positionMs: n(p.positionMs), ageMs: n(p.ageMs), elapsedMs: n(p.elapsedMs), capped: p.capped, errorBoundMs: n(p.errorBoundMs) });
}
/** Whether two anchors hold the same six values. */
export function sameAnchor(a: NowPlayingAnchor | undefined, b: NowPlayingAnchor | undefined): boolean {
  return a === b || (!!a && !!b && a.at === b.at && a.episode === b.episode && a.playing === b.playing && a.positionMs === b.positionMs
    && a.ratePermille === b.ratePermille && a.show === b.show);
}
