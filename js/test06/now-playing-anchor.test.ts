// conformance/0.6-sessions/now-playing-anchor.json through the JavaScript listening kit: every canonical encoding,
// every decode verdict (valid, and the first failing check for each invalid input), and every translation, exactly.
// Pure TypeScript: no wasm module is needed. The vector file is test input only; the package never includes it.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import {
  defaultMaximumProjectionMs, MAXIMUM_BYTES, NOW_PLAYING_ERROR_ORDER, NowPlayingAnchor, NowPlayingCodingError, NowPlayingPresence,
  type NowPlayingAnchorFields,
} from '../src/listening/anchor.js';

interface Vectors {
  format: string;
  rules: { errorOrder: string[]; maximumBytes: number };
  encode: { name: string; anchor: NowPlayingAnchorFields; text: string }[];
  presence: { name: string; presence: { label: string; playing: boolean }; text: string }[];
  decode: { name: string; kind: 'anchor' | 'presence'; text?: string; base64?: string; valid: boolean; error?: string; anchor?: NowPlayingAnchorFields; presence?: { label: string; playing: boolean } }[];
  translate: {
    name: string; anchor: NowPlayingAnchorFields; nowMs: Wide; offsetMs: Wide; offsetErrorMs: Wide; sampleAgeMs: Wide; maximumProjectionMs: Wide;
    expect: { ageMs: number; capped: boolean; elapsedMs: number; errorBoundMs: number; positionMs: number };
  }[];
}
/** A signed 64-bit input: a JSON number within ±(2^53 − 1), or a decimal string beyond. */
type Wide = number | string;
const wide = (v: Wide): number | bigint => typeof v === 'string' ? BigInt(v) : v;

const file = new URL('../../conformance/0.6-sessions/now-playing-anchor.json', import.meta.url).pathname;
const vectors = JSON.parse(readFileSync(file, 'utf8')) as Vectors;
const bytesOf = (c: Vectors['decode'][number]): Uint8Array => c.base64 !== undefined ? Uint8Array.from(atob(c.base64), ch => ch.charCodeAt(0)) : new TextEncoder().encode(c.text ?? '');
const verdict = (run: () => unknown): string => {
  try { run(); return 'valid'; } catch (error) {
    if (error instanceof NowPlayingCodingError) return error.code;
    throw error;
  }
};

describe('the now-playing vectors', () => {
  test('the file is the one this kit implements', () => {
    expect(vectors.format).toBe('colophon/now-playing-anchor-vectors/6');
    expect(vectors.rules.errorOrder).toEqual([...NOW_PLAYING_ERROR_ORDER]);
    expect(vectors.rules.maximumBytes).toBe(MAXIMUM_BYTES);
    const counts = [vectors.encode.length, vectors.presence.length, vectors.decode.length, vectors.translate.length];
    expect(counts).toEqual([8, 2, 80, 36]);
  });

  test('every anchor encodes to its canonical text and reads back', () => {
    for (const c of vectors.encode) {
      const anchor = new NowPlayingAnchor(c.anchor);
      expect({ name: c.name, text: anchor.text }).toEqual({ name: c.name, text: c.text });
      expect(new TextDecoder().decode(anchor.encode())).toBe(c.text);
      expect(NowPlayingAnchor.decode(new TextEncoder().encode(c.text)).equals(anchor)).toBe(true);
    }
    for (const c of vectors.presence) {
      expect({ name: c.name, text: new NowPlayingPresence(c.presence).text }).toEqual({ name: c.name, text: c.text });
    }
  });

  test('every input gets its verdict', () => {
    let valid = 0;
    for (const c of vectors.decode) {
      const bytes = bytesOf(c);
      if (c.kind === 'anchor') {
        let got: NowPlayingAnchor | undefined;
        const v = verdict(() => { got = NowPlayingAnchor.decode(bytes); });
        expect({ name: c.name, verdict: v }).toEqual({ name: c.name, verdict: c.valid ? 'valid' : c.error ?? '?' });
        if (c.valid) { valid++; expect(got?.equals(c.anchor)).toBe(true); }
      } else {
        let got: NowPlayingPresence | undefined;
        const v = verdict(() => { got = NowPlayingPresence.decode(bytes); });
        expect({ name: c.name, verdict: v }).toEqual({ name: c.name, verdict: c.valid ? 'valid' : c.error ?? '?' });
        if (c.valid) { valid++; expect({ label: got?.label, playing: got?.playing }).toEqual(c.presence as { label: string; playing: boolean }); }
      }
    }
    expect(valid).toBe(9);
  });

  test('every translation is exact', () => {
    for (const c of vectors.translate) {
      const p = new NowPlayingAnchor(c.anchor).projected(wide(c.nowMs), { offsetMs: wide(c.offsetMs), errorMs: wide(c.offsetErrorMs), sampleAgeMs: wide(c.sampleAgeMs) }, wide(c.maximumProjectionMs));
      expect({ name: c.name, ...p }).toEqual({ name: c.name, ...c.expect });
      for (const v of [p.ageMs, p.elapsedMs, p.positionMs, p.errorBoundMs]) expect(Number.isSafeInteger(v)).toBe(true);
    }
  });

  test('re-stamping keeps the trajectory and pausing stops it', () => {
    const a = new NowPlayingAnchor({ episode: 'e', show: 's', positionMs: 10_000, ratePermille: 1_500, playing: true, at: 1_000 });
    const offset = { offsetMs: 500, errorMs: 2, sampleAgeMs: 0 };
    const r = a.restamped(3_000, offset, 75_000);
    // On the publisher's clock 3,500 − 1,000 = 2,500 ms passed: 10,000 + 3,750.
    expect([r.positionMs, r.at, r.playing, r.ratePermille]).toEqual([13_750, 3_000, true, 1_500]);
    expect(r.projected(5_000, undefined, 75_000).positionMs).toBe(a.projected(5_000, offset, 75_000).positionMs);
    const p = a.paused(2_000, 75_000);
    expect([p.positionMs, p.playing, p.at]).toEqual([11_500, false, 2_000]);
    expect(p.projected(99_000, undefined, 75_000).positionMs).toBe(11_500);
    expect(defaultMaximumProjectionMs()).toBe(75_000);
  });

  test('values outside the format are refused when made', () => {
    const code = (run: () => unknown): string => verdict(run);
    expect(code(() => new NowPlayingAnchor({ episode: 'e', show: 's', positionMs: -1, ratePermille: 1_000, playing: true, at: 0 }))).toBe('outOfRange');
    expect(code(() => new NowPlayingAnchor({ episode: 'e', show: 's', positionMs: 1.5, ratePermille: 1_000, playing: true, at: 0 }))).toBe('outOfRange');
    expect(code(() => new NowPlayingAnchor({ episode: 'e', show: 's', positionMs: 0, ratePermille: 2 ** 53, playing: true, at: 0 }))).toBe('outOfRange');
    expect(code(() => new NowPlayingAnchor({ episode: ' ', show: 's', positionMs: 0, ratePermille: 1_000, playing: true, at: 0 }))).toBe('badText');
    // A JavaScript string can hold a lone surrogate, which has no UTF-8 form.
    expect(code(() => new NowPlayingAnchor({ episode: 'a\ud800', show: 's', positionMs: 0, ratePermille: 1_000, playing: true, at: 0 }))).toBe('badText');
    expect(code(() => new NowPlayingPresence({ label: '', playing: false }))).toBe('badText');
    // A syntax error after a duplicate is a syntax error: the whole input is read first.
    expect(code(() => NowPlayingAnchor.decode(new TextEncoder().encode('{"at":1,"at":1} x')))).toBe('syntax');
    // A byte-order mark is not white space in JSON, and is kept, not stripped, inside a string.
    expect(code(() => NowPlayingAnchor.decode(new TextEncoder().encode('﻿{}')))).toBe('syntax');
  });
});
