// conformance/0.6-sessions/now-playing-anchor.json through the shipped wasm module: every canonical encoding (the bytes
// the core's machine publishes for an `update`, and its presence), every decode verdict (valid, and the first failing
// check for each invalid input, the two-fault cases included), and every translation, exactly. JavaScript proves here
// that the module it ships agrees with the shared file. The file is test input only; the package never includes it.
import { beforeAll, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { glue, init, plain } from '../src/session/index.js';
import {
  decodeNowPlayingAnchor, decodeNowPlayingPresence, NOW_PLAYING_ERROR_ORDER, NowPlayingCodingError, nowPlayingProjection, sameAnchor, type NowPlayingAnchor,
} from '../src/listening/index.js';

interface Vectors {
  format: string;
  rules: { errorOrder: string[]; maximumBytes: number };
  encode: { name: string; anchor: NowPlayingAnchor; text: string }[];
  presence: { name: string; presence: { label: string; playing: boolean }; text: string }[];
  decode: { name: string; kind: 'anchor' | 'presence'; text?: string; base64?: string; valid: boolean; error?: string; anchor?: NowPlayingAnchor; presence?: { label: string; playing: boolean } }[];
  translate: {
    name: string; anchor: NowPlayingAnchor; nowMs: Wide; offsetMs: Wide; offsetErrorMs: Wide; sampleAgeMs: Wide; maximumProjectionMs: Wide;
    expect: { ageMs: number; capped: boolean; elapsedMs: number; errorBoundMs: number; positionMs: number };
  }[];
}
/** A signed 64-bit input: a JSON number within ±(2^53 − 1), or a decimal string beyond. */
type Wide = number | string;
const wide = (v: Wide): number | bigint => typeof v === 'string' ? BigInt(v) : v;
const vectors = JSON.parse(readFileSync(new URL('../../conformance/0.6-sessions/now-playing-anchor.json', import.meta.url).pathname, 'utf8')) as Vectors;
const bytesOf = (c: Vectors['decode'][number]): Uint8Array => c.base64 !== undefined ? Uint8Array.from(atob(c.base64), ch => ch.charCodeAt(0)) : new TextEncoder().encode(c.text ?? '');
const text = (b: Uint8Array | undefined): string => new TextDecoder().decode(b);
const verdict = (run: () => unknown): string => {
  try { run(); return 'valid'; } catch (error) {
    if (error instanceof NowPlayingCodingError) return error.code;
    throw error;
  }
};
interface Effect { kind: glue.NowPlayingEffectKind; command?: string; bytes: Uint8Array }

/** A machine of this module, its presence effects collected. */
function machine(label: string): { core: glue.NowPlayingCore; presences: string[]; carry(step: glue.NowPlayingStep): void } {
  const options = new glue.NowPlayingOptions(label, glue.NowPlayingHandoffPolicy.Automatic, false, true);
  const core = new glue.NowPlayingCore('a'.repeat(64), glue.session_default_policy(), options, undefined, new Uint8Array(16).fill(7));
  const presences: string[] = [];
  return { core, presences, carry: step => { for (const e of plain<{ effects: Effect[] }>(step).effects) if (e.kind === glue.NowPlayingEffectKind.Cell && e.command === 'presence') presences.push(text(e.bytes)); } };
}
/** The canonical bytes the machine makes for `a`: its `update` stamped at `a.at`, kept as `local_anchor()`. */
function encoded(a: NowPlayingAnchor): Uint8Array {
  const { core } = machine('Encoder');
  core.update(new glue.NowPlayingPlayback(a.episode, a.show, BigInt(a.positionMs), BigInt(a.ratePermille), a.playing), BigInt(a.at));
  const bytes = core.local_anchor();
  core.free();
  if (!bytes) throw new Error('the machine kept no anchor');
  return bytes;
}

beforeAll(async () => { await init(); });

describe('the now-playing vectors, through the wasm module', () => {
  test('the file is the one this kit implements', () => {
    expect(vectors.format).toBe('colophon/now-playing-anchor-vectors/6');
    expect(vectors.rules.errorOrder).toEqual([...NOW_PLAYING_ERROR_ORDER]);
    expect(vectors.rules.maximumBytes).toBe(8_192);
    const counts = [vectors.encode.length, vectors.presence.length, vectors.decode.length, vectors.translate.length];
    expect(counts).toEqual([8, 2, 80, 36]);
  });

  test('every anchor the machine makes is its canonical text, and reads back', () => {
    for (const c of vectors.encode) {
      expect({ name: c.name, text: text(encoded(c.anchor)) }).toEqual({ name: c.name, text: c.text });
      expect(sameAnchor(decodeNowPlayingAnchor(new TextEncoder().encode(c.text)), c.anchor)).toBe(true);
    }
  });

  test('the presence the machine sends is its canonical text, and every presence encoding reads back', () => {
    const paused = vectors.presence.find(c => !c.presence.playing)!;
    const m = machine(paused.presence.label);
    m.carry(m.core.opened(new glue.NowPlayingCellView(undefined, false, false, true, true), undefined, undefined, 1_000n));
    expect(m.presences[0]).toBe(paused.text);
    // Playing as holder: a machine that holds (its view says so), then plays.
    const playing = vectors.presence.find(c => c.presence.playing)!;
    const h = machine(playing.presence.label);
    const me = 'a'.repeat(64);
    h.carry(h.core.opened(new glue.NowPlayingCellView(me, true, false, true, true), undefined, undefined, 1_000n));
    h.carry(h.core.update(new glue.NowPlayingPlayback('ep-1', 'show-1', 0n, 1_000n, true), 1_001n));
    expect(h.presences).toContain(playing.text);
    for (const c of vectors.presence) expect(decodeNowPlayingPresence(new TextEncoder().encode(c.text))).toEqual(c.presence);
    m.core.free(); h.core.free();
  });

  test('every input gets its verdict, the two-fault cases included', () => {
    let valid = 0; let twoFaults = 0;
    for (const c of vectors.decode) {
      const bytes = bytesOf(c);
      if (c.name.startsWith('two faults')) twoFaults++;
      if (c.kind === 'anchor') {
        let got: NowPlayingAnchor | undefined;
        const v = verdict(() => { got = decodeNowPlayingAnchor(bytes); });
        expect({ name: c.name, verdict: v }).toEqual({ name: c.name, verdict: c.valid ? 'valid' : c.error ?? '?' });
        if (c.valid) { valid++; expect(sameAnchor(got, c.anchor)).toBe(true); }
      } else {
        let got: unknown;
        const v = verdict(() => { got = decodeNowPlayingPresence(bytes); });
        expect({ name: c.name, verdict: v }).toEqual({ name: c.name, verdict: c.valid ? 'valid' : c.error ?? '?' });
        if (c.valid) { valid++; expect(got).toEqual(c.presence as object); }
      }
    }
    expect([valid, twoFaults]).toEqual([9, 15]);
  });

  test('every translation is exact', () => {
    for (const c of vectors.translate) {
      const p = nowPlayingProjection(encoded(c.anchor), wide(c.nowMs), { offsetMs: wide(c.offsetMs), errorMs: wide(c.offsetErrorMs), sampleAgeMs: wide(c.sampleAgeMs) }, wide(c.maximumProjectionMs));
      expect({ name: c.name, ...p }).toEqual({ name: c.name, ...c.expect });
    }
  });
});
