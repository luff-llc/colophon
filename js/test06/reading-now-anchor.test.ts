// conformance/0.6-sessions/reading-now-anchor.json through the shipped wasm module: every canonical encoding (the
// bytes the core's machine publishes for an `update`, and its presence), every decode verdict (valid, and the first
// failing check for each invalid input, the two-fault cases included), and both conversions between an anchor and a
// `position` record, exactly. JavaScript proves here that the module it ships agrees with the shared file. The file
// is test input only; the package never includes it.
import { beforeAll, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { glue, init, plain } from '../src/session/index.js';
import {
  decodeReadingNowAnchor, decodeReadingNowPresence, READING_NOW_ERROR_ORDER, ReadingNowCodingError, readingNowPositionFields, sameReadingNowAnchor,
  seedReadingNowAnchor, type ReadingNowAnchor,
} from '../src/reading/index.js';

interface Vectors {
  format: string;
  rules: { errorOrder: string[]; maximumBytes: number };
  encode: { name: string; anchor: ReadingNowAnchor; text: string }[];
  presence: { name: string; presence: { label: string; reading: boolean }; text: string }[];
  decode: { name: string; kind: 'anchor' | 'presence'; text?: string; base64?: string; valid: boolean; error?: string; anchor?: ReadingNowAnchor; presence?: { label: string; reading: boolean } }[];
  record: { name: string; anchor: ReadingNowAnchor; fields: { fraction: number; page: number | null; readingNow: { locator: string | null; page: number | null; progress: number } } }[];
  seed: { name: string; book: string; fraction: number; page: number | null; place: unknown; reading: boolean; expect: ReadingNowAnchor }[];
}
const vectors = JSON.parse(readFileSync(new URL('../../conformance/0.6-sessions/reading-now-anchor.json', import.meta.url).pathname, 'utf8')) as Vectors;
const bytesOf = (c: Vectors['decode'][number]): Uint8Array => c.base64 !== undefined ? Uint8Array.from(atob(c.base64), ch => ch.charCodeAt(0)) : new TextEncoder().encode(c.text ?? '');
const text = (b: Uint8Array | undefined): string => new TextDecoder().decode(b);
const verdict = (run: () => unknown): string => {
  try { run(); return 'valid'; } catch (error) {
    if (error instanceof ReadingNowCodingError) return error.code;
    throw error;
  }
};
interface Effect { kind: glue.ReadingNowEffectKind; command?: string; bytes: Uint8Array }

/** A machine of this module, its presence effects collected. */
function machine(label: string): { core: glue.ReadingNowCore; presences: string[]; carry(step: glue.ReadingNowStep): void } {
  const options = new glue.ReadingNowOptions(label, glue.NowPlayingHandoffPolicy.Automatic, true);
  const core = new glue.ReadingNowCore('a'.repeat(64), glue.session_default_policy(), options, undefined, undefined, new Uint8Array(16).fill(7));
  const presences: string[] = [];
  return { core, presences, carry: step => { for (const e of plain<{ effects: Effect[] }>(step).effects) if (e.kind === glue.ReadingNowEffectKind.Cell && e.command === 'presence') presences.push(text(e.bytes)); } };
}
const place = (a: ReadingNowAnchor): glue.ReadingNowPlace =>
  new glue.ReadingNowPlace(a.book, BigInt(a.progress), a.page === null ? undefined : BigInt(a.page), a.locator ?? undefined, a.reading);
/** The canonical bytes the machine makes for `a`: its `update`, kept as `local_anchor()`. */
function encoded(a: ReadingNowAnchor): Uint8Array {
  const { core } = machine('Encoder');
  core.update(place(a), 0n);
  const bytes = core.local_anchor();
  core.free();
  if (!bytes) throw new Error('the machine kept no anchor');
  return bytes;
}

beforeAll(async () => { await init(); });

describe('the reading-now vectors, through the wasm module', () => {
  test('the file is the one this kit implements', () => {
    expect(vectors.format).toBe('colophon/reading-now-anchor-vectors/6');
    expect(vectors.rules.errorOrder).toEqual([...READING_NOW_ERROR_ORDER]);
    expect(vectors.rules.maximumBytes).toBe(8_192);
    expect([vectors.encode.length, vectors.presence.length, vectors.decode.length, vectors.record.length, vectors.seed.length]).toEqual([10, 2, 77, 6, 20]);
  });

  test('every encoding is the bytes the machine publishes, and reads back', () => {
    for (const c of vectors.encode) {
      const bytes = encoded(c.anchor);
      expect([c.name, text(bytes)]).toEqual([c.name, c.text]);
      expect([c.name, sameReadingNowAnchor(decodeReadingNowAnchor(bytes), c.anchor)]).toEqual([c.name, true]);
    }
  });

  test('the presence the machine sends is the canonical text', () => {
    for (const c of vectors.presence.filter(p => !p.presence.reading)) {
      const m = machine(c.presence.label);
      m.carry(m.core.opened(new glue.NowPlayingCellView(undefined, false, false, true, true), undefined, undefined, 0n));
      m.core.free();
      expect([c.name, m.presences[0]]).toEqual([c.name, c.text]);
    }
    for (const c of vectors.presence) {
      expect([c.name, { ...decodeReadingNowPresence(new TextEncoder().encode(c.text)) }]).toEqual([c.name, c.presence]);
    }
  });

  test('every decode verdict is the first failing check', () => {
    let valid = 0; let twoFaults = 0;
    for (const c of vectors.decode) {
      if (c.name.startsWith('two faults')) twoFaults++;
      const bytes = bytesOf(c);
      const got = verdict(() => c.kind === 'anchor' ? decodeReadingNowAnchor(bytes) : decodeReadingNowPresence(bytes));
      expect([c.name, got]).toEqual([c.name, c.valid ? 'valid' : c.error ?? '']);
      if (!c.valid) continue;
      valid++;
      if (c.kind === 'anchor') expect([c.name, { ...decodeReadingNowAnchor(bytes) }]).toEqual([c.name, c.anchor!]);
      else expect([c.name, { ...decodeReadingNowPresence(bytes) }]).toEqual([c.name, c.presence!]);
    }
    expect([valid, twoFaults]).toEqual([11, 10]);
  });

  test('a place is recorded with the fields the file gives, and read back as the same anchor', () => {
    for (const c of vectors.record) {
      const bytes = encoded(c.anchor);
      const fields = readingNowPositionFields(bytes);
      expect([c.name, fields]).toEqual([c.name, c.fields]);
      const back = seedReadingNowAnchor({ book: c.anchor.book, fraction: fields.fraction, page: fields.page, place: fields.readingNow, reading: c.anchor.reading });
      expect([c.name, text(back)]).toEqual([c.name, text(bytes)]);
    }
  });

  test('an anchor seeded from a record keeps a locator only when it belongs to the fraction beside it', () => {
    let kept = 0;
    for (const c of vectors.seed) {
      const got = decodeReadingNowAnchor(seedReadingNowAnchor({ book: c.book, fraction: c.fraction, page: c.page, place: c.place, reading: c.reading }));
      expect([c.name, { ...got }]).toEqual([c.name, c.expect]);
      if (got.locator !== null) kept++;
    }
    expect(kept).toBe(2);
  });

  test('a value outside the format, and a policy the cell does not declare, are refused where they are made', () => {
    // The wasm glue throws the core's fault: its code is read here as it is.
    const code = (run: () => unknown): string => { try { run(); return 'valid'; } catch (error) { return (error as { code?: string }).code ?? String(error); } };
    const { core } = machine('Encoder');
    const ok: ReadingNowAnchor = { book: 'book-1', locator: null, page: null, progress: 0, reading: false };
    expect(code(() => core.update(place(ok), 0n))).toBe('valid');
    expect(code(() => core.update(place({ ...ok, book: '' }), 0n))).toBe('readingNow:badText');
    expect(code(() => core.update(place({ ...ok, progress: 1_000_001 }), 0n))).toBe('readingNow:outOfRange');
    expect(code(() => core.update(place({ ...ok, locator: ' ' }), 0n))).toBe('readingNow:badText');
    expect(text(core.local_anchor())).toBe('{"book":"book-1","locator":null,"page":null,"progress":0,"reading":false}');
    core.free();
    // 0.6 has no cell registry: the machine refuses a policy whose fold or take is not the declared one.
    const base = JSON.parse(glue.session_default_policy()) as Record<string, unknown>;
    const make = (policy: Record<string, unknown>): unknown =>
      new glue.ReadingNowCore('a'.repeat(64), JSON.stringify(policy), new glue.ReadingNowOptions('Encoder', glue.NowPlayingHandoffPolicy.Automatic, true), undefined, undefined, new Uint8Array(16));
    expect(code(() => make({ ...base, fold: 'append' }))).toBe('readingNow:policy');
    expect(code(() => make({ ...base, beatMs: 400, holderTimeoutMs: 1500, askTimeoutMs: 300 }))).toBe('valid');
    // The cadences are floors: an interval below them is refused.
    const quick = (publish: bigint | undefined, write: bigint | undefined): unknown => new glue.ReadingNowCore('a'.repeat(64), glue.session_default_policy(),
      new glue.ReadingNowOptions('Encoder', glue.NowPlayingHandoffPolicy.Automatic, true, undefined, publish, write), undefined, undefined, new Uint8Array(16));
    expect([code(() => quick(499n, undefined)), code(() => quick(undefined, 299_999n)), code(() => quick(500n, 300_000n))]).toEqual(['readingNow:interval', 'readingNow:interval', 'valid']);
  });
});
