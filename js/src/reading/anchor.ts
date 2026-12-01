/**
 * The anchor and presence of the `reading.books/reading-now` cell (sessions §S13), for display, and the conversions
 * between an anchor and a `position` record. The codec and the conversions are the core's (`reading_now_decode_anchor`,
 * `reading_now_decode_presence`, `reading_now_seed_anchor`, `reading_now_position_fields` in the wasm module): nothing
 * here reads JSON bytes or rounds a fraction.
 *
 * Every integer of an anchor lies within 0 … 2^53 − 1, so they are `number`, always safe integers.
 */
import { glue, isAccountFault, plain } from '../session/wasm.js';
import type { ReadingNowPositionFields } from './types.js';

/** The order of the core's verdicts (§S12, shared by §S13): the first check that fails is the answer. */
export const READING_NOW_ERROR_ORDER = ['tooLarge', 'syntax', 'duplicateField', 'notObject', 'unknownField', 'missingField', 'wrongType', 'outOfRange', 'badText', 'notCanonical'] as const;
export type ReadingNowCodingErrorCode = typeof READING_NOW_ERROR_ORDER[number];

/** Bytes or a value the core refused as a `reading-now` anchor or presence value; `code` is the core's verdict. */
export class ReadingNowCodingError extends Error {
  constructor(readonly code: ReadingNowCodingErrorCode) { super(`reading-now: ${code}`); this.name = 'ReadingNowCodingError'; }
}
/** The core's `readingNow:<code>` fault as a `ReadingNowCodingError`; anything else unchanged. */
export function codingError(error: unknown): unknown {
  if (!isAccountFault(error) || !error.code.startsWith('readingNow:')) return error;
  const code = error.code.slice('readingNow:'.length);
  return (READING_NOW_ERROR_ORDER as readonly string[]).includes(code) ? new ReadingNowCodingError(code as ReadingNowCodingErrorCode) : error;
}

/** An anchor's five values, as the core reports them. */
export interface ReadingNowAnchor {
  readonly book: string;
  /** The app's own locator; null when it has none. */
  readonly locator: string | null;
  /** The page; null when the app has no pages. */
  readonly page: number | null;
  /** The fraction read, in millionths. */
  readonly progress: number;
  readonly reading: boolean;
}
/** A presence value's two fields. */
export interface ReadingNowPresence { readonly label: string; readonly reading: boolean }

const n = (v: unknown): number => Number(v as bigint);

/** The anchor in exactly these canonical bytes; anything else throws `ReadingNowCodingError`. */
export function decodeReadingNowAnchor(bytes: Uint8Array): ReadingNowAnchor {
  let a: { book: string; locator?: string; page?: bigint; progress: bigint; reading: boolean };
  try { a = plain(glue.reading_now_decode_anchor(bytes)); } catch (error) { throw codingError(error); }
  return Object.freeze({ book: a.book, locator: a.locator ?? null, page: a.page === undefined || a.page === null ? null : n(a.page), progress: n(a.progress), reading: a.reading });
}
/** The presence value in exactly these canonical bytes; anything else throws `ReadingNowCodingError`. */
export function decodeReadingNowPresence(bytes: Uint8Array): ReadingNowPresence {
  let p: { label: string; reading: boolean };
  try { p = plain(glue.reading_now_decode_presence(bytes)); } catch (error) { throw codingError(error); }
  return Object.freeze({ label: p.label, reading: p.reading });
}

/** What `book(id)` of `reading.books` says of a book's place. */
export interface ReadingNowRecord {
  book: string;
  /** The record's `fraction`. */
  fraction: number;
  /** The record's `page` (null or undefined: none). */
  page?: number | null;
  /** The record's place extension (`extensions.readingNow`), whatever it holds. */
  place?: unknown;
  /** Whether the book is open and being read now (default false). */
  reading?: boolean;
}
/**
 * The anchor a device seeds from a book's record, as canonical bytes (`restoredAnchor`). The locator is kept only
 * when the extension's progress and page are the record's own; otherwise the place is the fraction and page alone,
 * and it may be up to one write interval old.
 */
export function seedReadingNowAnchor(record: ReadingNowRecord): Uint8Array {
  const page = record.page === undefined || record.page === null ? undefined : record.page;
  if (page !== undefined && (!Number.isSafeInteger(page) || page < 0)) throw new ReadingNowCodingError('outOfRange');
  let place: string | undefined;
  if (record.place !== undefined && record.place !== null) { try { place = JSON.stringify(record.place); } catch { place = undefined; } }
  try {
    return glue.reading_now_seed_anchor(record.book, record.fraction, page === undefined ? undefined : BigInt(page), place, record.reading ?? false);
  } catch (error) { throw codingError(error); }
}
/** The fields of the `position` operation that records the anchor `bytes`; the app adds the book's `id`. */
export function readingNowPositionFields(bytes: Uint8Array): ReadingNowPositionFields {
  try { return Object.freeze(JSON.parse(glue.reading_now_position_fields(bytes)) as ReadingNowPositionFields); } catch (error) { throw codingError(error); }
}
/** Whether two anchors hold the same five values. */
export function sameReadingNowAnchor(a: ReadingNowAnchor | undefined, b: ReadingNowAnchor | undefined): boolean {
  return a === b || (!!a && !!b && a.book === b.book && a.locator === b.locator && a.page === b.page && a.progress === b.progress && a.reading === b.reading);
}
/** Whether two anchors name the same place (everything but `reading`). */
export function sameReadingNowPlace(a: ReadingNowAnchor | undefined, b: ReadingNowAnchor | undefined): boolean {
  return !!a && !!b && a.book === b.book && a.locator === b.locator && a.page === b.page && a.progress === b.progress;
}
