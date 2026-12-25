import { QueryRefusal, readNow } from './records-read.js';
import type { ColophonSession } from './session.js';
import type { DomainCommand, WriteReceipt } from './types.js';

export const BOOKS = 'reading.books';
/** An answer of the books module: the value, as of `revision`. */
interface Answer<T> { revision: string; value: T }
interface Rows<T> { rows: T[]; total: number; next: string | null }

/** Where a copy is kept: with the person, stored elsewhere, or a place by name (at most 256 bytes). Apart from the reading plan. */
export type BookPlace = 'atHand' | 'away' | (string & {});
export type BookOwnership = 'owned' | 'borrowed' | 'library' | 'service' | 'none';
export type BookFormat = 'print' | 'ebook' | 'audiobook';
export type BookStatus = 'unplanned' | 'wantToRead' | 'reading' | 'paused' | 'finished' | 'doneEnough' | 'abandoned';
export interface BookHolding { ownership: BookOwnership; format?: BookFormat | null; via?: string | null; place?: BookPlace | null }

/** The operation each part of a book last changed with; null for a part never written. */
export interface BookHeads { metadata: string | null; plan: string | null; progress: string | null; loan: string | null; holding?: string | null; activity: string | null }

/** A shelf row: identity, status, where the copy is, and the heads a sync compares. */
export interface CompactBookRow {
  id: string; title: string; creator: string; status: BookStatus; finished?: string | null; finishedYear: number | null; noteCount: number;
  ownership: BookOwnership | null; place: BookPlace | null; heads: BookHeads;
}
/** A cover by address, from a catalogue that has no cover ID. */
export interface BookCover { url: string; source: string; id?: string }
export interface BookValue {
  id: string; title: string; creator: string; isbn?: string | null; catalogKey?: string | null; pages?: number | null; coverID?: number | null; cover?: BookCover | null;
  publicationYear?: number | null; fraction?: number; page?: number | null; revision: string; author: string; authorLabel: string | null; origin: string; clock: number;
}
export interface BookDetail {
  book: BookValue; heads: BookHeads; holding?: BookHolding;
  currentReading: { id: string; status: BookStatus; started?: string | null; finished?: string | null; revision: string };
}

/** Every `books` row, all pages, as one state of the library. */
export function bookRowsNow<T>(session: ColophonSession, args: Record<string, unknown> = {}): T[] {
  const rows: T[] = [];
  for (let cursor: string | null = null; ;) {
    const page: Rows<T> = readNow<Answer<Rows<T>>>(session, BOOKS, 'books', { ...args, limit: 100, ...(cursor === null ? {} : { cursor }) }).value;
    rows.push(...page.rows);
    if (page.next === null) return rows;
    cursor = page.next;
  }
}
/** The book now, or undefined when the library has none with this ID or it was removed. */
export function bookDetailNow(session: ColophonSession, id: string): BookDetail | undefined {
  try { return readNow<Answer<BookDetail>>(session, BOOKS, 'book', { id }).value; } catch (error) {
    if (error instanceof QueryRefusal && (error.reason === 'notFound' || error.reason === 'deleted')) return undefined;
    throw error;
  }
}
export const booksCommand = (kind: string, input: object): DomainCommand => ({ namespace: BOOKS, kind, payloadJson: JSON.stringify(input) });

/** Every book as a shelf row, newest first. */
export async function compactBooks(session: ColophonSession): Promise<CompactBookRow[]> {
  await session.restore();
  return bookRowsNow<CompactBookRow>(session, { fields: 'compact' });
}
export async function bookDetail(session: ColophonSession, id: string): Promise<BookDetail | undefined> {
  await session.restore();
  return bookDetailNow(session, id);
}

// Where a copy is kept

/** Sets a book's holding. Leaving out `format`, `via` or `place` keeps it; null clears it. */
export const setHoldingCommand = (id: string, holding: BookHolding, expect?: string | null): DomainCommand =>
  booksCommand('setHolding', { id, ...holding, expect });

/**
 * Marks where the person's copy is kept; undefined clears it. What else the holding says and the reading plan are
 * unchanged. A copy kept somewhere is a copy the person has, so a book with no holding yet becomes an owned one.
 */
export async function setBookPlace(session: ColophonSession, id: string, place: BookPlace | undefined): Promise<WriteReceipt> {
  await session.restore();
  const observed = session.observedRevision;
  const detail = bookDetailNow(session, id);
  if (!detail) throw new QueryRefusal('notFound', BOOKS, 'book');
  return session.perform(setHoldingCommand(id, { ownership: detail.holding?.ownership ?? 'owned', place: place ?? null }, detail.heads.holding), observed);
}

// What changed since a sync's last pass

/** Each book's heads by its ID: what a sync keeps between passes. */
export type SeenBooks = Record<string, BookHeads>;
export interface BookChange { row: CompactBookRow; /** The parts whose head differs; every written part of a book not seen before. */ parts: (keyof BookHeads)[] }
export interface ChangedBooks { changed: BookChange[]; /** Seen before and no longer in the library. */ removed: string[]; /** What to keep for the next pass. */ seen: SeenBooks }

/** The books whose heads differ from `seen` (`{}` at first), from one list of the shelf: only these need reading again. */
export async function changedBooks(session: ColophonSession, seen: SeenBooks): Promise<ChangedBooks> {
  const rows = await compactBooks(session);
  const before = new Map(Object.entries(seen));
  const changed: BookChange[] = [];
  for (const row of rows) {
    const old = before.get(row.id);
    before.delete(row.id);
    const parts = (Object.keys({ ...old, ...row.heads }) as (keyof BookHeads)[]).filter(part => (old?.[part] ?? null) !== (row.heads[part] ?? null));
    if (!old || parts.length > 0) changed.push({ row, parts });
  }
  return { changed, removed: [...before.keys()], seen: Object.fromEntries(rows.map(r => [r.id, r.heads])) };
}
