import { readFileSync } from 'node:fs';
import type { ColophonSession } from '../session/index.js';
import { CliError } from './args.js';
import { errorInfo } from './members.js';
import { read, write } from './records.js';

export const booksNamespace = 'reading.books';
export const bookStatuses = ['unplanned', 'wantToRead', 'reading', 'paused', 'finished', 'doneEnough', 'abandoned'];

type Fields = Record<string, unknown>;
type Reading = Fields & { status: string; started: string | null; finished: string | null };
export interface BookRow {
  id: string; title: string; creator: string; status: string; started: string | null; finished: string | null; noteCount: number;
}
interface StoredBook {
  book: BookRow & { extensions: Fields };
  heads: { plan: string; metadata: string };
  readings: Reading[];
  deleted: boolean;
}
interface StoredNote {
  note: Fields & { id: string; book: string; text: string; quote?: string | null; location?: string | null; extensions: Fields };
  deleted: boolean;
}
export interface BooksFold { books: Record<string, StoredBook>; notes: Record<string, StoredNote> }

export async function booksQuery<T>(session: ColophonSession, name: string, args: Fields = {}): Promise<T> {
  return JSON.parse(await read(session, booksNamespace, name, JSON.stringify(args))) as T;
}

function object(row: unknown): Fields | undefined {
  return row !== null && typeof row === 'object' && !Array.isArray(row) ? row as Fields : undefined;
}

const encoder = new TextEncoder();

function idOf(value: unknown): string | undefined {
  const id = Number.isSafeInteger(value) ? String(value) : value;
  return typeof id === 'string' && id.length > 0 && encoder.encode(id).length <= 1024 &&
    !/[\x00-\x1f\x7f-\x9f]/.test(id) ? id : undefined;
}

function day(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  // A year or a month stays at that precision: "Read in 2019" is never given a day.
  if (typeof value === 'string' && /^\d{4}$/.test(value) && value !== '0000') return value;
  if (typeof value === 'string' && /^\d{4}-(0[1-9]|1[0-2])$/.test(value) && !value.startsWith('0000')) return value;
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}(?:$|T)/.test(value) && Number.isFinite(Date.parse(value))) {
    const date = value.slice(0, 10);
    if (!date.startsWith('0000') && new Date(date + 'T00:00:00Z').toISOString().slice(0, 10) === date) return date;
  }
  throw new CliError('invalidArgument', 'Expected an ISO reading date.');
}

function textField(value: unknown, field: string, max: number): string {
  if (typeof value === 'string' && encoder.encode(value).length <= max) return value;
  throw new CliError('invalidArgument', `Invalid ${field}.`);
}

function sourceStatus(value: unknown): string | undefined {
  if (typeof value !== 'string' || !value.trim()) return undefined;
  const status = value.trim().toLowerCase();
  if (status === 'inbox' || status === 'wish list' || status === 'at hand') return 'wantToRead';
  if (/^read in \d{4}$/.test(status)) return 'finished';
  if (status === 'parking lot') return 'paused';
  return bookStatuses.find(name => name.toLowerCase() === status) ?? 'unplanned';
}

/** "Read in 2019" with no finish date is a finish in 2019, kept at year precision. */
function readYear(value: unknown): string | null {
  const match = typeof value === 'string' ? /^read in (\d{4})$/i.exec(value.trim()) : null;
  return match && match[1] !== '0000' ? match[1] ?? null : null;
}

function extraFields(row: Fields, mapped: string[]): Fields {
  return Object.fromEntries(Object.entries(row).filter(([key]) => !mapped.includes(key)));
}

export async function importBooks(session: ColophonSession, path: string, dryRun: boolean) {
  let input: Fields | undefined;
  try { input = object(JSON.parse(new TextDecoder().decode(readFileSync(path)))); }
  catch { throw new CliError('invalidArguments', 'Could not read the books export as JSON.'); }
  if (!input || !Array.isArray(input.items) || !Array.isArray(input.notes)) {
    throw new CliError('invalidArguments', 'Expected an object with items and notes arrays.');
  }

  const fold = await booksQuery<BooksFold>(session, 'read');
  const books = new Map(Object.entries(fold.books));
  const notes = new Set(Object.keys(fold.notes));
  const liveBooks = new Set([...books].filter(([, book]) => !book.deleted).map(([id]) => id));
  const denial = await session.writeDenial(booksNamespace);
  const summary = {
    dryRun, booksAdded: 0, booksSkipped: 0, notesAdded: 0, notesSkipped: 0, droppedFields: [] as string[],
    refusals: [] as { kind: string; id: string | null; code: string; message: string }[],
  };
  let wrote = false;

  function refusal(kind: string, id: string | undefined, error: unknown): void {
    const { code, message } = errorInfo(error);
    summary.refusals.push({ kind, id: id ?? null, code, message });
  }

  function payload(value: Fields): string {
    if (denial) throw new CliError(`denied:${denial.reasonRaw ?? 'notGranted'}`, denial.detail);
    const encoded = JSON.stringify(value);
    if (encoder.encode(encoded).length > 256 * 1024) throw new CliError('invalidCommand', 'The record is too large.');
    return encoded;
  }

  async function save(kind: string, encoded: string): Promise<string> {
    if (dryRun) return '';
    const receipt = await write(session, booksNamespace, kind, encoded);
    if (receipt.kind !== 'saved') throw new CliError('notSaved', 'The record write did not complete.');
    wrote = true;
    return receipt.operationId;
  }

  for (const row of input.items) {
    const item = object(row);
    const id = idOf(item?.id);
    let kind = 'addBook';
    try {
      if (!item || id === undefined) throw new CliError('invalidArgument', 'Invalid book ID.');
      const existing = books.get(id);
      if (existing || liveBooks.has(id)) summary.booksSkipped++;
      if (existing?.deleted || (!existing && liveBooks.has(id))) continue;

      // A retry may finish an import whose addBook was saved before its setPlan.
      const importedPlan = object(existing?.book.extensions.source_plan);
      if (existing && (!importedPlan || existing.heads.plan !== existing.heads.metadata)) continue;
      const started = day(item.started_date);
      const finished = day(item.finished_date) ?? readYear(item.status);
      const status = sourceStatus(item.status);
      const plan = status || started || finished || item.added_date != null
        ? { id, status: status ?? (finished ? 'finished' : started ? 'reading' : 'unplanned'), started, finished } : undefined;
      if (existing && (!plan || importedPlan?.status !== plan.status || importedPlan?.started !== started ||
          importedPlan?.finished !== finished)) continue;

      if (plan) kind = 'setPlan';
      if (plan) payload(plan);
      let expect = existing?.heads.plan;
      if (!existing) {
        kind = 'addBook';
        const title = textField(item.title, 'title', 16_384);
        if (!title.trim()) throw new CliError('invalidArgument', 'The book title is empty.');
        const creator = textField(item.author ?? '', 'author', 4096);
        const source = extraFields(item, ['id', 'title', 'author']);
        expect = await save(kind, payload({
          id, title, creator, source, ...(plan && { source_plan: { finished, started, status: plan.status } }),
        }));
        liveBooks.add(id);
        summary.booksAdded++;
      }
      if (plan) {
        kind = 'setPlan';
        await save(kind, JSON.stringify({ ...plan, expect }));
      }
    } catch (error) { refusal(kind, id, error); }
  }

  for (const row of input.notes) {
    const item = object(row);
    const id = idOf(item?.id);
    try {
      if (!item || id === undefined) throw new CliError('invalidArgument', 'Invalid note ID.');
      if (notes.has(id)) { summary.notesSkipped++; continue; }
      const book = idOf(item.item_id ?? item.book_id ?? item.reading_item_id);
      if (book === undefined || !liveBooks.has(book)) {
        throw new CliError('notFound', 'The note has no live parent book.');
      }
      const text = textField(item.content ?? item.text ?? item.body ?? (typeof item.quote === 'string' ? '' : undefined), 'note text', 262_144);
      const quote = item.quote == null ? item.quote : textField(item.quote, 'quote', 262_144);
      const place = item.location ?? item.page;
      const location = place == null ? place : textField(typeof place === 'number' ? String(place) : place, 'location', 4096);
      const source = extraFields(item, ['id', 'item_id', 'book_id', 'reading_item_id', 'content', 'text', 'body', 'quote', 'location', 'page']);
      await save('addNote', payload({ id, book, text, quote, location, source }));
      notes.add(id);
      summary.notesAdded++;
    } catch (error) { refusal('addNote', id, error); }
  }
  return { summary, wrote };
}
