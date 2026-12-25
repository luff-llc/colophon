import { bookRowsNow, booksCommand, type BookHolding, type BookStatus } from './books.js';
import { SessionError } from './errors.js';
import type { ColophonSession } from './session.js';
import { glue } from './wasm.js';

/** An export the person chose: one file's bytes, or a folder's files by their path inside it (Amazon's Kindle data). */
export type BooksExportFiles = Uint8Array | Record<string, Uint8Array>;

/** One book in an export, as the import screen lists it. */
export interface ImportCandidate {
  id: string; row: number; title: string; creator: string; isbn: string | null;
  /** Amazon's identifier, for a book from an Amazon page or the Kindle data. */
  asin: string | null;
  /** The plan it would get. */
  status: BookStatus; started: string | null; finished: string | null;
  holding: BookHolding | null;
  /** Notes and highlights that come with it. */
  notes: number;
  /** The library has this book: importing it adds no second one. */
  alreadyInLibrary: boolean;
  /** The library's book it matched, or one with the same title and other authors. */
  match: { inLibrary: string; by: 'id' | 'isbn' | 'titleAndAuthor' } | { sameTitleAs: string } | null;
}
/** A row or value that needed a decision: `reason` is a stable code (`readingListNotABook`, `unreadableDateLeftOut`, …). */
export interface ImportIssue { row: number; id: string | null; field: string; value: string; reason: string }
/** What an export holds, before anything is written. */
export interface ImportPreview { /** `booklist-csv`, `goodreads-csv`, … */ format: string; rows: number; candidates: ImportCandidate[]; issues: ImportIssue[] }
export interface ImportResult {
  /** Writes made: books added, plans and holdings set, notes added. */
  written: number;
  /** Books added to the library. */
  added: number;
  /** Books kept that the library already had, under this ID or another source's. */
  alreadyInLibrary: number;
  /** Books the person once removed: they stay removed. */
  removedLeftAlone: number;
}

/** What an import issue says to the person. */
export function importIssueWords(reason: string): string {
  switch (reason) {
    case 'readingListNotABook': case 'notABookLeftOut': return 'Not a book, so it was left out.';
    case 'noSourceKey': return 'This row has no ID we can keep, so it was skipped.';
    case 'repeatedSourceKey': return 'This row repeats an earlier one, so it was skipped.';
    case 'noTitle': return 'This row has no title, so it was skipped.';
    case 'unreadableDateLeftOut': return 'We couldn’t read this date, so the book was added without it.';
    case 'unknownStatusLeftUnplanned': return 'We didn’t recognize this shelf, so the book was added without a plan.';
    default: return 'This row needs a look.';
  }
}

function withExport<T>(files: BooksExportFiles, body: (source: glue.BooksExport) => T): T {
  const source = new glue.BooksExport();
  try {
    if (files instanceof Uint8Array) source.add('', files);
    else for (const name of Object.keys(files).sort()) source.add(name, files[name]!);
    return body(source);
  } finally { source.free(); }
}

/**
 * Reads an export (Booklist, Goodreads, StoryGraph, a saved Amazon list or cart page or Douban page, HTML or `.webarchive`,
 * or Amazon's Kindle data folder) and marks each book the library has. Nothing is fetched and nothing is written. A file
 * that is none of these throws the core's `import:unreadable`.
 */
export async function previewBooksImport(session: ColophonSession, files: BooksExportFiles): Promise<ImportPreview> {
  await session.restore();
  const rows = JSON.stringify(bookRowsNow<unknown>(session));
  return withExport(files, source => JSON.parse(source.preview(rows)) as ImportPreview);
}

const BATCH = 256;
/**
 * Adds the books the person kept (`chosen`: candidate IDs from the preview, or `'all'`). The core decides every write
 * against the library as it is now: a book it has is not added again, a plan the person changed is left alone, a removed
 * book stays removed. So a run that stopped partway is finished by running it again, and running it twice adds nothing.
 */
export async function addImportedBooks(session: ColophonSession, files: BooksExportFiles, chosen: readonly string[] | 'all'): Promise<ImportResult> {
  await session.restore();
  const only = JSON.stringify(chosen === 'all' ? null : chosen);
  const result: ImportResult = { written: 0, added: 0, alreadyInLibrary: 0, removedLeftAlone: 0 };
  const lease = session.state.context;
  for (let stale = 0, first = true; ;) {
    if (session.state.context !== lease) throw new SessionError('destinationChanged');
    const observed = session.observedRevision;
    const reader = { query: (name: string, args: string): string => session.worker.query('reading.books', name, args) };
    if (!session.hasUsableContent) throw new SessionError('notReady');
    const plan = withExport(files, source => JSON.parse(source.plan(only, reader))) as
      { writes: { kind: string; input: object }[]; report: { books: { unchanged: number; matched: number; removedLeftAlone: number } } };
    if (first) {
      const { unchanged, matched, removedLeftAlone } = plan.report.books;
      Object.assign(result, { alreadyInLibrary: unchanged + matched, removedLeftAlone });
      first = false;
    }
    let from = observed;
    try {
      for (let at = 0; at < plan.writes.length; at += BATCH) {
        const batch = plan.writes.slice(at, at + BATCH);
        await session.perform(batch.map(w => booksCommand(w.kind, w.input)), from);
        result.written += batch.length;
        result.added += batch.filter(w => w.kind === 'addBook').length;
        from = session.observedRevision;
      }
      return result;
    } catch (error) {
      // The library changed since the plan (another device's records arrived): plan again on what it holds now.
      if (!(error instanceof SessionError && error.code === 'staleRevision') || ++stale > 5) throw error;
    }
  }
}
