import { bookDetailNow, bookRowsNow, BOOKS, booksCommand, type BookDetail } from './books.js';
import { SessionError, throwIfAborted } from './errors.js';
import { QueryRefusal } from './records-read.js';
import type { ColophonSession } from './session.js';
import type { WriteReceipt } from './types.js';
import { glue } from './wasm.js';

/** What a lookup sends to a catalogue: the only book details that leave the library. */
export interface BookQuery { title: string; creator: string; isbn?: string | null }
export type BookSource = 'openlibrary' | 'google' | 'weread';

/** One edition, merged from every catalogue that has it. */
export interface BookEdition {
  title: string; creator: string | null; isbn: string | null; isbns: string[]; publisher: string | null; year: number | null; pages: number | null; language: string | null;
  /** Each catalogue's own ID for it. */
  ids: Partial<Record<BookSource, string>>;
  covers: { source: BookSource; url: string; coverID: number | null }[];
  /** `sure`: the same ISBN. `likely`: the same main title and an author in common. `unsure`: a person decides. */
  confidence: 'sure' | 'likely' | 'unsure';
  /** The one an automatic fill may take. */
  automatic: boolean;
  /** The credit and link to show beside it. */
  attribution: { source: BookSource; label: string; link: string | null }[];
}
/** The editions, best first, and one line for each catalogue that failed; the others still count. */
export interface BookLookup { editions: BookEdition[]; failures: string[] }

export interface LookupOptions {
  /** A Google Books API key, held by the app; without one only Open Library is asked. */
  googleKey?: string;
  /** Default: the page's `fetch`. */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  signal?: AbortSignal;
}
const TIMEOUT_MS = 20_000;

/**
 * Asks every catalogue for `book` and ranks what they answer. The core builds the requests, reads the answers and ranks
 * them; the page only fetches, with no cookies and no referrer. Needs no library.
 */
export async function lookupBook(book: BookQuery, options: LookupOptions = {}): Promise<BookLookup> {
  const query = JSON.stringify({ title: book.title, creator: book.creator, isbn: book.isbn });
  const requests = JSON.parse(glue.books_lookup_requests(query, options.googleKey)) as { source: BookSource; url: string }[];
  const get = options.fetch ?? ((url: string, init: RequestInit) => fetch(url, init));
  const unreached: string[] = [];
  const answers = await Promise.all(requests.map(async ({ source, url }) => {
    const deadline = AbortSignal.timeout(TIMEOUT_MS);
    try {
      const response = await get(url, { headers: { Accept: 'application/json' }, credentials: 'omit', referrerPolicy: 'no-referrer',
        signal: options.signal ? AbortSignal.any([options.signal, deadline]) : deadline });
      return { source, status: response.status, body: await response.text() };
    } catch {
      // The key is in the URL, and a fetch error may quote it: name the catalogue only.
      unreached.push(`${source} was not reached`);
      return undefined;
    }
  }));
  throwIfAborted(options.signal);
  const ranked = JSON.parse(glue.books_lookup_rank(query, JSON.stringify(answers.filter(a => a !== undefined)), options.googleKey)) as BookLookup;
  return { editions: ranked.editions, failures: [...new Set([...ranked.failures, ...unreached])] };
}

/**
 * Keeps the edition the person picked for a book: its cover (`cover`: the address of the one they chose among several),
 * catalogue key, ISBN, year and pages replace the book's. The title and author stay the person's own.
 */
export async function pickEdition(session: ColophonSession, id: string, edition: BookEdition, cover?: string): Promise<WriteReceipt> {
  await session.restore();
  const observed = session.observedRevision;
  const detail = bookDetailNow(session, id);
  if (!detail) throw new QueryRefusal('notFound', BOOKS, 'book');
  const input = JSON.parse(glue.books_lookup_pick(JSON.stringify(detail), JSON.stringify(edition), cover)) as object | null;
  // An edition that says nothing has nothing to write.
  if (!input) throw new SessionError('invalidCommand');
  return session.perform(booksCommand('editBook', input), observed);
}

export interface FillOptions extends LookupOptions {
  /** Look and report; write nothing. */
  dryRun?: boolean;
  /** Also list covers already there whose edition no longer matches. None is rewritten. */
  checkFilled?: boolean;
  /** At most this many books looked up. */
  limit?: number;
}
export interface FilledBook { id: string; title: string; /** The fields written, each blank before. */ set: Record<string, unknown>; confidence: 'sure' | 'likely'; edition: string | null; operation?: string }
export interface FillReport {
  dryRun: boolean; looked: number; filled: FilledBook[];
  /** No edition was sure enough: the person picks. */
  needsALook: { id: string; title: string; creator: string; options: BookEdition[] }[];
  doubtful: { id: string; title: string; creator: string; coverID: number | null; catalogKey: string | null; best: BookEdition | null }[];
  failures: { id: string; detail: string }[];
}
type Decision = { outcome: 'write'; entry: FilledBook; input: object } | { outcome: 'needsALook'; entry: FillReport['needsALook'][number] }
  | { outcome: 'doubtful'; entry: FillReport['doubtful'][number] } | { outcome: 'settled' };

/**
 * Fills the blank cover, catalogue key, ISBN, year and pages of books with no cover, from a sure or likely edition. A
 * value the library has is never replaced. The report lists every write and every book left for the person.
 */
export async function fillBookCovers(session: ColophonSession, options: FillOptions = {}): Promise<FillReport> {
  await session.restore();
  const report: FillReport = { dryRun: options.dryRun ?? false, looked: 0, filled: [], needsALook: [], doubtful: [], failures: [] };
  const lease = session.state.context;
  const wanted = (id: string): BookDetail | undefined => {
    const detail = bookDetailNow(session, id);
    return detail && glue.books_lookup_wanted(JSON.stringify(detail), options.checkFilled ?? false) ? detail : undefined;
  };
  const words = ({ book }: BookDetail): string => JSON.stringify([book.title, book.creator, book.isbn]);
  for (const { id } of bookRowsNow<{ id: string }>(session, { fields: 'compact' })) {
    throwIfAborted(options.signal);
    if (options.limit !== undefined && report.looked >= options.limit) break;
    const asked = wanted(id);
    if (!asked) continue;
    report.looked++;
    const { editions, failures } = await lookupBook(asked.book, options);
    report.failures.push(...failures.map(detail => ({ id, detail })));
    if (session.state.context !== lease) throw new SessionError('destinationChanged');
    // The answer took a while: decide on the book as it is now, so nothing the person wrote meanwhile is touched.
    const observed = session.observedRevision;
    const now = wanted(id);
    if (!now) continue;
    if (words(now) !== words(asked)) { report.failures.push({ id, detail: 'the book changed while it was looked up' }); continue; }
    const decision = JSON.parse(glue.books_lookup_fill(JSON.stringify(now), JSON.stringify(editions))) as Decision;
    if (decision.outcome === 'needsALook') report.needsALook.push(decision.entry);
    else if (decision.outcome === 'doubtful') report.doubtful.push(decision.entry);
    else if (decision.outcome === 'write') {
      if (report.dryRun) { report.filled.push(decision.entry); continue; }
      try {
        const receipt = await session.perform(booksCommand('editBook', decision.input), observed);
        report.filled.push({ ...decision.entry, ...(receipt.kind === 'saved' ? { operation: receipt.operationId } : {}) });
      } catch (error) {
        // The library moved between the read and the write: this book waits for the next pass.
        if (!(error instanceof SessionError && error.code === 'staleRevision')) throw error;
        report.failures.push({ id, detail: error.message });
      }
    }
  }
  return report;
}
