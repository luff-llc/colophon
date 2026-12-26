/**
 * A suggested change to a book, whole, for the person who answers it (Swift's `reviewBook`): one field a line, beside the
 * book as it is now. A change that can't be shown whole can't be accepted from here, and a failed read is never "new".
 */
import { BOOKS } from './books.js';
import { QueryRefusal, readNow } from './records-read.js';
import type { ColophonSession } from './session.js';

type Fields = Record<string, unknown>;
export interface BookReview {
  readonly line: string;
  /** `line` is the whole change, and it can be accepted. */
  readonly whole: boolean;
  /** What the book was read at: the answer is for these. */
  readonly heads: readonly string[];
}

const ACTIONS: Record<string, string> = {
  addBook: 'Add book', editBook: 'Edit book', addNote: 'Add note', editNote: 'Edit note', setPlan: 'Change reading plan', setHolding: 'Change book ownership',
  position: 'Change reading position', resolveNote: 'Choose a note version', resolvePlan: 'Choose a reading plan',
};
const PLANS: Record<string, string> = {
  unplanned: 'No reading plan', wantToRead: 'Want to read', reading: 'Reading', paused: 'Paused', finished: 'Finished', doneEnough: 'Read enough', abandoned: 'Abandoned',
};
const own = <T>(map: Record<string, T>, key: string): T | undefined => Object.hasOwn(map, key) ? map[key] : undefined;
const object = (value: unknown): Fields | undefined => typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Fields : undefined;
const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 3 });

/** A value as it was written, told apart from the words around it: in quotation marks, and what would break the line or turn it spelled out. */
function quoted(value: string): string {
  if (value === '') return 'Empty';
  const spelled: Record<string, string> = { '"': '\\"', '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t' };
  return `"${value.replace(/["\\\p{Cc}\p{Zl}\p{Zp}\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu, c => own(spelled, c) ?? `\\u{${c.codePointAt(0)!.toString(16)}}`)}"`;
}

/** @internal */
export function reviewBook(session: ColophonSession, kind: string, fields: Fields): BookReview {
  const action = own(ACTIONS, kind) ?? 'Change a book', review = [action], shown = new Set(['id']), heads: string[] = [];
  const cannot = (why?: string): BookReview => ({ line: why === undefined ? `${action}\nThe full change isn’t available here.` : `${review.join('\n')}\n${why}`, whole: false, heads });
  const { id } = fields;
  if (typeof id !== 'string' || id === '') return cannot();

  const read = (name: 'book' | 'note', wanted: string): Fields | undefined => {
    try { return object(readNow<{ value?: unknown }>(session, BOOKS, name, { id: wanted }).value); } catch { return undefined; }
  };
  const isNew = (name: 'book' | 'note'): boolean => {
    try { readNow(session, BOOKS, name, { id }); return false; } catch (error) { return error instanceof QueryRefusal && error.reason === 'notFound'; }
  };
  const show = (key: string, label: string): void => {
    const value = own(fields, key);
    const text = value === null ? 'Remove' : typeof value === 'string' ? quoted(value) : Number.isSafeInteger(value) ? String(value) : undefined;
    if (text === undefined) return;
    review.push(`${label} — ${text}`);
    shown.add(key);
  };

  if (kind === 'addBook') {
    if (!isNew('book') || typeof fields.title !== 'string' || typeof fields.creator !== 'string') return cannot();
  } else {
    let bookId: unknown = id, note: Fields | undefined;
    if (kind === 'editNote' || kind === 'resolveNote') { note = read('note', id); bookId = note?.book; }
    if (kind === 'addNote') { if (!isNew('note')) return cannot(); bookId = fields.book; shown.add('book'); }
    if (typeof bookId !== 'string') return cannot();
    const detail = read('book', bookId), book = object(detail?.book), at = object(detail?.heads);
    if (!book || !at || book.id !== bookId || typeof book.title !== 'string' || typeof book.creator !== 'string' || typeof at.metadata !== 'string') return cannot();
    review.push(book.creator === '' ? quoted(book.title) : `${quoted(book.title)} by ${quoted(book.creator)}`);
    heads.push(at.metadata);
    let head: unknown;
    switch (kind) {
      case 'addNote': break;
      case 'editBook': head = at.metadata; break;
      case 'editNote': {
        const info = object(note?.note);
        if (info?.id !== id || typeof note?.text !== 'string') return cannot();
        const more = object(note.extensions);
        if (!more || Object.keys(more).length > 0 || note.alternativeCount !== 0) return cannot('Review this note in the app where it was written.');
        head = info.revision;
        review.push(`Current note — ${quoted(note.text)}`);
        break;
      }
      case 'setPlan': {
        head = at.plan;
        const plan = typeof fields.status === 'string' ? own(PLANS, fields.status) : undefined;
        if (plan === undefined) return cannot();
        shown.add('status');
        if (typeof fields.reread === 'boolean') { if (fields.reread) review.push('Start a new reading'); shown.add('reread'); }
        review.push(plan);
        show('started', 'Started'); show('finished', 'Finished');
        break;
      }
      case 'setHolding':
        head = at.holding ?? null;
        show('ownership', 'Ownership'); show('format', 'Format'); show('via', 'From'); show('place', 'Location');
        break;
      case 'position':
        head = at.progress;
        if (typeof fields.fraction !== 'number') return cannot();
        review.push(percent.format(fields.fraction));
        shown.add('fraction');
        show('page', 'Page');
        break;
      default: return cannot('Review all versions in the books app.');
    }
    if (kind !== 'addNote') {
      if (head === undefined || Object.hasOwn(fields, 'expect') && fields.expect !== head) return cannot('The original has changed.');
      if (typeof head === 'string') heads.push(head);
      shown.add('expect');
    }
  }
  if (kind === 'addBook' || kind === 'editBook') {
    show('title', 'Title'); show('creator', 'Author'); show('isbn', 'ISBN'); show('publicationYear', 'Published'); show('pages', 'Pages'); show('catalogKey', 'Catalog entry');
  } else if (kind === 'addNote' || kind === 'editNote') {
    show('text', 'New text');
    if (kind === 'addNote') { show('quote', 'Quote'); show('location', 'Location'); }
  }
  const line = review.join('\n');
  // Only a complete review can be accepted: a shortened one is never signed.
  return Object.keys(fields).every(key => shown.has(key)) && line.length <= 1200 ? { line, whole: true, heads } : cannot();
}
