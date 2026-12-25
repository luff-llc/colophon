import { SessionError } from './errors.js';
import { readNow, recordsNow } from './records-read.js';
import type { ColophonSession } from './session.js';
import type { DomainCommand } from './types.js';
import { glue } from './wasm.js';

/**
 * Points at a record in another app's data: a closed object checked for shape only. `anchor` (at most 1024 canonical
 * bytes) says where in the record: a text range, a page, a second. Holding a ref gives no access to what it names.
 */
export interface RecordRef { namespace: string; kind: string; id: string; anchor?: Record<string, unknown> }

/** Whether `value` is a well-formed ref, by the rule the library's kinds use. */
export const isRecordRef = (value: unknown): value is RecordRef => {
  const text = JSON.stringify(value) as string | undefined;
  return text !== undefined && glue.valid_record_ref(text);
};

/** A ref, or `invalidCommand` when a part of it is malformed. */
export function recordRef(namespace: string, kind: string, id: string, anchor?: Record<string, unknown>): RecordRef {
  const ref: RecordRef = { namespace, kind, id, ...(anchor === undefined ? {} : { anchor }) };
  if (!isRecordRef(ref)) throw new SessionError('invalidCommand');
  return ref;
}

/**
 * The link that opens `ref` in an app with this `library.app` link template. Undefined when the template is not a link to
 * an app or a site: it is another app's record, so one a page would run (`javascript:`) is never returned.
 */
export const recordLink = (template: string, ref: RecordRef): string | undefined => glue.record_link(template, JSON.stringify(ref));

// Marks

/** The namespaces whose highlights and notes the `marks` query lists. */
export const markNamespaces = ['reading.saved', 'reading.books', 'listening.podcasts'] as const;
export type MarkNamespace = typeof markNamespaces[number];

/** A highlight or note in the one shape every reading namespace answers with. */
export interface Mark {
  /** Opens where the mark lives; its anchor is the place inside the record. */
  ref: RecordRef;
  /** The mark's own ID in its namespace. */
  mark: string;
  quote: string | null;
  note: string | null;
  /** The place in words, such as a page or a time. */
  place: string | null;
  via: string | null;
  author: string;
  authorLabel: string | null;
  authorKind: 'person' | 'agent';
  /** The author's claimed time, when it is known. */
  at: string | null;
  clock: number;
}
export interface MarksPage { items: Mark[]; /** Where the next page starts; null at the end. */ nextOffset: number | null }

/** One page of a namespace's live highlights and notes, newest first (`limit`: default 50, at most 200). */
export async function marks(session: ColophonSession, namespace: MarkNamespace, page: { offset?: number; limit?: number } = {}): Promise<MarksPage> {
  await session.restore();
  return readNow<MarksPage>(session, namespace, 'marks', { ...page });
}

// Connections

/** How two records are connected, when the person says. */
export const connectionRelations = ['related', 'supports', 'challenges', 'builds on'] as const;
export type ConnectionRelation = typeof connectionRelations[number];

/** Two records joined in the person's own words. It holds refs and those words only, never copied content. */
export interface Connection {
  id: string; from: RecordRef; to: RecordRef;
  relation?: ConnectionRelation;
  /** Why, in the person's words. */
  reason?: string;
  /** How it was made, such as the app's name. */
  via?: string;
}

/** Writes a connection (`connections.connection`). A malformed end is `invalidCommand`. */
export function connectionCommand(connection: Omit<Connection, 'id'> & { id?: string }): DomainCommand {
  const { id = crypto.randomUUID(), from, to, relation, reason, via } = connection;
  if (!isRecordRef(from) || !isRecordRef(to)) throw new SessionError('invalidCommand');
  return { namespace: 'connections', kind: 'connection', payloadJson: JSON.stringify({ id, from, to, relation, reason, via }) };
}

const sameRecord = (a: RecordRef, b: RecordRef): boolean => a.namespace === b.namespace && a.kind === b.kind && a.id === b.id;

/** The library's connections; with `touching`, those with an end on that record, whatever the place inside it. */
export async function connections(session: ColophonSession, touching?: RecordRef): Promise<Connection[]> {
  await session.restore();
  const all = recordsNow<Omit<Connection, 'id'>>(session, 'connections', 'connection').map(r => ({ id: r.id, ...r.value }));
  return touching ? all.filter(c => sameRecord(c.from, touching) || sameRecord(c.to, touching)) : all;
}
