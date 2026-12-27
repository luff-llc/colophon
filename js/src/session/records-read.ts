import { SessionError } from './errors.js';
import type { ColophonSession } from './session.js';

/** A query the library answered with a reason instead of a value (`notFound`, `deleted`, `notGranted`, …). */
export class QueryRefusal extends Error {
  constructor(readonly reason: string, namespace: string, name: string) { super(`${namespace} ${name}: ${reason}`); this.name = 'QueryRefusal'; }
}

/**
 * One query answered from what this device holds now, without waiting: several in a row see one state of the library, so
 * the pages of a list agree with each other. `session.query` is the same query for a caller that does not need that.
 */
export function readNow<T>(session: ColophonSession, namespace: string, name: string, args: Record<string, unknown> = {}): T {
  if (!session.hasUsableContent) throw new SessionError('notReady');
  const answer = JSON.parse(session.worker.query(namespace, name, JSON.stringify(args))) as { ok?: unknown; reason?: unknown; failure?: unknown } | null;
  const refused = answer?.ok === false ? answer.reason : answer?.failure;
  if (refused !== undefined) throw new QueryRefusal(String(refused), namespace, name);
  return answer as T;
}

/** A record of a namespace that declares its kinds. */
export interface KindRecord<T> { id: string; value: T }

/** The record `id` of `kind`, or undefined when there is none. */
export const recordNow = <T>(session: ColophonSession, namespace: string, kind: string, id: string): T | undefined =>
  readNow<KindRecord<T> | null>(session, namespace, 'get', { kind, id })?.value;

/** Every record of `kind`, in `id` order. */
export function recordsNow<T>(session: ColophonSession, namespace: string, kind: string): KindRecord<T>[] {
  const out: KindRecord<T>[] = [];
  for (let cursor: string | null = null; ;) {
    const page: { items: KindRecord<T>[]; nextCursor: string | null } =
      readNow(session, namespace, 'list', { kind, limit: 200, ...(cursor === null ? {} : { cursor }) });
    out.push(...page.items);
    if (page.nextCursor === null) return out;
    cursor = page.nextCursor;
  }
}
