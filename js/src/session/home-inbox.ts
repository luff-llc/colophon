/**
 * A library home's inbox of devices and apps asking to join (Swift's `HomeInbox`; the reference home's README, "Devices
 * asking to join"). A browser posts its own signed request (`postRequest`) and reads its answer (`requestStatus`):
 * waiting, or declined with the date. Both are open; the envelope proves itself. A device of the library lists what waits
 * (`listRequests`) and declines (`declineRequest`), each with a call signed for exactly that. Only bytes move here: the
 * home decides who may list and decline, and every bound.
 */
import type { HomeAnswer, HomeTransport } from './transport.js';

/** How long a request waits at a home after it was made: seven days, as the core's `JOIN_REQUEST_LIFETIME_MS`, which it doesn't hand out. The one copy here. */
export const REQUEST_LIFETIME_MS = 7 * 86_400_000;

/** What a home says about one request. */
export interface HomeInboxStatus {
  askedMs: number;
  endsMs: number;
  /** When the library answered "Don't Allow"; absent while the request waits. */
  declinedMs?: number;
}

/** The home answered, and not with a status. A request that got no answer is the transport's `HomeTransportError`. */
export class HomeInboxError extends Error {
  /**
   * `notFound`: the home keeps no inbox (an older home), or holds nothing under that ID. `refused`: `code` is its word
   * (`notADevice`, `ended`, `otherLibrary`, …) when it gave one.
   */
  constructor(readonly reason: 'notFound' | 'refused', readonly status: number, readonly code?: string, readonly retryAfterSeconds?: number) {
    super(`the home's inbox answered ${status}${code ? ` ${code}` : ''}`); this.name = 'HomeInboxError';
  }
}

/** The most bytes of an inbox answer that are read as one. */
const ANSWER_BYTES = 64 * 1024;
/** The same for a list: 32 requests of 16 KiB in base64, and room. */
const LIST_BYTES = 1024 * 1024;

/** @internal */
export function fields(answer: HomeAnswer, most = ANSWER_BYTES): Record<string, unknown> {
  if (answer.body.length > most) return {};
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(answer.body));
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
  } catch { return {}; }
}

/** @internal */
export function failure(answer: HomeAnswer): HomeInboxError {
  if (answer.status === 404 || answer.status === 405) return new HomeInboxError('notFound', answer.status);
  const { result } = fields(answer);
  const code = typeof result === 'string' && /^[a-zA-Z:]{1,64}$/.test(result) ? result : undefined;
  const header = answer.headers.find(h => h.name.toLowerCase() === 'retry-after')?.value.trim() ?? '';
  return new HomeInboxError('refused', answer.status, code, /^[0-9]{1,5}$/.test(header) ? Number(header) : undefined);
}

/** A moment a screen can show. */
const isDate = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= 8.64e15;
function statusOf(answer: HomeAnswer, accepted: number[]): HomeInboxStatus {
  const { askedMs, endsMs, declinedMs } = fields(answer);
  // A decline without a real date is no answer, never "it still waits".
  if (!accepted.includes(answer.status) || !isDate(askedMs) || !isDate(endsMs) || declinedMs !== undefined && declinedMs !== null && !isDate(declinedMs)) throw failure(answer);
  return { askedMs, endsMs, ...(isDate(declinedMs) ? { declinedMs } : {}) };
}

const at = (home: string, path: string) => home.replace(/\/+$/, '') + path;

/** Posts a signed request to the library's home, and returns its answer and the ID it is kept under. The same request
 *  again changes nothing, a decline included. `reads` is what this app reads (`account_reads_header(app, version)`): the home
 *  keeps it beside the request, so whoever answers is told when the app is too old. A browser sends it only to a home that
 *  names the header in its own answers: an older one doesn't allow it, and the browser would refuse the whole request. */
export async function postRequest(home: string, request: Uint8Array, transport: HomeTransport, signal?: AbortSignal, reads?: string): Promise<HomeInboxStatus & { id: string }> {
  const answer = await transport.send({
    method: 'POST', url: at(home, '/requests'), body: request,
    headers: [{ name: 'Content-Type', value: 'application/json' }, ...(reads === undefined ? [] : [{ name: 'Colophon-Reads', value: reads }])],
  }, signal);
  const status = statusOf(answer, [200, 201]);
  const { id } = fields(answer);
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) throw failure(answer);
  return { ...status, id };
}

/** The home's answer to the request kept under `id`. `notFound` when it holds none (it ended, or it keeps no inbox). */
export async function requestStatus(home: string, id: string, transport: HomeTransport, signal?: AbortSignal): Promise<HomeInboxStatus> {
  return statusOf(await transport.send({ method: 'GET', url: at(home, `/requests/${id}`), headers: [], body: new Uint8Array() }, signal), [200]);
}

/** A call signed for one inbox action (`ColophonSession.inboxCall`): whom it goes to, how, and its `Authorization`. */
export interface InboxCall { home: string; transport: HomeTransport; authorization: string }
/** The signed requests that wait at the home, with the IDs it gives them. What they say is checked by who reads them. */
export async function listRequests(call: InboxCall, signal?: AbortSignal): Promise<{ id: string; request: Uint8Array }[]> {
  const answer = await call.transport.send({
    method: 'GET', url: at(call.home, '/requests'), headers: [{ name: 'Authorization', value: call.authorization }], body: new Uint8Array(),
  }, signal);
  const { requests } = fields(answer, LIST_BYTES);
  // Anything but a list is a failed read, never an empty one.
  if (answer.status !== 200 || !Array.isArray(requests)) throw failure(answer);
  return requests.flatMap((row: unknown) => {
    const { id, request } = (row ?? {}) as { id?: unknown; request?: unknown };
    if (typeof id !== 'string' || typeof request !== 'string') return [];
    try { return [{ id, request: Uint8Array.from(atob(request), c => c.charCodeAt(0)) }]; } catch { return []; }
  });
}
/** "Don't Allow" for the request kept under `id`: the asking device or app reads it there. */
export async function declineRequest(call: InboxCall, id: string, signal?: AbortSignal): Promise<HomeInboxStatus> {
  return statusOf(await call.transport.send({
    method: 'POST', url: at(call.home, `/requests/${id}/decline`),
    headers: [{ name: 'Content-Type', value: 'application/json' }, { name: 'Authorization', value: call.authorization }], body: new Uint8Array(),
  }, signal), [200]);
}

/** When a request made here ends: its signed `created` plus `REQUEST_LIFETIME_MS`. Undefined for bytes that are no request. */
export function requestEndsMs(request: Uint8Array): number | undefined {
  try {
    const envelope = JSON.parse(new TextDecoder().decode(request)) as { body?: unknown };
    const body = JSON.parse(atob(String(envelope.body))) as { created?: unknown };
    const made = typeof body.created === 'string' ? Date.parse(body.created) : NaN;
    return Number.isNaN(made) ? undefined : made + REQUEST_LIFETIME_MS;
  } catch { return undefined; }
}
