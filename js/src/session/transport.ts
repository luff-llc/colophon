import { HomeTransportError } from './errors.js';

export interface HomeHeader { name: string; value: string }
/** A request for a home, as plain values: the engine's (`ExchangeStep.request`), or one of the session's own. */
export interface HomeRequest { method: 'GET' | 'POST' | 'PUT' | 'DELETE'; url: string; headers: HomeHeader[]; body: Uint8Array }
export interface HomeAnswer { status: number; headers: HomeHeader[]; body: Uint8Array }

/**
 * Performs the HTTP requests the engine returns for a home. The engine owns every decision: this only moves bytes.
 * `signal` is aborted when the pass is cancelled or its deadline passes; an implementation must stop then.
 */
export interface HomeTransport {
  send(request: HomeRequest, signal?: AbortSignal): Promise<HomeAnswer>;
}

/** The bounds a session holds a home to, so that a hostile or broken home cannot take memory or hold a pass. */
export const HomeLimits = {
  /** The most bytes of one response: the signed head 64 KiB, a blob chunk 1 MiB, a record 41 MiB, anything else 32 MiB. */
  responseBytes(url: string): number {
    let path = url;
    try { path = new URL(url).pathname; } catch { /* judged as written */ }
    if (path.endsWith('/head') || path.includes('/records/heads/')) return 64 * 1024;
    if (path.includes('/records/blobs/')) return 1024 * 1024;
    if (path.includes('/records/')) return 41 * 1024 * 1024;
    return 32 * 1024 * 1024;
  },
  /** Steps (requests and calls) in one pass with one home, and passes in one exchange. */
  stepsPerPass: 20_000,
  passes: 4,
  /** Rounds with every home before a change that ends someone's writing: it needs one in which nothing moved. */
  finalPasses: 16,
  /** The longest one exchange with one home may take, transport included. */
  exchangeTimeMs: 180_000,
  /** The longest a busy home that asked for `asked` seconds is left alone. The engine names the time within it: the seconds
   *  asked for (5 without any, an hour at most), and up to a quarter more, a minute at most. */
  longestWaitMs(asked: number | undefined): number {
    const seconds = Math.min(asked ?? HomeLimits.busyDefaultSeconds, HomeLimits.retryAfterCapSeconds);
    return (seconds + Math.min(seconds / 4, 60)) * 1000;
  },
  /** The longest any `Retry-After` is honoured, whichever answer carries it. The engine keeps to the same. */
  retryAfterCapSeconds: 3_600,
  /** How long a busy home is left alone that names no whole seconds. */
  busyDefaultSeconds: 5,
  /** The longest a change of the library waits for the homes to take it before it is kept here and sent later. */
  offerTimeMs: 15_000,
  /** How long what this device does by itself is not done again after the homes refused it, if the library stays as it is. */
  holdOffMs: 86_400_000,
  /** How long a refusal because another device's change came first is given to settle before the person is told. */
  forkSettlesMs: 3_600_000,
  /** The longest one request may take, from the first byte sent to the last byte read. */
  requestTimeMs: 60_000,

  /**
   * `https`, or `http` to a loopback address when `allowingLoopbackHttp` (tests): `localhost`, a literal IPv4 address in
   * `127.0.0.0/8` or the literal `::1`. The URL is parsed and the host compared as a whole, never by prefix: a name
   * such as `127.attacker.example` is a remote host. A URL with a username or password is refused.
   */
  isAllowed(endpoint: string, allowingLoopbackHttp: boolean): boolean {
    let url: URL;
    try { url = new URL(endpoint); } catch { return false; }
    if (url.username !== '' || url.password !== '' || url.hostname === '') return false;
    if (url.protocol === 'https:') return true;
    if (url.protocol !== 'http:' || !allowingLoopbackHttp) return false;
    return HomeLimits.isLoopbackLiteral(url.hostname);
  },
  /** `host` as `URL.hostname` gives it: lowercase, IPv6 in brackets, IPv4 in canonical dotted decimal. */
  isLoopbackLiteral(host: string): boolean {
    const h = host.toLowerCase();
    if (h === 'localhost') return true;
    if (h === '[::1]' || h === '::1') return true;
    const parts = h.split('.');
    if (parts.length !== 4) return false;
    const octets: number[] = [];
    for (const part of parts) {
      if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return false;
      const n = Number(part);
      if (n > 255) return false;
      octets.push(n);
    }
    return octets[0] === 127;
  },
};

export interface FetchTransportOptions {
  /** Testing option: allow plain `http` to a loopback address. */
  allowingLoopbackHttp?: boolean;
  /** The longest one request may take in all (default `HomeLimits.requestTimeMs`). */
  requestTimeMs?: number;
  fetch?: typeof fetch;
}

/**
 * `fetch` with no cookies, no cache, no referrer and no followed redirect. Only `https` is sent unless
 * `allowingLoopbackHttp` permits plain `http` to a loopback address. The response is read in pieces and refused as soon
 * as it passes `HomeLimits.responseBytes`; one deadline covers the whole request, the body included.
 *
 * Redirects: a runtime that shows the 3xx answer (Bun, Node) hands it to the engine, which reports it as a fault. A
 * browser hides it (an opaque redirect): that is `HomeTransportError('redirected')`, and the pass is abandoned.
 */
export class FetchHomeTransport implements HomeTransport {
  private readonly allowingLoopbackHttp: boolean;
  private readonly requestTimeMs: number;
  private readonly fetcher: typeof fetch;
  constructor(options: FetchTransportOptions = {}) {
    this.allowingLoopbackHttp = options.allowingLoopbackHttp ?? false;
    this.requestTimeMs = options.requestTimeMs ?? HomeLimits.requestTimeMs;
    this.fetcher = options.fetch ?? ((input, init) => fetch(input, init));
  }

  async send(request: HomeRequest, signal?: AbortSignal): Promise<HomeAnswer> {
    if (!HomeLimits.isAllowed(request.url, this.allowingLoopbackHttp)) throw new HomeTransportError('insecureEndpoint', `not https: ${request.url}`);
    const limit = HomeLimits.responseBytes(request.url);
    const deadline = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; deadline.abort(); }, this.requestTimeMs);
    const onAbort = () => deadline.abort();
    if (signal?.aborted) deadline.abort(); else signal?.addEventListener('abort', onAbort, { once: true });
    try {
      const headers = new Headers();
      for (const h of request.headers) headers.append(h.name, h.value);
      let response: Response;
      try {
        response = await this.fetcher(request.url, {
          method: request.method, headers,
          body: request.method === 'GET' || request.method === 'DELETE' ? undefined : request.body.slice(),
          redirect: 'manual', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', mode: 'cors',
          signal: deadline.signal,
        });
      } catch (error) {
        throw this.failure(error, timedOut);
      }
      if (response.type === 'opaqueredirect' || response.status === 0) {
        throw new HomeTransportError('redirected', 'the home answered with a redirect, which is never followed');
      }
      const declared = Number(response.headers.get('content-length') ?? '0');
      if (Number.isFinite(declared) && declared > limit) {
        await response.body?.cancel().catch(() => {});
        throw new HomeTransportError('responseTooLarge', `response over ${limit} bytes`, limit);
      }
      let body: Uint8Array;
      try { body = await readBounded(response, limit); } catch (error) {
        if (error instanceof HomeTransportError) throw error;
        throw this.failure(error, timedOut);
      }
      const answerHeaders: HomeHeader[] = [];
      response.headers.forEach((value, name) => { answerHeaders.push({ name, value }); });
      return { status: response.status, headers: answerHeaders, body };
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
    }
  }

  private failure(error: unknown, timedOut: boolean): HomeTransportError {
    if (timedOut) return new HomeTransportError('timeout', `no answer within ${this.requestTimeMs} ms`);
    return new HomeTransportError('offline', error instanceof Error ? error.message : 'offline', undefined, { cause: error });
  }
}

/** Reads a response body in pieces, refusing it the moment it passes `limit`. */
async function readBounded(response: Response, limit: number): Promise<Uint8Array> {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const pieces: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel().catch(() => {});
      throw new HomeTransportError('responseTooLarge', `response over ${limit} bytes`, limit);
    }
    pieces.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const piece of pieces) { out.set(piece, at); at += piece.length; }
  return out;
}

/** Something this host refused about a home on its own account (beside the engine's faults). */
export type HomeProblem =
  /** The configured endpoint is not `https`; the home is not contacted. */
  | { kind: 'insecureEndpoint'; url: string }
  /** A response passed its bound and was refused unread. */
  | { kind: 'responseTooLarge'; limit: number }
  /** A pass with this home took more than `HomeLimits.stepsPerPass` steps; it was stopped. */
  | { kind: 'tooManySteps'; steps: number }
  /** An exchange with this home took longer than its deadline; it was stopped. */
  | { kind: 'tooSlow'; seconds: number }
  /** The home answered with a redirect a browser hides; nothing was followed. */
  | { kind: 'redirected' }
  /** A request needed a call this host cannot bind to its exact request. No call was sent. */
  | { kind: 'callNotBound'; why: string }
  /** This device's own check of the call refused it, by the home's rule over what the device holds. No call was sent. */
  | { kind: 'callRefused'; code: string }
  /** The engine still had a request outstanding after the pass was abandoned and run again once: the pass could not
   *  finish, and the exchange failed. */
  | { kind: 'stillWaiting' }
  /**
   * A home refused a request of this device with a `refused:<reason>` result (spec §14, §19). `code` is the result as
   * the home gave it, validated against the result grammar and bounded (`homeRefusal`); a name this session does not
   * know, the reserved `refused:overQuota`, `refused:noEntitlement`, `refused:closed`, `refused:notProvisioned` and
   * `refused:subscriptionLapsed`
   * included, is shown as received. It refuses only that request: an unverified remote claim, never a verified state of
   * the account (`refused:closed` is not evidence that anything was deleted; `refused:revoked` is not proof of
   * revocation). A signed denial ends the pass. A named PUT refusal affects only that write. `retryAfterSeconds` is the
   * home's `Retry-After`, honoured: the home is not contacted again before then.
   */
  | { kind: 'remoteCallRefused'; code: string; retryAfterSeconds?: number }
  /** The home needs an upgrade to take this authority entry. The rest of sync can continue. */
  | { kind: 'authorityDeferred'; warning: string }
  /** One transport failed during an ordinary multi-home sync. Other homes can still supply records. */
  | { kind: 'offline' }
  /** The home is unavailable or sent a retry deadline without a named refusal. */
  | { kind: 'homeUnavailable'; retryAfterSeconds?: number }
  /** This device asked to join and holds no grant for itself, and a home (or its own check) answered `refused:revoked`:
   *  in 0.5 that is the result for a member no grant names (`refused:notGranted` is reserved), so the device is waiting
   *  for approval, not revoked. A device that holds its own verified revocation is `denied`. */
  | { kind: 'waitingForApproval' };

/** Words a host may show for a home's state. */
export const HomeWords = {
  /** A home could not be reached or asked the session to retry later. */
  unavailable: 'The home is not available right now. This app will try again.',
  /** The home has a change to the library that this version can't read, so nothing is sent. */
  cannotRead: 'This app can’t read the library’s latest changes, so it sends nothing. Update the app.',
} as const;

/** What a session reads from a home's error answer (`homeRefusal`). */
export interface HomeRefusal { status: number; code?: string; retryAfterSeconds?: number }
const NAMED_RESULTS = new Set(['ok', 'malformed', 'badSignature', 'newerFormat', 'unavailable']);
/** A result the spec's §1 grammar allows: a named one, or `refused:<reason>` with a reason of a lower-case letter then
 *  letters and digits, at most 48 characters. */
export function isResultCode(text: string): boolean {
  if (NAMED_RESULTS.has(text)) return true;
  return /^refused:[a-z][A-Za-z0-9]{0,47}$/.test(text);
}
/**
 * An answer's `Retry-After` in whole seconds, from 1 to an hour. One that isn't whole seconds (a date) counts on a busy answer
 * (429 or 503) as five, and on any other as none.
 * @internal
 */
export function retryAfterSeconds(answer: HomeAnswer): number | undefined {
  const text = answer.headers.find(h => h.name.toLowerCase() === 'retry-after')?.value.trim();
  if (text === undefined) return undefined;
  if (/^[0-9]+$/.test(text)) return Math.min(Math.max(Number(text), 1), HomeLimits.retryAfterCapSeconds);
  return answer.status === 429 || answer.status === 503 ? HomeLimits.busyDefaultSeconds : undefined;
}

/**
 * The one thing a session reads from a home's error answer: its `result`, only when valid (`isResultCode`), from a JSON
 * body of at most 64 KiB; every other byte of the body is dropped, never echoed. With it, `Retry-After` in whole seconds
 * (`retryAfterSeconds`). Undefined for a success, or an answer that carries neither.
 */
export function homeRefusal(answer: HomeAnswer): HomeRefusal | undefined {
  if (answer.status < 400) return undefined;
  let code: string | undefined;
  if (answer.body.length <= 64 * 1024) {
    try {
      const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(answer.body));
      const result = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>).result : undefined;
      if (typeof result === 'string' && isResultCode(result)) code = result;
    } catch { /* not JSON: no result */ }
  }
  const retry = retryAfterSeconds(answer);
  if (code === undefined && retry === undefined) return undefined;
  return { status: answer.status, ...(code !== undefined ? { code } : {}), ...(retry !== undefined ? { retryAfterSeconds: retry } : {}) };
}

export interface HomeIssue { home: string; problem: HomeProblem }

export type HomeSyncState =
  | { kind: 'disabled' } | { kind: 'idle' } | { kind: 'syncing' } | { kind: 'unauthorized' }
  | { kind: 'offline'; reason: string } | { kind: 'error'; reason: string };
