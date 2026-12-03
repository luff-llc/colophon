import { FetchHomeTransport, HomeLimits, type HomeTransport } from '../session/transport.js';

/** Held history for one account, including signed heads from its current homes. */
export interface AuthorityObjects {
  entries: readonly Uint8Array[];
  heads: readonly Uint8Array[];
  pending?: readonly Uint8Array[];
  predecessor?: readonly Uint8Array[];
}

export interface HomeAuthorityOptions {
  /** Pin the account and configure its current home URLs from service-held configuration. */
  account: string;
  homes: readonly string[];
  transport?: HomeTransport;
  /** Supply predecessor entries when the account claims a Swift predecessor. */
  predecessor?: AuthorityObjects['predecessor'];
  /** Millisecond clock for cache age. */
  now?: () => number;
}

// The smallest headMaxAge allowed by the 0.5 policy. The verifier still checks the age of
// each signed head against the account's actual policy, regardless of when it was fetched.
const CACHE_MS = 30_000;
const MAX_HISTORY_BYTES = 256 * 1024 * 1024;
const MAX_OBJECTS = 1 << 18;
const encode = new TextEncoder();
const decode = new TextDecoder('utf-8', { fatal: true });

interface Envelope { body: string }

export class HomeAuthority {
  readonly account: string;
  private readonly homes: string[];
  private readonly transport: HomeTransport;
  private readonly predecessor: AuthorityObjects['predecessor'];
  private readonly clock: () => number;
  private cached?: { at: number; objects: AuthorityObjects };
  private loading?: Promise<AuthorityObjects>;

  constructor(options: HomeAuthorityOptions) {
    this.account = options.account;
    this.homes = [...new Set(options.homes.map(home => home.replace(/\/$/, '')))];
    if (this.homes.length === 0) throw new TypeError('Configure at least one current home');
    this.transport = options.transport ?? new FetchHomeTransport();
    this.predecessor = options.predecessor;
    this.clock = options.now ?? (() => performance.now());
  }

  /** Load public history and signed heads. Pass this source to verify() to enforce its account pin. */
  load(): Promise<AuthorityObjects> {
    const now = this.clock();
    if (this.cached && now >= this.cached.at && now - this.cached.at < CACHE_MS) {
      return Promise.resolve(this.cached.objects);
    }
    return this.loading ??= this.fetchObjects().then(objects => {
      this.cached = { at: now, objects };
      return objects;
    }).finally(() => { this.loading = undefined; });
  }

  private async fetchObjects(): Promise<AuthorityObjects> {
    const signal = AbortSignal.timeout(HomeLimits.exchangeTimeMs);
    const heads = Promise.allSettled(this.homes.map(base => this.get(base, '/head', signal)));
    const histories = await Promise.allSettled(this.homes.map(base => this.history(base, signal)));
    const entries = new Map<string, Uint8Array>();
    const pending = new Map<string, Uint8Array>();
    let bytes = 0;
    let loaded = false;
    for (const history of histories) {
      if (history.status !== 'fulfilled') continue;
      loaded = true;
      for (const [source, target] of [[history.value.entries, entries], [history.value.pending, pending]] as const) {
        for (const [text, envelope] of source) {
          if (target.has(text)) continue;
          bytes += envelope.length;
          target.set(text, envelope);
        }
      }
    }
    if (!loaded) {
      const first = histories.find(result => result.status === 'rejected');
      throw new Error('No home supplied public authority history', { cause: first?.reason });
    }
    checkSize(entries.size + pending.size, bytes);
    return {
      entries: [...entries.values()], pending: [...pending.values()],
      heads: (await heads).flatMap(result => result.status === 'fulfilled' ? [result.value] : []),
      predecessor: this.predecessor,
    };
  }

  private async history(base: string, signal: AbortSignal) {
    const entries = new Map<string, Uint8Array>();
    const pending = new Map<string, Uint8Array>();
    let bytes = 0;
    const add = (store: Map<string, Uint8Array>, value: unknown): Envelope => {
      if (typeof value !== 'object' || value === null || !('body' in value) || typeof value.body !== 'string') {
        throw new Error('Invalid authority envelope');
      }
      const text = JSON.stringify(value);
      if (!store.has(text)) {
        const envelope = encode.encode(text);
        bytes += envelope.length;
        store.set(text, envelope);
        checkSize(entries.size + pending.size, bytes);
      }
      return value as Envelope;
    };
    let after = 0;
    for (;;) {
      const page = JSON.parse(decode.decode(await this.get(base, `/authority?after=${after}&limit=64`, signal)));
      if (!Array.isArray(page.entries) || !Array.isArray(page.receipts) || typeof page.more !== 'boolean') {
        throw new Error('Invalid authority page');
      }
      let last: Envelope | undefined;
      for (const value of page.entries) last = add(entries, value);
      for (const receipt of page.receipts) add(pending, receipt);
      if (!page.more) break;
      // Fork candidates can share a sequence number, so the entry count is not a cursor.
      if (!last) throw new Error('Empty authority page with more entries');
      after = advance(after, JSON.parse(decode.decode(Uint8Array.from(atob(last.body), c => c.charCodeAt(0)))).seq);
    }
    after = 0;
    for (;;) {
      const page = JSON.parse(decode.decode(await this.get(base, `/pending?after=${after}&limit=64`, signal)));
      if (!Array.isArray(page.objects) || typeof page.more !== 'boolean') throw new Error('Invalid pending page');
      for (const object of page.objects) {
        after = advance(after, object.seq);
        add(pending, object.envelope);
      }
      if (!page.more) break;
      if (page.objects.length === 0) throw new Error('Empty pending page with more objects');
    }
    return { entries, pending };
  }

  private async get(base: string, path: string, signal: AbortSignal): Promise<Uint8Array> {
    const answer = await this.transport.send({ method: 'GET', url: base + path, headers: [], body: new Uint8Array() }, signal);
    if (answer.status !== 200) throw new Error(`Home GET ${path} returned HTTP ${answer.status}`);
    return answer.body;
  }
}

function advance(after: number, seq: unknown): number {
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq <= after) {
    throw new Error('Invalid history page cursor');
  }
  return seq;
}

function checkSize(count: number, bytes: number): void {
  if (count > MAX_OBJECTS || bytes > MAX_HISTORY_BYTES) throw new Error('Home authority history exceeds its download bounds');
}
