/**
 * Notifications of a change that waits, while the page is closed: this browser subscribes at its own push service with the
 * key a home of the library gives, and leaves the address at the homes that can use it (docs/colophon-0.6-stream.md §6).
 * The twin of Swift's `registerForPush` and `turnOffPush`. What a push shows is the service worker's
 * (`@colophon/core/service-worker`).
 *
 * The address is never stored here: the browser holds the subscription. The journal keeps only that the person turned this on.
 */
import { raceAbort } from './errors.js';
import { homeRefusal, HomeLimits, type HomeAnswer } from './transport.js';
import { base64url } from './keys.js';
import type { ConfiguredHome } from './types.js';
import { isAccountFault } from './wasm.js';
import { canonicalJson, type SessionWorker } from './worker.js';

export type PushState =
  /** Not looked at yet (`keepPush`). */
  | { kind: 'unknown' }
  /** This browser can't. `homeScreen`: an iPhone or iPad, where only a page added to the Home Screen can. */
  | { kind: 'unsupported'; homeScreen: boolean }
  /** The person, or the browser's settings, don't allow notifications for this site. Only its settings change that. */
  | { kind: 'blocked' }
  /** No home of the library sends notifications to browsers, or none took this one. */
  | { kind: 'noHome' }
  | { kind: 'off' }
  /** Turned on, but no home could be told yet. It goes on after the next sync, and at the next `keepPush`. */
  | { kind: 'waiting' }
  | { kind: 'on' };

export interface PushOptions {
  /** The app's service worker, which calls `showPushNotices`. Its one push subscription becomes the library's. */
  registration: ServiceWorkerRegistration;
}

/** The longest leaving a library waits for the homes to delete the address. */
const FORGET_MS = 5000;

type Answer = 'registered' | 'absent' | 'refused';
/** A home, the one that orders the library's changes first. @internal */
export interface PushHome { id: string; home: ConfiguredHome; /** It asked for time: nothing goes to it before then. */ paused: boolean }
class PushRefused extends Error {}

/** @internal */
export class BrowserPush {
  private registration: ServiceWorkerRegistration | undefined;
  /** What each home answered to the last thing asked. */
  private answers = new Map<string, Answer>();
  /** Homes that refused once: before a sync a home may not know this browser yet, so each is asked once more. */
  private readonly refusals = new Set<string>();
  /** The key each home gave, `undefined` for one that can't push to browsers. */
  private keys = new Map<string, string | undefined>();
  /** Ended when the person asks for something else: a round for what was asked before stops at once. */
  private turn = new AbortController();
  /** A home hasn't answered yet: asked again after the next sync. */
  private owing = false;
  /** Turned off, and a home still has to be told. */
  private offOwed = false;
  private tail: Promise<unknown> = Promise.resolve();
  private current: PushState = { kind: 'unknown' };

  constructor(private readonly worker: SessionWorker, private readonly life: AbortSignal, private readonly publish: (state: PushState) => void) {}

  private show(state: PushState): PushState {
    const same = state.kind === this.current.kind;
    this.current = state;
    if (!same) this.publish(state);
    return state;
  }

  /** The permission prompt opens before anything is waited for: a browser shows it only inside the click. */
  async turnOn({ registration }: PushOptions): Promise<PushState> {
    const unable = unsupported(registration);
    if (unable) return this.show(unable);
    // Known already: no reason to ask the person for anything.
    if (this.current.kind === 'noHome' && this.refusals.size === 0) return this.current;
    const permission = Notification.permission === 'default' ? await Notification.requestPermission() : Notification.permission;
    if (permission !== 'granted') return this.show({ kind: permission === 'denied' ? 'blocked' : 'off' });
    await this.worker.pushAsked(true);
    this.begin(registration);
    return this.inTurn(() => this.round());
  }

  /** At each open: asks the person nothing. */
  async keep({ registration }: PushOptions): Promise<PushState> {
    const unable = unsupported(registration);
    if (unable) return this.show(unable);
    this.begin(registration);
    return this.inTurn(() => this.round());
  }

  /** Whether every home deleted this browser's address. Whatever they answer, the browser gives the address up. */
  turnOff(within?: AbortSignal): Promise<boolean> {
    this.begin(this.registration);
    return this.inTurn(async () => {
      await this.worker.pushAsked(false);
      this.offOwed = true;
      await this.askHomesToForget(within);
      const registration = this.registration ?? await globalThis.navigator?.serviceWorker?.getRegistration().catch(() => undefined);
      await registration?.pushManager?.getSubscription().then(held => held?.unsubscribe()).catch(() => { /* the homes no longer have it */ });
      if (this.current.kind !== 'unsupported' && this.current.kind !== 'blocked') this.show({ kind: 'off' });
      return !this.offOwed;
    });
  }
  private async askHomesToForget(within?: AbortSignal): Promise<void> {
    const homes = await this.worker.pushHomes();
    await this.askAll(homes ?? [], home => this.removeRoutes(home, undefined, within));
    if (homes?.every(({ id }) => this.answers.get(id) === 'absent')) this.offOwed = false;
  }

  /** The person leaves the library. Never fails, and a home that doesn't answer keeps nobody in. Whether it was on. */
  async forget(): Promise<boolean> {
    if (!await this.worker.pushAsked().catch(() => false)) return false;
    await this.turnOff(AbortSignal.timeout(FORGET_MS)).catch(() => { /* this browser's key and address are deleted next */ });
    this.offOwed = false;
    return true;
  }
  /** Leaving failed: on again as it was. */
  async restore(): Promise<void> {
    await this.worker.pushAsked(true);
    this.begin(this.registration);
    await this.inTurn(() => this.round());
  }

  /** After a sync, beside it: homes that haven't answered are asked again. */
  afterSync(): Promise<unknown> {
    if (!this.offOwed && !this.owing) return Promise.resolve();
    return this.inTurn(async () => {
      if (this.offOwed) await this.askHomesToForget(); else if (this.owing) await this.round();
    });
  }

  private begin(registration: ServiceWorkerRegistration | undefined): void {
    this.registration = registration;
    this.turn.abort();
    this.turn = new AbortController();
    this.answers = new Map(); this.keys = new Map(); this.refusals.clear();
    this.owing = false; this.offOwed = false;
  }
  private inTurn<T>(body: () => Promise<T>): Promise<T> {
    const run = this.tail.then(body);
    this.tail = run.catch(() => {});
    return run;
  }

  /** Brings the browser's subscription and the homes to what the person asked, as far as they answer now. */
  private async round(): Promise<PushState> {
    const { registration } = this, { signal } = this.turn;
    /** `owing`: something didn't answer. A round that was overtaken says nothing. */
    const end = (kind: Exclude<PushState['kind'], 'unsupported'>, owing = false): PushState => {
      if (signal.aborted) return this.current;
      this.owing = owing;
      return this.show({ kind });
    };
    if (!registration || signal.aborted) return this.current;
    const wanted = await this.worker.pushAsked();
    // The site's permission may have been taken back, or reset, in the browser's settings.
    if (Notification.permission === 'denied') return end('blocked');
    const homes = await this.worker.pushHomes();
    if (!homes) return end(wanted ? 'waiting' : 'off', true);
    await Promise.all(homes.filter(({ id, paused }) => !paused && !this.keys.has(id)).map(async home => {
      try {
        const key = webKey(await this.ask(home, 'GET', ''));
        if (!signal.aborted) this.keys.set(home.id, key);
      } catch { /* not known: asked again after the next sync */ }
    }));
    const chosen = homes.find(({ id }) => this.keys.get(id) !== undefined);
    const unasked = homes.findIndex(({ id }) => !this.keys.has(id));
    if (!chosen && unasked < 0) return end('noHome');
    if (!wanted || Notification.permission !== 'granted') return end('off', unasked >= 0);

    let subscription = await registration.pushManager.getSubscription();
    const held = subscription && keyOf(subscription);
    // A subscription holds one key: that of the first home that has one. While a home before it hasn't answered, the
    // subscription may be for that home, and stays.
    const key = held && unasked >= 0 && (!chosen || unasked < homes.indexOf(chosen)) ? held : chosen && this.keys.get(chosen.id);
    if (key === undefined || signal.aborted) return end('waiting', true);
    if (subscription && held !== key) { await subscription.unsubscribe(); subscription = null; }
    if (!subscription) {
      this.answers = new Map();
      try {
        subscription = await raceAbort(registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytesOf(key) }), signal);
      } catch (error) {
        // Not allowed after all, or the browser's push service didn't answer.
        return error instanceof DOMException && error.name === 'NotAllowedError' ? end('blocked') : end('waiting', true);
      }
    }
    const address = `web:${subscription.endpoint}`;
    const usable = homes.filter(({ id }) => this.keys.get(id) === key);
    await this.askAll(usable, home => this.register(home, address));
    const answers = usable.map(({ id }) => this.answers.get(id)), owing = unasked >= 0 || answers.includes(undefined);
    return end(answers.includes('registered') ? 'on' : owing ? 'waiting' : 'noHome', owing);
  }

  private async askAll(homes: PushHome[], ask: (home: PushHome) => Promise<Answer>): Promise<void> {
    const { signal } = this.turn;
    for (const home of homes) {
      const { id } = home;
      if (signal.aborted) return;
      if (home.paused || this.answers.has(id)) continue;
      try {
        const answer = await ask(home);
        if (!signal.aborted) this.answers.set(id, answer);
      } catch (error) {
        const refused = error instanceof PushRefused || isAccountFault(error) && (error.kind === 'Refused' || error.kind === 'Denied');
        if (!refused || signal.aborted) continue;
        if (this.refusals.has(id)) this.answers.set(id, 'refused'); else this.refusals.add(id);
      }
    }
  }

  /** Makes one home hold exactly `address` for this browser: what it registered earlier is deleted. */
  private async register(home: PushHome, address: string): Promise<Answer> {
    const answer = await this.ask(home, 'POST', '/routes', canonicalJson({ kind: 'push', address, reaches: this.reaches }));
    const { id } = fields(answer);
    if (!isRouteId(id)) throw new PushRefused();
    await this.removeRoutes(home, id);
    return 'registered';
  }
  private async removeRoutes(home: PushHome, kept: string | undefined, within?: AbortSignal): Promise<Answer> {
    const { routes } = fields(await this.ask(home, 'GET', '/routes', undefined, within));
    // Anything but a list is a failed read, never "none".
    if (!Array.isArray(routes)) throw new PushRefused();
    const by = `member:${this.worker.memberId}`;
    for (const row of routes as unknown[]) {
      const route = (row ?? {}) as Record<string, unknown>;
      if (route.kind !== 'push' || route.by !== by || route.reaches !== this.reaches || !isRouteId(route.id) || route.id === kept) continue;
      await this.ask(home, 'DELETE', `/routes/${route.id}`, undefined, within);
    }
    return 'absent';
  }

  /** The label of this browser's routes, which the home lists without their address: the site, as the person knows it. */
  private get reaches(): string {
    const scope = this.registration?.scope ?? globalThis.location?.href;
    return (scope === undefined ? '' : new URL(scope).host).slice(0, 128) || 'browser';
  }

  /** One request of this browser's own. Only the base is asked unsigned. Throws for anything but a success; a DELETE of what is gone is one. */
  private async ask({ id, home }: PushHome, method: 'GET' | 'POST' | 'DELETE', path: string, body = '', within?: AbortSignal): Promise<HomeAnswer> {
    const ends = AbortSignal.any([this.life, this.turn.signal, ...(within ? [within] : [])]);
    ends.throwIfAborted();
    const url = home.endpoint.replace(/\/$/, '') + path, bytes = new TextEncoder().encode(body);
    const headers = method === 'POST' ? [{ name: 'Content-Type', value: 'application/json' }] : [];
    if (path !== '') headers.push({ name: 'Authorization', value: `Colophon ${base64url(await this.worker.homeCall(home, method, path, bytes, ends))}` });
    const answer = await home.transport.send({ method, url, headers, body: bytes }, ends);
    if (answer.body.length > HomeLimits.responseBytes(url)) throw new Error('the answer is too long');
    if (answer.status >= 200 && answer.status < 300 || method === 'DELETE' && answer.status === 404) return answer;
    const refusal = homeRefusal(answer);
    if (refusal?.retryAfterSeconds !== undefined) this.worker.pauseHome(id, refusal.retryAfterSeconds);
    // 507 is the home's cap on routes: a refusal, not a home that is unavailable.
    if (refusal?.retryAfterSeconds !== undefined || answer.status === 429 || answer.status >= 500 && answer.status !== 507) throw new Error(`the home answered ${answer.status}`);
    throw new PushRefused(`the home answered ${answer.status}`);
  }
}

function unsupported(registration: ServiceWorkerRegistration | undefined): PushState | undefined {
  if (registration?.pushManager && typeof Notification !== 'undefined') return undefined;
  // Only iPhone and iPad have `standalone`, false in the browser itself.
  return { kind: 'unsupported', homeScreen: (globalThis.navigator as { standalone?: unknown } | undefined)?.standalone === false };
}
function fields(answer: HomeAnswer): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(answer.body));
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
  } catch { return {}; }
}
const isRouteId = (id: unknown): id is string => typeof id === 'string' && /^[0-9a-f]{64}$/.test(id);
/** The key in a home's answer for its base: an uncompressed P-256 point, or undefined when it names none. */
function webKey(base: HomeAnswer): string | undefined {
  const { web } = (fields(base).push ?? {}) as { web?: unknown };
  return typeof web === 'string' && /^B[A-Za-z0-9_-]{86}$/.test(web) ? web : undefined;
}
const keyOf = (subscription: PushSubscription): string | null => {
  const key = subscription.options?.applicationServerKey;
  return key ? base64url(new Uint8Array(key)) : null;
};
const bytesOf = (key: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(key.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
