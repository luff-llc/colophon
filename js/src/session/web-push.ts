/**
 * Notifications of a change that waits, while the page is closed: this browser subscribes at its own push service with the
 * key a home of the library gives, and leaves the address at the homes that can use it (docs/colophon-0.6-stream.md §6).
 * The twin of Swift's `registerForPush` and `turnOffPush`. What a push shows is the service worker's
 * (`@colophon/core/service-worker`).
 *
 * A home may drop the address later: it does when a push fails for good, and when this browser's access ends. So the homes are
 * asked again after the first sync an hour later (a page that is shown again syncs), and once access that had ended is back.
 *
 * The address is never stored here: the browser holds the subscription. The journal keeps only that the person turned this on,
 * and the site's storage a digest of a subscription the browser hasn't ended yet.
 */
import { raceAbort } from './errors.js';
import { homeRefusal, HomeLimits, type HomeAnswer } from './transport.js';
import { base64url } from './keys.js';
import type { ConfiguredHome, SessionState } from './types.js';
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
  /** Homes of the library send notifications, but none through the push service this browser uses. */
  | { kind: 'noService' }
  | { kind: 'off' }
  /** Turned on, but no home could be told yet. It goes on after the next sync, and at the next `keepPush`. */
  | { kind: 'waiting' }
  | { kind: 'on' };

export interface PushOptions {
  /** The app's service worker, which calls `showPushNotices`. Its one push subscription becomes the library's. */
  registration: ServiceWorkerRegistration;
}

/** The longest leaving a library waits for all of it, and of that for the homes to delete the address. */
const FORGET_MS = 5000, FORGET_HOMES_MS = 4000;
/** The longest a click waits to learn whether any home can push, before the person is asked: a browser remembers a click only for some seconds. */
const LOOK_MS = 2000;
/** How long the homes' answers hold. */
const AGAIN_MS = 3_600_000;
/** The digest of the subscription that is to end, from before the browser is asked until it did; `*` while it isn't known which. */
const endingKey = 'colophon.push.ending';

/** What a home says of pushes to browsers: its key, and the hosts it sends to. */
interface Offer { key: string; services: string[] }
type Answer = 'registered' | 'absent' | 'refused';
/** A home, the one that orders the library's changes first. @internal */
export interface PushHome { id: string; home: ConfiguredHome; /** It asked for time: nothing goes to it before then. */ paused: boolean }
class PushRefused extends Error {}

/** @internal */
export class BrowserPush {
  private registration: ServiceWorkerRegistration | undefined;
  /** What each home answered to the last thing asked. */
  private answers = new Map<string, Answer>();
  /** What the homes said the time before: it stands until they answer again. */
  private earlier: { answers: Map<string, Answer>; offers: Map<string, Offer | undefined> } = { answers: new Map(), offers: new Map() };
  /** When they were asked. */
  private at = 0;
  /** This browser's access ended: no home holds its address any more. The next round asks them all, once the library is open. */
  accessEnded = false;
  /** The homes that said so at the last sync, whatever this browser knows: none holds the address, or takes it. */
  private refusing = new Set<string>();
  /** Homes that refused once: before a sync a home may not know this browser yet, so each is asked once more. */
  private readonly refusals = new Set<string>();
  /** What each home that answered offers, `undefined` for one that can't push to browsers. */
  private offers = new Map<string, Offer | undefined>();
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

  /** The permission prompt opens before anything is waited for when `keep` found a home that can push: a browser shows it only
   *  inside the click. Else the homes are asked first, briefly, and nobody is asked for a permission that no home can use. */
  async turnOn({ registration }: PushOptions): Promise<PushState> {
    const unable = unsupported(registration);
    if (unable) return this.show(unable);
    // Known already: no reason to ask the person for anything.
    if (this.current.kind === 'noHome' && this.refusals.size === 0) return this.current;
    if (Notification.permission === 'default' && ![...this.earlier.offers.values(), ...this.offers.values()].some(Boolean) && !await this.mayPush(registration)) return this.show({ kind: 'noHome' });
    const permission = Notification.permission === 'default' ? await Notification.requestPermission() : Notification.permission;
    if (permission !== 'granted') return this.show({ kind: permission === 'denied' ? 'blocked' : 'off' });
    await this.worker.pushAsked(true);
    this.begin(registration);
    return this.inTurn(() => this.round());
  }

  /** False only when every home answered that it can't push. */
  private async mayPush(registration: ServiceWorkerRegistration): Promise<boolean> {
    this.begin(registration);
    const looked = this.inTurn(async () => {
      const homes = await this.worker.pushHomes();
      if (!homes) return true;
      await this.learn(homes);
      return homes.some(({ id }) => !this.offers.has(id) || this.offers.get(id) !== undefined);
    }).catch(() => true);
    return await within(looked, LOOK_MS) ?? true;
  }

  /** At each open: asks the person nothing. */
  async keep({ registration }: PushOptions): Promise<PushState> {
    const unable = unsupported(registration);
    if (unable) return this.show(unable);
    this.begin(registration);
    return this.inTurn(() => this.round());
  }

  /** Whether every home deleted this browser's address. Whatever they answer, the browser gives the address up. */
  turnOff(homesUntil?: AbortSignal): Promise<boolean> {
    this.begin(this.registration);
    const { signal } = this.turn;
    return this.inTurn(async () => {
      const ended = this.endSubscription();
      await this.worker.pushAsked(false);
      this.offOwed = !signal.aborted;
      await this.askHomesToForget(homesUntil);
      await within(ended, FORGET_MS); // a browser that never answers must not hold up what comes after
      if (this.current.kind !== 'unsupported' && this.current.kind !== 'blocked') this.show({ kind: 'off' });
      return !this.offOwed;
    });
  }
  /** Never fails: what the browser couldn't end is ended at the next `keep`. */
  private async endSubscription(): Promise<void> {
    try {
      ending('*');
      const registration = this.registration ?? await globalThis.navigator?.serviceWorker?.getRegistration();
      const held = await registration?.pushManager?.getSubscription();
      if (held) { ending(await digestOf(held)); await held.unsubscribe(); }
      ending(null);
    } catch { /* `endingKey` stays */ }
  }
  /** Ends what an earlier page couldn't. Another subscription, or one that is wanted again, stays. */
  private async endOwed(registration: ServiceWorkerRegistration, wanted: boolean): Promise<void> {
    const owed = ending();
    if (!owed) return;
    try {
      const held = wanted ? null : await registration.pushManager.getSubscription();
      if (held && (owed === '*' || owed === await digestOf(held))) await held.unsubscribe();
      ending(null);
    } catch { /* again at the next one */ }
  }
  private async askHomesToForget(within?: AbortSignal): Promise<void> {
    const homes = await this.worker.pushHomes();
    await this.askAll(homes ?? [], home => this.removeRoutes(home, undefined, within));
    if (homes?.every(({ id }) => this.answers.get(id) === 'absent')) this.offOwed = false;
  }

  /** The person leaves the library. Never fails, and nothing that doesn't answer, a home or the browser, keeps anybody in
   *  longer than `FORGET_MS`. Whether it was on. */
  async forget(): Promise<boolean> {
    let on = false;
    await within((async () => {
      on = await this.worker.pushAsked();
      if (on) await this.turnOff(AbortSignal.timeout(FORGET_HOMES_MS));
    })().catch(() => { /* this browser's key and address are deleted next */ }), FORGET_MS);
    this.turn.abort();
    this.offOwed = false;
    return on;
  }
  /** Leaving failed: on again as it was. */
  async restore(): Promise<void> {
    await this.worker.pushAsked(true);
    this.begin(this.registration);
    await this.inTurn(() => this.round());
  }

  /** After a sync, which left `state`, and beside it: homes that haven't answered are asked again, or all when it is time. */
  afterSync(state?: SessionState): Promise<unknown> {
    if (state) {
      this.refusing = new Set(state.homeIssues.filter(({ problem: p }) => (p.kind === 'remoteCallRefused' || p.kind === 'callRefused')
        && (p.code === 'refused:revoked' || p.code === 'refused:expired')).map(i => i.home));
    }
    if (this.registration && !this.offOwed && (this.isTime || this.accessEnded || [...this.refusing].some(id => this.answers.has(id)))) this.owing = true;
    if (!this.offOwed && !this.owing) return Promise.resolve();
    return this.inTurn(async () => {
      if (this.offOwed) await this.askHomesToForget(); else if (this.owing) await this.round();
    });
  }

  private begin(registration: ServiceWorkerRegistration | undefined): void {
    this.registration = registration;
    this.turn.abort();
    this.turn = new AbortController();
    this.askAgain();
    this.earlier = { answers: new Map(), offers: new Map() };
    this.owing = false; this.offOwed = false;
  }
  private get now(): number { return (this.worker.configuration.now ?? Date.now)(); }
  private get isTime(): boolean { const since = this.now - this.at; return since < 0 || since >= AGAIN_MS; }
  /** What the homes said stands until they answer again. */
  private askAgain(): void {
    this.at = this.now;
    this.earlier = { answers: new Map([...this.earlier.answers, ...this.answers]), offers: new Map([...this.earlier.offers, ...this.offers]) };
    this.answers = new Map(); this.offers = new Map(); this.refusals.clear();
  }
  private inTurn<T>(body: () => Promise<T>): Promise<T> {
    const run = this.tail.then(body);
    this.tail = run.catch(() => {});
    return run;
  }

  /** Asks each home that hasn't answered yet what it can push to. */
  private async learn(homes: PushHome[]): Promise<void> {
    const { signal } = this.turn;
    await Promise.all(homes.filter(({ id, paused }) => !paused && !this.offers.has(id)).map(async home => {
      try {
        const offer = offerOf(await this.ask(home, 'GET', ''));
        if (!signal.aborted) this.offers.set(home.id, offer);
      } catch { /* not known: asked again after the next sync */ }
    }));
    if (!signal.aborted) for (const { id } of homes) if (!this.offers.has(id) && this.earlier.offers.has(id)) this.offers.set(id, this.earlier.offers.get(id));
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
    if (this.isTime) this.askAgain();
    for (const of of [this.answers, this.earlier.answers, this.refusals]) if (this.accessEnded) of.clear(); else for (const id of this.refusing) of.delete(id);
    this.accessEnded = false;
    const wanted = await this.worker.pushAsked();
    await this.endOwed(registration, wanted);
    // The site's permission may have been taken back, or reset, in the browser's settings.
    if (Notification.permission === 'denied') return end('blocked');
    const homes = await this.worker.pushHomes();
    if (!homes) return end(wanted ? 'waiting' : 'off', true);
    await this.learn(homes);
    const unasked = homes.findIndex(({ id }) => !this.offers.has(id));
    /** The first home that can push, to `host` when the browser's push service is known. */
    const first = (host?: string) => homes.find(({ id }) => { const offer = this.offers.get(id); return offer && (host === undefined || sendsTo(offer, host)); });
    if (!first() && unasked < 0) return end('noHome');
    if (!wanted || Notification.permission !== 'granted') return end('off', unasked >= 0);

    let subscription = await registration.pushManager.getSubscription();
    // Which push service a browser uses shows only in a subscription. The first may show that another home is the one to subscribe for.
    for (let made = 0; made < 2; made++) {
      const held = subscription && keyOf(subscription);
      const chosen = first(subscription ? hostOf(subscription) : undefined);
      // A subscription holds one key: that of the first home that has one. While a home before it hasn't answered, the
      // subscription may be for that home, and stays. It also stays where no home can use it: another would be no better.
      const key = held && (!chosen || unasked >= 0 && unasked < homes.indexOf(chosen)) ? held : chosen && this.offers.get(chosen.id)?.key;
      if (key === undefined || signal.aborted) return end('waiting', true);
      if (subscription && held === key) break;
      if (subscription) { await subscription.unsubscribe(); subscription = null; }
      this.answers = new Map(); this.earlier.answers.clear();
      try {
        subscription = await raceAbort(registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytesOf(key) }), signal);
      } catch (error) {
        // Not allowed after all, or the browser's push service didn't answer.
        return error instanceof DOMException && error.name === 'NotAllowedError' ? end('blocked') : end('waiting', true);
      }
    }
    if (!subscription) return end('waiting', true);
    const address = `web:${subscription.endpoint}`, key = keyOf(subscription), host = hostOf(subscription);
    const usable = homes.filter(({ id }) => { const offer = this.offers.get(id); return offer?.key === key && sendsTo(offer, host); });
    // A home that can push, but not with this subscription, may hold an address from before its key or its services changed.
    const others = homes.filter(home => this.offers.get(home.id) && !usable.includes(home));
    await this.askAll(usable, home => this.register(home, address));
    await this.askAll(others, home => this.removeRoutes(home, undefined));
    const answers = usable.map(({ id }) => this.answers.get(id) ?? this.earlier.answers.get(id));
    return end(answers.includes('registered') ? 'on' : unasked >= 0 || answers.includes(undefined) ? 'waiting' : usable.length === 0 ? 'noService' : 'noHome',
      unasked >= 0 || [...usable, ...others].some(({ id }) => !this.answers.has(id)));
  }

  private async askAll(homes: PushHome[], ask: (home: PushHome) => Promise<Answer>): Promise<void> {
    const { signal } = this.turn;
    for (const home of homes) {
      const { id } = home;
      if (signal.aborted) return;
      if (home.paused || this.refusing.has(id) || this.answers.has(id)) continue;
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
/** What a home's answer for its base offers browsers: an uncompressed P-256 point and the hosts it sends to. Undefined without a key. */
function offerOf(base: HomeAnswer): Offer | undefined {
  const { web, services } = (fields(base).push ?? {}) as { web?: unknown; services?: unknown };
  if (typeof web !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(web)) return undefined;
  const point = bytesOf(web);
  // Written again from its bytes, as `keyOf` writes the browser's: two spellings of one key are one key.
  return point[0] === 4 ? { key: base64url(point), services: Array.isArray(services) ? services.filter(s => typeof s === 'string') : [] } : undefined;
}
/** The home's own rule (relay/push-web.js): a host, or `*.` for every name under one. */
const sendsTo = ({ services }: Offer, host: string): boolean => services.some(s => s.startsWith('*.') ? host.endsWith(s.slice(1)) : host === s);
const hostOf = (subscription: PushSubscription): string => new URL(subscription.endpoint).hostname;
const digestOf = async ({ endpoint }: PushSubscription): Promise<string> => base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(endpoint))));
/** Reads `endingKey`, or sets it, or with null removes it. A site without storage has none. */
function ending(to?: string | null): string | null {
  try {
    if (to === null) localStorage.removeItem(endingKey); else if (to !== undefined) localStorage.setItem(endingKey, to);
    return localStorage.getItem(endingKey);
  } catch { return null; }
}
/** What `work` gives, or undefined after `ms`: it goes on, unwaited for. */
async function within<T>(work: Promise<T>, ms: number): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try { return await Promise.race([work, new Promise<undefined>(resolve => { timer = setTimeout(resolve, ms, undefined); })]); }
  finally { clearTimeout(timer); }
}
const keyOf = (subscription: PushSubscription): string | null => {
  const key = subscription.options?.applicationServerKey;
  return key ? base64url(new Uint8Array(key)) : null;
};
const bytesOf = (key: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(key.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
