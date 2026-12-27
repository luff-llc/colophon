// Notifications of a change that waits, turned on in a browser: over the real relay with a key for browsers, with this
// file's stand-in for the browser's own push service (`pushManager`, `Notification`).
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { showPushNotices, PushNotice, type PushNoticeScope } from '../src/service-worker/index.js';
import { base64url } from '../src/session/keys.js';
import { HomeTransportError, init, LibraryFlowWords, type HomeRequest, type MemoryMedium, type PushState } from '../src/session/index.js';
import { BrowserPush, type PushHome } from '../src/session/web-push.js';
import type { SessionWorker } from '../src/session/worker.js';
import { BunRelayHost } from './relay-bun.ts';
import { authorityOnly } from './journey.ts';
import { Device, equal, RelayHome } from './support.ts';

const host = new BunRelayHost();
const dir = mkdtempSync(join(tmpdir(), 'colophon-js-push-'));
beforeAll(async () => {
  await init();
  const { privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']) as CryptoKeyPair;
  const der = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey))));
  writeFileSync(join(dir, 'web.pem'), `-----BEGIN PRIVATE KEY-----\n${der}\n-----END PRIVATE KEY-----\n`);
});
afterAll(async () => { await host.stopAll(); rmSync(dir, { recursive: true, force: true }); delete (globalThis as { Notification?: unknown }).Notification; delete (globalThis as { localStorage?: unknown }).localStorage; });

const fcm = 'fcm.googleapis.com';
const point = (byte: number): string => base64url(new Uint8Array(65).fill(byte).fill(4, 0, 1));
/** The site's permission for notifications, and what the person answers when they are asked. */
let asked = 0;
let permission: NotificationPermission, answer: NotificationPermission;
function freshSite(): void {
  asked = 0; permission = 'default'; answer = 'granted';
  const kept = new Map<string, string>();
  (globalThis as { localStorage?: unknown }).localStorage = { getItem: (k: string) => kept.get(k) ?? null, setItem: (k: string, v: string) => { kept.set(k, v); }, removeItem: (k: string) => { kept.delete(k); } };
  (globalThis as { Notification?: unknown }).Notification = { get permission() { return permission; }, requestPermission: async () => { asked++; permission = answer; return permission; } };
}

/** One browser's service worker registration: at most one subscription, each with an address of its own. */
class Browser {
  held: { endpoint: string; key: string } | undefined;
  made = 0;
  offline = false;
  /** What the browser does when a subscription is to end. */
  ending: 'ends' | 'fails' | 'hangs' = 'ends';
  constructor() { freshSite(); }
  readonly registration = { scope: 'https://reader.example.org/', pushManager: {
    getSubscription: async () => this.held ? this.subscription(this.held) : null,
    subscribe: async ({ userVisibleOnly, applicationServerKey }: { userVisibleOnly: boolean; applicationServerKey: Uint8Array }) => {
      expect(userVisibleOnly).toBe(true);
      if (this.offline) throw new DOMException('no push service', 'AbortError');
      if (this.held) throw new DOMException('another key', 'InvalidStateError');
      return this.subscription(this.held = { endpoint: `https://fcm.googleapis.com/fcm/send/${++this.made}`, key: base64url(applicationServerKey) });
    },
  } } as unknown as ServiceWorkerRegistration;
  private subscription(of: { endpoint: string; key: string }) {
    const key = Uint8Array.from(atob(of.key.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)).buffer;
    return { endpoint: of.endpoint, options: { applicationServerKey: key }, unsubscribe: async () => {
      if (this.ending === 'hangs') await new Promise(() => {});
      if (this.ending === 'fails') throw new DOMException('not now', 'AbortError');
      if (this.held === of) this.held = undefined; return true; } };
  }
}

async function library(push = true) {
  let now = Date.parse('2026-12-01T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/libraries/push-${crypto.randomUUID().slice(0, 8)}`, clock);
  const log: string[] = [], real = relay.transport();
  const home: { online: boolean; key?: string } = { online: true };
  const transport = { send: async (request: HomeRequest, signal?: AbortSignal) => {
    if (!home.online) throw new HomeTransportError('offline', 'offline');
    const path = request.url.slice(relay.base.length);
    const about = path === '' || path.startsWith('/routes');
    const { address } = about && request.method === 'POST' ? JSON.parse(new TextDecoder().decode(request.body)) as { address?: string } : {};
    const answered = await real.send(request, signal);
    if (about) log.push(`${request.method} ${path.slice(0, 7)} ${answered.status}${address ? ` ${address}` : ''}${request.headers.some(h => h.name === 'Authorization') ? '' : ' unsigned'}`);
    if (path === '' && home.key) return { ...answered, body: new TextEncoder().encode(JSON.stringify({ push: { web: home.key, services: [fcm] } })) };
    return answered;
  } };
  const device = await Device.make({ now: clock, homes: [{ endpoint: `${relay.base}/`, transport, request: async (account: string) => {
    await relay.start(account, [], push ? { push: { web: { keyFile: join(dir, 'web.pem'), contact: 'mailto:home@example.org' } } } : undefined);
    return relay.memberRequest(account);
  } }] });
  await device.session.create();
  device.session.stopSync();
  const { session } = device;
  const sync = async (): Promise<boolean> => { now += 1000; const ok = await session.syncNow(); await relay.tick(); await session.push.afterSync(); return ok; };
  await sync(); await sync();
  /** The routes the relay holds, without their addresses. */
  const routes = async (): Promise<{ kind: string; reaches: string }[]> => {
    const home = (await session.worker.pushHomes())![0]!.home;
    const call = await session.worker.homeCall(home, 'GET', '/routes', new Uint8Array());
    const got = await real.send({ method: 'GET', url: `${relay.base}/routes`, headers: [{ name: 'Authorization', value: `Colophon ${base64url(call)}` }], body: new Uint8Array() });
    return (JSON.parse(new TextDecoder().decode(got.body)) as { routes: { kind: string; reaches: string }[] }).routes;
  };
  return { device, session, browser: new Browser(), home, log, sync, routes, relay, transport, clock, pass: (ms: number): void => { now += ms; } };
}

test('a click turns it on at the home, the next open keeps it, and turning off leaves nothing', async () => {
  const { device, session, browser, log, routes, sync } = await library();
  const { registration } = browser;
  expect(await session.keepPush({ registration })).toEqual({ kind: 'off' });
  expect([asked, log]).toEqual([0, ['GET  200 unsigned']]);

  const turning = session.turnOnPush({ registration });
  expect(asked).toBe(1); // inside the click, before anything is awaited
  expect(await turning).toEqual({ kind: 'on' });
  expect(session.state.push).toEqual({ kind: 'on' });
  expect(log.slice(1)).toEqual(['GET  200 unsigned', 'POST /routes 201 web:https://fcm.googleapis.com/fcm/send/1', 'GET /routes 200']);
  expect((await routes()).map(r => [r.kind, r.reaches])).toEqual([['push', 'reader.example.org']]);
  const told = log.length;
  await sync();
  expect(log.length).toBe(told); // once a page

  // The browser made another subscription meanwhile, or lost the old one: the next open brings the home up to date.
  browser.held = undefined;
  expect(await session.keepPush({ registration })).toEqual({ kind: 'on' });
  expect(log.slice(-3)).toEqual(['POST /routes 201 web:https://fcm.googleapis.com/fcm/send/2', 'GET /routes 200', 'DELETE /routes 204']);
  expect(asked).toBe(1);

  expect(await session.turnOffPush()).toBe(true);
  expect(await routes()).toEqual([]);
  expect(browser.held).toBeUndefined();
  expect(await session.keepPush({ registration })).toEqual({ kind: 'off' });
  expect(browser.made).toBe(2);
  device.close();
}, 60_000);

test('a home whose key changed gets a subscription made with the new one', async () => {
  const { device, session, browser, home, routes } = await library();
  await session.turnOnPush(browser);
  home.key = point(7);
  expect(await session.keepPush(browser)).toEqual({ kind: 'on' });
  expect(browser.held).toEqual({ endpoint: 'https://fcm.googleapis.com/fcm/send/2', key: point(7) });
  expect((await routes()).length).toBe(1);
  device.close();
}, 60_000);

test('a home that dropped the address has it again after the first sync an hour later', async () => {
  const { device, session, browser, home, log, routes, sync, pass } = await library();
  await session.turnOnPush(browser);
  const states: string[] = [];
  session.subscribe(({ push }) => { if (push && push.kind !== states.at(-1)) states.push(push.kind); });
  const { home: at } = (await session.worker.pushHomes())![0]!;
  const drop = async (): Promise<void> => {
    const send = async (method: 'GET' | 'DELETE', path: string) => at.transport.send({ method, url: at.endpoint.replace(/\/$/, '') + path, body: new Uint8Array(),
      headers: [{ name: 'Authorization', value: `Colophon ${base64url(await session.worker.homeCall(at, method, path, new Uint8Array()))}` }] });
    const { routes: held } = JSON.parse(new TextDecoder().decode((await send('GET', '/routes')).body)) as { routes: { id: string }[] };
    for (const { id } of held) await send('DELETE', `/routes/${id}`);
  };
  await drop();
  expect(await routes()).toEqual([]);
  const told = log.length;
  await sync();
  expect(log.length).toBe(told);
  pass(3_600_000);
  // Until the home answers, what it said before stands.
  home.online = false;
  await sync();
  expect(session.state.push).toEqual({ kind: 'on' });
  home.online = true;
  await sync();
  expect((await routes()).length).toBe(1);
  expect(states).toEqual(['on']);
  expect([asked, browser.made]).toEqual([1, 1]);
  device.close();
}, 60_000);

for (const [name, late] of [['ended', true], ['was ended by the rules while it was away', false]] as const) {
  test(`access that ${name} and is given again registers the address again at once`, async () => {
    const { device: owner, log, relay, transport, clock, pass, routes, sync } = await library();
    const app = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport }] });
    const { session } = app, browser = new Browser(), start = clock();
    const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
    const appSync = async (): Promise<void> => { pass(1000); await session.syncNow(); await relay.tick(); await session.push.afterSync(); };
    await session.restore();
    session.stopSync();
    const { request, pairing } = await owner.session.scanRequest(await session.exportRequest());
    await owner.session.approve(request, pairing, { expires: iso(start + (late ? 600_000 : 86_400_000)) });
    await sync();
    for (let n = 0; n < 4; n++) await appSync();
    equal(session.phase.kind, 'ready', app.describe());
    expect(await session.turnOnPush(browser)).toEqual({ kind: 'on' });

    const member = session.memberId!, soon = Math.floor(clock() / 1000) + 60;
    if (!late) await owner.session.performAct('member.limit', { member, scope: { notes: 'write' }, expires: soon });
    await sync(); await sync();
    pass(late ? 600_000 : 61_000);
    await sync();
    const told = log.length;
    // Its own clock tells it of an end, without a sync; of the rules it hears from the home.
    if (late) await session.refresh(); else for (let n = 0; n < 3; n++) await appSync();
    expect(log.slice(told)).toEqual([]); // a home that refuses it isn't asked at each sync
    equal(session.phase.kind, late ? 'denied' : 'ready', app.describe());
    expect(await routes()).toEqual([]);
    if (!late) expect(session.state.push).toEqual({ kind: 'waiting' });

    if (!late) await owner.session.performAct('member.limit', { member, scope: { notes: 'write' } });
    await owner.session.performAct('member.access', { member, records: [], expires: iso(start + 90 * 86_400_000) });
    await sync(); await sync();
    for (let n = 0; n < 4; n++) await appSync();
    equal(session.phase.kind, 'ready', app.describe());
    expect(session.state.push).toEqual({ kind: 'on' });
    expect((await routes()).length).toBe(1);
    expect(log.slice(told).filter(l => l.startsWith('POST')).length).toBe(1);
    expect(clock() - start).toBeLessThan(3_600_000); // not for the hour
    app.close(); owner.close();
  }, 60_000);
}

test('leaving the library ends it, also while the home is offline', async () => {
  const first = await library();
  await first.session.turnOnPush(first.browser);
  await first.session.leave();
  expect(first.log.at(-1)).toBe('DELETE /routes 204');
  expect(first.browser.held).toBeUndefined();
  expect(first.session.phase.kind).toBe('noLibrary');
  first.device.close();

  const second = await library();
  await second.session.turnOnPush(second.browser);
  second.home.online = false;
  await second.session.leave();
  expect(second.browser.held).toBeUndefined();
  expect(second.session.phase.kind).toBe('noLibrary');
  second.device.close();
}, 60_000);

test('an offline home is told after the next sync, for on and for off', async () => {
  const { device, session, browser, home, routes, sync } = await library();
  home.online = false;
  expect(await session.turnOnPush(browser)).toEqual({ kind: 'waiting' });
  expect(asked).toBe(1); // it may be able to: only an answer says no
  home.online = true;
  await sync();
  expect(session.state.push).toEqual({ kind: 'on' });
  expect((await routes()).length).toBe(1);

  home.online = false;
  expect(await session.turnOffPush()).toBe(false);
  expect([session.state.push, browser.held]).toEqual([{ kind: 'off' }, undefined]);
  home.online = true;
  await sync();
  expect(await routes()).toEqual([]);
  device.close();
}, 60_000);

test('who can’t be told is told why, and nobody is asked for nothing', async () => {
  const { device, session, browser, log, routes } = await library(false);
  const words = new LibraryFlowWords('Notes', 'browser');
  expect(await session.keepPush(browser)).toEqual({ kind: 'noHome' });
  expect(await session.turnOnPush(browser)).toEqual({ kind: 'noHome' });
  expect([asked, log, browser.made]).toEqual([0, ['GET  200 unsigned'], 0]);
  expect(words.push({ kind: 'noHome' })).toEqual({ line: 'Your library’s home can’t send notifications to this browser. Notes shows a change that waits when you open it.' });
  expect(await routes()).toEqual([]);

  expect(await session.keepPush({ registration: { scope: 'https://reader.example.org/' } as ServiceWorkerRegistration })).toEqual({ kind: 'unsupported', homeScreen: false });
  (navigator as { standalone?: boolean }).standalone = false;
  try {
    const iPhone = await session.turnOnPush({ registration: {} as ServiceWorkerRegistration });
    expect(iPhone).toEqual({ kind: 'unsupported', homeScreen: true });
    expect(words.push(iPhone).line).toBe('To get notifications here, add Notes to your Home Screen and open it from there.');
  } finally { delete (navigator as { standalone?: boolean }).standalone; }
  device.close();

  // Also in a click before any keepPush.
  const unasked = await library(false);
  expect(await unasked.session.turnOnPush(unasked.browser)).toEqual({ kind: 'noHome' });
  expect([asked, unasked.browser.made]).toEqual([0, 0]);
  unasked.device.close();

  const other = await library();
  answer = 'denied';
  expect(await other.session.turnOnPush(other.browser)).toEqual({ kind: 'blocked' });
  expect(await other.session.keepPush(other.browser)).toEqual({ kind: 'blocked' });
  expect([other.browser.made, await other.routes()]).toEqual([0, []]);
  other.device.close();
}, 60_000);

/** Homes that only answer, for what one real home can't show. */
function homes(...all: { id: string; key?: string; services?: string[]; offline?: boolean; hangs?: boolean; routes?: number }[]) {
  const posted: string[] = [], deleted: string[] = [], held = new Set<string>();
  let on = false;
  const worker = { memberId: 'm', configuration: {}, homeCall: async () => new Uint8Array(1), pauseHome: () => {}, pushAsked: async (to?: boolean) => { on = to ?? on; return on; },
    pushHomes: async () => all.map((home): PushHome => ({ id: home.id, paused: false, home: { endpoint: `https://${home.id}.test`, transport: { send: async (request: HomeRequest) => {
      if (home.offline) throw new HomeTransportError('offline', 'offline');
      if (home.hangs) await new Promise(() => {});
      const answered = (status: number, body: unknown = {}) => ({ status, headers: [], body: new TextEncoder().encode(JSON.stringify(body)) });
      if (request.url.endsWith('/routes')) {
        if (request.method === 'GET') return answered(200, { routes: held.has(home.id) ? [{ id: 'a'.repeat(64), kind: 'push', by: 'member:m', reaches: 'reader.example.org' }] : [] });
        if (home.routes) return answered(home.routes, { result: 'refused:overQuota' });
        posted.push(home.id); held.add(home.id);
        return answered(201, { id: 'a'.repeat(64) });
      }
      if (request.method === 'DELETE') { deleted.push(home.id); held.delete(home.id); return answered(204); }
      return answered(200, home.key ? { push: { web: home.key, services: home.services ?? [fcm] } } : {});
    } } } as unknown as PushHome['home'] })) };
  const states: PushState['kind'][] = [];
  return { posted, deleted, states, push: new BrowserPush(worker as unknown as SessionWorker, new AbortController().signal, state => { states.push(state.kind); }) };
}

test('one subscription has one home’s key: the first that has one, and not another while the first is away', async () => {
  const browser = new Browser();
  const first = { id: 'one', key: point(1), offline: false }, both = homes({ id: 'none' }, first, { id: 'two', key: point(2) }, { id: 'same', key: point(1) });
  expect(await both.push.turnOn(browser)).toEqual({ kind: 'on' });
  expect([browser.held?.key, both.posted]).toEqual([point(1), ['one', 'same']]);
  first.offline = true;
  await both.push.keep(browser);
  expect([browser.held?.key, browser.made]).toEqual([point(1), 1]);
});

test('a home that can’t use this browser’s push service gets no address, and says so', async () => {
  const elsewhere = { id: 'one', key: point(1), services: ['push.example.org', '*.googleapis.org', 'googleapis.com'] };
  const browser = new Browser(), only = homes(elsewhere);
  expect(await only.push.turnOn(browser)).toEqual({ kind: 'noService' });
  expect(only.posted).toEqual([]);
  expect(new LibraryFlowWords('Notes', 'browser').push({ kind: 'noService' }).button).toBeUndefined();
  await only.push.keep(browser);
  expect(browser.made).toBe(1); // not another one at every open

  const second = new Browser(), both = homes(elsewhere, { id: 'two', key: point(2), services: ['*.googleapis.com'] });
  expect(await both.push.turnOn(second)).toEqual({ kind: 'on' });
  expect([second.held?.key, both.posted]).toEqual([point(2), ['two']]);
});

test('a home whose key is no longer the subscription’s forgets the address', async () => {
  const browser = new Browser(), two = { id: 'two', key: point(1) }, both = homes({ id: 'one', key: point(1) }, two);
  await both.push.turnOn(browser);
  expect(both.posted).toEqual(['one', 'two']);
  two.key = point(2);
  expect(await both.push.keep(browser)).toEqual({ kind: 'on' });
  expect(both.deleted).toEqual(['two']);
});

test('one key written in two ways is one key', async () => {
  const browser = new Browser(), key = point(1), home = { id: 'one', key };
  const both = homes(home);
  await both.push.turnOn(browser);
  home.key = key.slice(0, -1) + String.fromCharCode(key.charCodeAt(86) + 1);
  await both.push.keep(browser);
  expect(browser.made).toBe(1);
});

test('leaving waits for nothing longer than five seconds, and what the browser didn’t end is ended at the next open', async () => {
  const browser = new Browser(), home = { id: 'one', key: point(1), hangs: false }, one = homes(home);
  await one.push.turnOn(browser);
  home.hangs = true; browser.ending = 'hangs';
  const began = Date.now();
  expect(await one.push.forget()).toBe(true);
  expect(Date.now() - began).toBeLessThan(5500);
  expect(browser.held).toBeDefined();

  browser.ending = 'fails';
  const next = homes({ id: 'other' });
  await next.push.keep(browser);
  expect(browser.held).toBeDefined();
  browser.ending = 'ends';
  // Only that one: with another subscription in its place there is nothing left to end.
  const mark = localStorage.getItem('colophon.push.ending')!, left = browser.held;
  browser.held = { endpoint: 'https://fcm.googleapis.com/fcm/send/other', key: point(3) };
  await next.push.keep(browser);
  expect([browser.held?.endpoint, localStorage.getItem('colophon.push.ending')]).toEqual(['https://fcm.googleapis.com/fcm/send/other', null]);
  localStorage.setItem('colophon.push.ending', mark); browser.held = left;
  await next.push.keep(browser);
  expect(browser.held).toBeUndefined();
}, 20_000);

test('a home that refuses twice is left alone', async () => {
  const full = homes({ id: 'full', key: point(1), routes: 507 });
  expect(await full.push.turnOn(new Browser())).toEqual({ kind: 'waiting' });
  await full.push.afterSync(); await full.push.afterSync(); await full.push.afterSync();
  expect(full.states).toEqual(['waiting', 'noHome']);
});

test('the service worker shows the home’s own words for every push, and a click opens the app once', async () => {
  const relay = readFileSync(join(import.meta.dir, '../../relay/push.js'), 'utf8');
  expect(relay).toContain(`{ title: '${PushNotice.title}', body: '${PushNotice.body}' }`);
  const listeners: Record<string, (event: unknown) => void> = {}, shown: unknown[] = [], done: string[] = [];
  let windows: { url: string; focus(): Promise<unknown> }[] = [], work: Promise<unknown> = Promise.resolve();
  showPushNotices({}, { registration: { scope: 'https://example.org/reader/', showNotification: async (...of: unknown[]) => { shown.push(of); } },
    clients: { matchAll: async () => windows, openWindow: async (url: string) => { done.push(`open ${url}`); } },
    addEventListener: (type: string, listener: (event: never) => void) => { listeners[type] = listener as (event: unknown) => void; } } as PushNoticeScope);
  const waitUntil = (of: Promise<unknown>): void => { work = of; };
  listeners.push!({ waitUntil }); await work;
  expect(shown).toEqual([[PushNotice.title, { body: PushNotice.body, tag: PushNotice.tag, renotify: true }]]);
  const click = async (tag: string): Promise<void> => { listeners.notificationclick!({ waitUntil, notification: { tag, close: () => { done.push('close'); } } }); await work; };
  await click('something of the app');
  expect(done).toEqual([]);
  await click(PushNotice.tag);
  windows = [{ url: 'https://example.org/other', focus: async () => { done.push('wrong'); } }, { url: 'https://example.org/reader/book/1', focus: async () => { done.push('focus'); } }];
  await click(PushNotice.tag);
  expect(done).toEqual(['close', 'open https://example.org/reader/', 'close', 'focus']);
});
