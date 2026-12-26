// Tells the devices that registered a `push` route of a change that waits on their library
// (docs/colophon-0.6-stream.md §6), through Apple's push service or a browser's (push-web.js). I/O
// only: which changes wait, and until when, is the home module's to say. What it said is in the
// home's notice queue.
import { createPrivateKey, sign } from 'node:crypto';
import http2 from 'node:http2';
import { WebPushSender, webAddress, webPushConfig } from './push-web.js';

const HOSTS = { production: 'https://api.push.apple.com', development: 'https://api.sandbox.push.apple.com' };
const TOPIC = /^[A-Za-z0-9][A-Za-z0-9.-]{0,154}$/;
const ADDRESS = /^apns:(production|development):([A-Za-z0-9][A-Za-z0-9.-]{0,154}):([0-9a-f]{64,200})$/;
/** The notices sent on: a change waits out a delay. A veto is one home's word until enough homes
 * have it, and a suspend is already in effect. */
const WAITING = new Set(['transition', 'proposal']);
const ALERT = { title: 'A change to your library is waiting', body: 'Open the app to see it.' };
/** Apple refuses a provider token older than an hour, and one replaced within 20 minutes. */
const TOKEN_MS = 40 * 60_000;
const TOKEN_KEPT_MS = 20 * 60_000;
/** Apple asks for 15 minutes before a retry after a fault of its own; it is as long for its rate limit. */
const APPLE_WAIT_MS = 15 * 60_000;
const SEND_MS = 10_000;
/** How long an answer on who has access holds for further sends. */
const CHECKED_MS = 1000;
/** Waits between tries of one delivery; the last repeats until the notice's deadline. */
const RETRY_MS = [5_000, 30_000, 120_000, 600_000, 1_800_000];
/** Deliveries a home holds before it leaves further notices in the queue file until some are done. */
const MAX_WAITING = 1024;
/** Waits after a browser's push service refused the home's key; past the last, the notice is given up. A setting
 * corrected within half a day still sends what waits. */
const KEY_WAITS_MS = [1, 3, 9, 27].map((n) => n * 20 * 60_000);
/** A route refused with 403 this many times in a row is dropped, once the service took a push for another. */
const REFUSALS = 5;
/** A push to a browser has no content, so one is enough for what waits: the next follows this much later at the earliest. */
const WAKE_MS = 60_000;
/** Deliveries under way at once. */
const AT_ONCE = 16;
/** Refusals that say the device's address is dead (the app was deleted, or the token replaced). */
const GONE = new Set(['BadDeviceToken', 'DeviceTokenNotForTopic', 'Unregistered', 'ExpiredToken']);

/** `{environment, topic, token}` or, for a browser, `{endpoint}` of a push route's address; null when it is neither. */
export function pushAddress(address) {
  const match = ADDRESS.exec(address);
  return match ? { environment: match[1], topic: match[2], token: match[3] } : webAddress(address);
}

/** Check the `push` settings, either or both of `{"apns": {"key" (a .p8 file's text), "keyId", "teamId",
 * "topics": [bundle IDs]}, "web": {"key", "contact", "services"}}` (`webPushConfig`). */
export function pushConfig(raw) {
  if (raw === undefined || raw === null) return null;
  const only = (value, name, keys) => {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${name} must be an object of settings`);
    for (const key of Object.keys(value)) if (!keys.includes(key)) throw new Error(`${name}.${key} is not a setting`);
  };
  only(raw, 'push', ['apns', 'web']);
  if (raw.apns === undefined && raw.web === undefined) throw new Error('push needs apns, web or both');
  if (raw.web !== undefined) only(raw.web, 'push.web', ['key', 'contact', 'services']);
  const web = raw.web === undefined ? null : webPushConfig(raw.web);
  if (raw.apns === undefined) return { topics: new Set(), web };
  only(raw.apns, 'push.apns', ['key', 'keyId', 'teamId', 'topics']);
  const { key, keyId, teamId, topics } = raw.apns;
  for (const [name, value] of [['keyId', keyId], ['teamId', teamId]]) {
    if (typeof value !== 'string' || !/^[A-Z0-9]{10}$/.test(value)) throw new Error(`push.apns.${name} must be the 10 characters Apple shows`);
  }
  if (!Array.isArray(topics) || !topics.length || topics.some((t) => typeof t !== 'string' || !TOPIC.test(t))) {
    throw new Error('push.apns.topics must list the bundle IDs this home may send to');
  }
  let privateKey;
  try { privateKey = createPrivateKey(key); } catch { throw new Error('push.apns: the key is not a .p8 signing key'); }
  if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('push.apns: the key is not a P-256 signing key');
  return { privateKey, keyId, teamId, topics: new Set(topics), web };
}

/** The connections to the push services, shared by every home of a relay. */
export class PushSender {
  constructor(config, { hosts = HOSTS, clock = Date.now } = {}) {
    Object.assign(this, config, { hosts, clock });
    this.connections = new Map();
    this.token = null;
    this.browsers = config.web && new WebPushSender(config.web, { clock, standIn: hosts.web });
  }

  /** What `GET {base}` says of push: the apps this home can push to, the key a browser subscribes with, and the push
   * services (hosts, `*.` for every name under one) it sends to. */
  published() {
    return { ...(this.topics.size ? { apns: [...this.topics] } : {}), ...(this.browsers ? { web: this.browsers.publicKey, services: this.browsers.services } : {}) };
  }

  can(address) {
    if (address?.endpoint) return Boolean(this.browsers?.can(address));
    return Boolean(address && this.topics.has(address.topic));
  }

  bearer() {
    const now = this.clock();
    const age = this.token && now - this.token.at;
    if (this.token && age >= 0 && age < (this.token.refused ? TOKEN_KEPT_MS : TOKEN_MS)) return this.token.value;
    const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const body = `${part({ alg: 'ES256', kid: this.keyId })}.${part({ iss: this.teamId, iat: Math.floor(now / 1000) })}`;
    const value = `${body}.${sign('sha256', Buffer.from(body), { key: this.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
    this.token = { at: now, value };
    return value;
  }

  connection(environment) {
    const held = this.connections.get(environment);
    if (held && !held.closed && !held.destroyed) return held;
    const session = http2.connect(this.hosts[environment]);
    const drop = () => { if (this.connections.get(environment) === session) this.connections.delete(environment); };
    session.on('error', drop);
    session.on('goaway', drop);
    session.on('close', drop);
    session.unref?.();
    this.connections.set(environment, session);
    return session;
  }

  /** One delivery: `sent`, `gone` (forget the address), `refused` (never retry) or `later` (after at
   * least `wait`); for a browser also `unauthorized` (WebPushSender.send). The collapse identifier is the change's digest, so every push of one change, from
   * whichever home, and the app's own notification of it replace one another on the device. */
  async send(address, { kind, object, deadline }, signal) {
    if (address.endpoint) return this.browsers.send(address, { object, deadline }, signal);
    const headers = {
      'apns-topic': address.topic, 'apns-push-type': 'alert', 'apns-priority': '10',
      'apns-expiration': String(Math.floor(Date.parse(deadline) / 1000)), 'apns-collapse-id': object,
    };
    const payload = JSON.stringify({ aps: { alert: ALERT, sound: 'default' }, colophon: { notice: kind } });
    let answer;
    try { answer = await this.request(address, headers, payload, signal); }
    catch (error) { return { outcome: 'later', why: error.message }; }
    const { status, reason } = answer;
    if (status === 200) return { outcome: 'sent' };
    const why = `${status} ${reason ?? ''}`.trim();
    if (status === 410 || GONE.has(reason)) return { outcome: 'gone', why };
    // Any other 403 is about this home's key or token: a corrected setting sends what waits, and a
    // new token may be made only when this one is old enough to replace.
    if (status === 403 && reason !== 'Forbidden') {
      if (this.token) this.token.refused = true;
      return { outcome: 'later', why, wait: TOKEN_KEPT_MS };
    }
    if (status === 429 || status >= 500) return { outcome: 'later', why, wait: APPLE_WAIT_MS };
    return { outcome: 'refused', why };
  }

  request({ environment, token }, headers, payload, stopping) {
    return new Promise((resolve, reject) => {
      if (this.closed) throw new Error('the home is stopping');
      const stream = this.connection(environment).request({
        ':method': 'POST', ':path': `/3/device/${token}`, authorization: `bearer ${this.bearer()}`,
        'content-type': 'application/json', ...headers,
      });
      let status = 0;
      let text = '';
      const signal = AbortSignal.any([stopping, AbortSignal.timeout(SEND_MS)]);
      const end = (settle, value) => { signal.removeEventListener('abort', cancel); settle(value); };
      const cancel = () => {
        // Nothing says that this connection still lives: the next push opens another.
        if (!stopping.aborted) stream.session?.close();
        stream.close(http2.constants.NGHTTP2_CANCEL); end(reject, new Error('no answer in time'));
      };
      signal.addEventListener('abort', cancel, { once: true });
      stream.setEncoding('utf8');
      stream.on('response', (answered) => { status = answered[':status']; });
      stream.on('data', (chunk) => { if (text.length < 4096) text += chunk; });
      stream.on('error', (error) => end(reject, error));
      stream.on('close', () => end(reject, new Error('the connection ended')));
      stream.on('end', () => {
        if (!status) { end(reject, new Error('the connection ended')); return; }
        let reason;
        try { reason = JSON.parse(text).reason; } catch { /* a 200 has no body */ }
        end(resolve, { status, reason });
      });
      stream.end(payload);
    });
  }

  close() {
    this.closed = true;
    this.browsers?.close();
    for (const session of this.connections.values()) session.destroy();
    this.connections.clear();
  }
}

/**
 * One home's deliveries. The notice queue file is the only source: `after` is the last notice taken
 * from it, `waiting` what is still to be sent of those taken, and `push.json` holds the two together,
 * so whenever a crash comes a push may be repeated but none is lost.
 */
export class PushQueue {
  /** `home` is the HomeSlot. */
  constructor(home, sender) {
    this.home = home; this.sender = sender;
    this.after = 0;
    this.waiting = [];
    /** By route: how many 403s in a row, and since when. */
    this.refusals = new Map();
    /** By route: when a browser was last sent a push. */
    this.woken = new Map();
    this.running = null;
    this.max = MAX_WAITING;
    /** The queue file may hold notices after the cursor. */
    this.unread = true;
    /** `push.json` is behind what is here. */
    this.unsaved = false;
  }

  /** A home that starts sending begins with the next notice. */
  async open() {
    const held = await this.home.readOptionalJson('push.json');
    if (held === null) { this.after = this.home.noticeSeq; await this.save(); return; }
    if (!Number.isSafeInteger(held.after) || !Array.isArray(held.waiting)) throw new Error('push.json is damaged');
    this.after = held.after;
    this.waiting = held.waiting;
    this.refusals = new Map(held.refusals ?? []);
  }

  save() {
    const refusals = [...this.refusals].filter(([route]) => this.home.routes.has(route));
    return this.home.writeJson('push.json', { after: this.after, waiting: this.waiting, ...(refusals.length ? { refusals } : {}) });
  }

  /** The queue file grew. */
  wake() { this.unread = true; this.run(); }

  due() { const now = this.home.clock(); return this.waiting.filter((d) => d.at <= now); }

  /** What is due, as the pushes to send: everything for one browser is one push, and waits while its last one is recent. */
  batches() {
    const now = this.home.clock();
    for (const [route, at] of this.woken) if (!(now >= at && now - at < WAKE_MS)) this.woken.delete(route);
    const out = [], browsers = new Map();
    for (const delivery of this.due()) {
      const { route } = delivery;
      if (!this.address(route)?.endpoint) { out.push([delivery]); continue; }
      if (this.woken.has(route)) { delivery.at = this.woken.get(route) + WAKE_MS; this.unsaved = true; continue; }
      if (browsers.has(route)) browsers.get(route).push(delivery);
      else { const batch = [delivery]; browsers.set(route, batch); out.push(batch); }
    }
    return out;
  }

  /** Sends what is due. One pass at a time; a call during a pass is answered by another pass. */
  run() {
    if (this.running) { this.again = true; return this.running; }
    if (this.home.stopping.signal.aborted) return Promise.resolve();
    if (!this.unsaved && !(this.unread && this.waiting.length < this.max) && !this.due().length) return Promise.resolve();
    this.running = this.pass()
      .catch((error) => this.home.note('push', `the pushes under way could not be saved: ${error.message}`))
      .finally(() => { this.running = null; });
    return this.running;
  }

  async pass() {
    const stopping = this.home.stopping.signal;
    do {
      this.again = false;
      const read = await this.take();
      const next = this.batches().values();
      await Promise.all(Array.from({ length: AT_ONCE }, async () => {
        for (const batch of next) { if (stopping.aborted) return; await this.deliver(batch, stopping); }
      }));
      if (this.unsaved) {
        // Under the home's lock, so never after a release: the slot's name may be another's by then.
        await this.home.lock(async () => { if (!this.home.slot.released) await this.save(); });
        this.unsaved = false;
      }
      if (read && this.unread && this.waiting.length < this.max) this.again = true;
    } while (this.again && !stopping.aborted);
  }

  /** Takes the notices after the cursor, in order, each for the push routes that were registered when
   * it was queued. When too many wait, the rest stay after the cursor until there is room. Returns
   * whether the queue file could be read; if not, it is read again at the next pass. */
  async take() {
    if (!this.unread || this.waiting.length >= this.max) return true;
    this.unread = false;
    let notices;
    try { notices = await this.home.queuedNotices(this.after); } catch (error) {
      this.unread = true;
      this.home.note('push queue', `the notice queue could not be read: ${error.message}`);
      return false;
    }
    this.home.note('push queue', '');
    for (const { seq, kind, object, deadline, routes } of notices) {
      if (this.waiting.length >= this.max) { this.unread = true; break; }
      this.after = seq;
      this.unsaved = true;
      if (!WAITING.has(kind)) continue;
      for (const route of routes) if (this.address(route)) this.waiting.push({ kind, object, deadline, route, tries: 0, at: 0 });
    }
    return true;
  }

  /** The address to push to by a route, or null: it is gone, is no push route, or names an app this home can't send to. */
  address(route) {
    const { kind, address } = this.home.routes.get(route) ?? {};
    const to = kind === 'push' ? pushAddress(address) : null;
    return this.sender.can(to) ? to : null;
  }

  /** Whether the routes held are of those who have access now: whoever registered one may have been removed, or have
   * expired, since. Asked again for a send more than `CHECKED_MS` after the last answer; sends at the same time share one. */
  async checked() {
    const now = this.home.clock();
    if (!this.check || !(now >= this.check.at && now - this.check.at < CHECKED_MS)) {
      const check = { at: now };
      check.answer = this.home.checkRoutes().then((known) => { if (!known && this.check === check) this.check = null; return known; });
      this.check = check;
    }
    return this.check.answer;
  }

  /** Sends one push for `batch`: deliveries of one route. */
  async deliver(batch, stopping) {
    const id = batch[0].route;
    const done = (some) => { this.waiting = this.waiting.filter((d) => !some.includes(d)); this.unsaved = true; };
    if (!await this.checked()) { if (!stopping.aborted) this.later(batch, RETRY_MS[1], {}, 'who has access could not be checked'); return; }
    if (stopping.aborted) return;
    const address = this.address(id);
    const live = batch.filter(({ deadline }) => address && Date.parse(deadline) > this.home.clock());
    if (live.length < batch.length) done(batch.filter((d) => !live.includes(d)));
    if (!live.length) return;
    const route = this.home.routes.get(id);
    const longest = live.reduce((a, b) => (Date.parse(b.deadline) > Date.parse(a.deadline) ? b : a));
    const { outcome, why, wait = 0, status } = await this.sender.send(address, longest, stopping);
    if (outcome === 'later') {
      if (stopping.aborted) return; // this home cut it short: it is sent after the restart
      const tries = Math.max(...live.map((d) => d.tries));
      this.later(live, Math.max(wait, RETRY_MS[Math.min(tries, RETRY_MS.length - 1)]), { tries: tries + 1 }, why);
      return;
    }
    if (outcome === 'unauthorized') {
      if (status === 403 && this.refusedByRoute(id, address)) { done(live); await this.drop(id, route, why); return; }
      const refused = Math.max(...live.map((d) => d.refused ?? 0));
      if (refused < KEY_WAITS_MS.length) { this.later(live, KEY_WAITS_MS[refused], { refused: refused + 1 }, why); return; }
    }
    done(live);
    if (outcome === 'sent' && address.endpoint) { this.woken.set(id, this.home.clock()); this.refusals.delete(id); }
    if (outcome === 'gone') { await this.drop(id, route, why); return; }
    this.home.note('push', outcome === 'sent' ? '' : `a notice was not delivered: ${why}`);
  }

  later(batch, wait, counted, why) {
    // From the answer, not from when the try began.
    const at = this.home.clock() + wait;
    for (const delivery of batch) Object.assign(delivery, { at }, counted);
    this.unsaved = true;
    this.home.note('push', `a notice waits to be sent again: ${why}`);
  }

  /** Counts a 403, and whether it is now known to be about this route: its browser subscribed with another key. While the
   * service takes no push of this home at all, it is about the home's key, and no route is dropped for that. */
  refusedByRoute(id, { endpoint }) {
    const held = this.refusals.get(id) ?? { count: 0, since: this.home.clock() };
    held.count += 1;
    this.refusals.set(id, held);
    this.unsaved = true;
    return held.count >= REFUSALS && this.sender.browsers.accepted.get(endpoint.origin) >= held.since;
  }

  async drop(id, route, why) {
    this.home.note('push', `a notice was not delivered: ${why}`);
    try { await this.home.dropRoute(id, route); } catch (error) { this.home.note('push', `a dead push address could not be forgotten: ${error.message}`); }
  }
}
