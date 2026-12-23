// Sends a home's queued notices (docs/colophon-0.6-stream.md §6) to the `push` routes devices
// registered, through Apple's push service. I/O only: what warrants a notice is the home module's.
//
// A push names no library, key, person or change: the service that carries it learns only that a
// device was told to look. The device then syncs and judges the signed change for itself.
import { createHash, createPrivateKey, sign } from 'node:crypto';
import http2 from 'node:http2';

const HOSTS = { production: 'https://api.push.apple.com', development: 'https://api.sandbox.push.apple.com' };
const TOPIC = /^[A-Za-z0-9][A-Za-z0-9.-]{0,154}$/;
const ADDRESS = /^apns:(production|development):([A-Za-z0-9][A-Za-z0-9.-]{0,154}):([0-9a-f]{64,200})$/;
/** Apple refuses a provider token older than an hour, and one replaced more often than every 20 minutes. */
const TOKEN_MS = 40 * 60_000;
const SEND_MS = 10_000;
/** Waits between tries of one delivery; the last repeats until the notice's deadline. */
const RETRY_MS = [5_000, 30_000, 120_000, 600_000, 1_800_000];
/** Deliveries one home keeps: its 64 routes for the notices of a burst. */
const MAX_WAITING = 1024;
/** Refusals that say the device's address is dead (the app was deleted, or the token replaced). */
const GONE = new Set(['BadDeviceToken', 'DeviceTokenNotForTopic', 'Unregistered', 'ExpiredToken']);

const WORDS = {
  transition: ['A change to your library’s keys is waiting', 'Open the app to see it. If it wasn’t you, stop it there.'],
  proposal: ['A change to who can use your library is waiting', 'Open the app to see it. If it wasn’t you, stop it there.'],
  suspend: ['A key of your library was paused', 'Open the app to see which one and why.'],
  veto: ['A change to your library was stopped', 'Open the app to see it.'],
};

/** `{environment, topic, token}` of a push route's address, or null when this sender can't use it. */
export function pushAddress(address) {
  const match = ADDRESS.exec(address);
  return match && { environment: match[1], topic: match[2], token: match[3] };
}

/** Check the `push` settings: `{"apns": {"key" (a .p8 file's text), "keyId", "teamId", "topics": [bundle IDs]}}`. */
export function pushConfig(raw) {
  if (raw === undefined || raw === null) return null;
  const only = (value, name, keys) => {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${name} must be an object of settings`);
    for (const key of Object.keys(value)) if (!keys.includes(key)) throw new Error(`${name}.${key} is not a setting`);
  };
  only(raw, 'push', ['apns']);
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
  return { privateKey, keyId, teamId, topics: new Set(topics) };
}

/** The connection to Apple's push service, shared by every home of a relay. */
export class PushSender {
  constructor(config, { hosts = HOSTS, clock = Date.now } = {}) {
    Object.assign(this, config, { hosts, clock });
    this.connections = new Map();
    this.token = null;
  }

  can(address) { return Boolean(address && this.topics.has(address.topic)); }

  bearer() {
    const now = this.clock();
    if (this.token && now - this.token.at < TOKEN_MS && now >= this.token.at) return this.token.value;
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

  /** One delivery: `sent`, `gone` (forget the address), `refused` (never retry) or `later`. */
  async send(address, notice, id) {
    const [title, body] = WORDS[notice.kind] ?? WORDS.transition;
    const payload = JSON.stringify({ aps: { alert: { title, body }, sound: 'default', 'thread-id': 'library-keys' }, colophon: { notice: notice.kind } });
    const deadline = Date.parse(notice.deadline);
    let answer;
    try { answer = await this.request(address, payload, id, Number.isFinite(deadline) ? Math.floor(deadline / 1000) : 0); }
    catch (error) { return { outcome: 'later', why: error.message }; }
    if (answer.status === 200) return { outcome: 'sent' };
    if (answer.status === 410 || GONE.has(answer.reason)) return { outcome: 'gone', why: answer.reason };
    const why = `${answer.status} ${answer.reason ?? ''}`.trim();
    // 403 is this home's own key or token: a corrected setting sends what waits.
    if (answer.status === 403) this.token = null;
    if (answer.status === 403 || answer.status === 429 || answer.status >= 500) return { outcome: 'later', why };
    return { outcome: 'refused', why };
  }

  request({ environment, topic, token }, payload, id, expiration) {
    return new Promise((resolve, reject) => {
      if (this.closed) throw new Error('the home is stopping');
      const stream = this.connection(environment).request({
        ':method': 'POST', ':path': `/3/device/${token}`, authorization: `bearer ${this.bearer()}`,
        'apns-topic': topic, 'apns-push-type': 'alert', 'apns-priority': '10', 'apns-expiration': String(expiration),
        'apns-collapse-id': id, 'content-type': 'application/json',
      });
      let status = 0;
      let text = '';
      const timer = setTimeout(() => { stream.close(http2.constants.NGHTTP2_CANCEL); reject(new Error('no answer in time')); }, SEND_MS);
      stream.setEncoding('utf8');
      stream.on('response', (headers) => { status = headers[':status']; });
      stream.on('data', (chunk) => { if (text.length < 4096) text += chunk; });
      stream.on('error', (error) => { clearTimeout(timer); reject(error); });
      stream.on('close', () => { clearTimeout(timer); reject(new Error('the connection ended')); });
      stream.on('end', () => {
        clearTimeout(timer);
        if (!status) { reject(new Error('the connection ended')); return; }
        let reason;
        try { reason = JSON.parse(text).reason; } catch { /* a 200 has no body */ }
        resolve({ status, reason });
      });
      stream.end(payload);
    });
  }

  close() {
    this.closed = true;
    for (const session of this.connections.values()) session.destroy();
    this.connections.clear();
  }
}

/** One home's deliveries: a cursor over its notice queue and what is still to be sent, kept in `push.json`. */
export class PushQueue {
  /** `home` is the HomeSlot. */
  constructor(home, sender) {
    this.home = home; this.sender = sender;
    this.after = 0;
    this.waiting = [];
    this.running = null;
  }

  /** `lines` reads the notices queued after a number. A home that starts sending begins with the next notice. */
  async open(lines) {
    const held = await this.home.readOptionalJson('push.json');
    if (held === null) { this.after = this.home.noticeSeq; await this.save(); return; }
    if (!Number.isSafeInteger(held.after) || !Array.isArray(held.waiting)) throw new Error('push.json is damaged');
    this.after = held.after;
    this.waiting = held.waiting;
    // Queued by a commit whose deliveries a crash cut short.
    this.take(await lines(this.after));
  }

  save() { return this.home.writeJson('push.json', { after: this.after, waiting: this.waiting }); }

  /** Takes notices to the push routes there are now. Each is tried until its deadline. */
  take(notices) {
    for (const { seq, kind, deadline } of notices) {
      if (seq <= this.after) continue;
      this.after = seq;
      for (const [route, { kind: how, address }] of this.home.routes) {
        if (how === 'push' && this.sender.can(pushAddress(address))) this.waiting.push({ seq, kind, deadline, route, tries: 0, at: 0 });
      }
      this.dirty = true;
    }
    if (this.waiting.length > MAX_WAITING) this.waiting.splice(0, this.waiting.length - MAX_WAITING);
  }

  /** Sends what is due. One pass at a time; a call during a pass is answered by it, then another pass. */
  run() {
    if (this.running) { this.again = true; return this.running; }
    if (!this.dirty && !this.waiting.some((d) => d.at <= this.home.clock())) return Promise.resolve();
    this.running = this.pass()
      .catch((error) => this.home.note('push', `notices could not be sent: ${error.message}`))
      .finally(() => { this.running = null; });
    return this.running;
  }

  async pass() {
    do {
      this.again = false;
      // On disk before anything is sent: a crash repeats a push, never loses one.
      if (this.dirty) { this.dirty = false; await this.save(); }
      const now = this.home.clock();
      const due = this.waiting.filter((d) => d.at <= now);
      await Promise.all(due.map((delivery) => this.deliver(delivery, now)));
      if (due.length) await this.save();
    } while (this.again && !this.home.stopping.signal.aborted);
  }

  async deliver(delivery, now) {
    const done = () => { const at = this.waiting.indexOf(delivery); if (at >= 0) this.waiting.splice(at, 1); };
    const address = pushAddress(this.home.routes.get(delivery.route)?.address ?? '');
    if (!this.sender.can(address) || Date.parse(delivery.deadline) <= now) { done(); return; }
    const id = createHash('sha256').update(`${delivery.route}\0${delivery.seq}`).digest('hex').slice(0, 32);
    const { outcome, why } = await this.sender.send(address, delivery, id);
    if (outcome === 'later') {
      delivery.at = now + RETRY_MS[Math.min(delivery.tries, RETRY_MS.length - 1)];
      delivery.tries += 1;
      this.home.note('push', `a notice waits to be sent again: ${why}`);
      return;
    }
    done();
    if (outcome === 'sent') this.home.note('push', '');
    else this.home.note('push', `a notice was not delivered: ${why}`);
    if (outcome === 'gone') await this.home.dropRoute(delivery.route, address);
  }
}
