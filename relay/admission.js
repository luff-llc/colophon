// Admission in front of the home module: who gets the module's time when many arrive at once.
// I/O only, and never a decision about access: every request admitted here is still judged by
// the module exactly as before, and nothing here makes a request allowed that the module would
// refuse. It only refuses early, or makes a request wait its turn.
//
// Three things, in order, for each request to a home slot (the WebSocket upgrade is not queued:
// a ticket burns when presented and must not outlive its 30 s life waiting here):
//
// 1. Possession. A member's call (`Authorization: Colophon …`, signed `raw`) is checked for its
//    signature under its own `key` before anything costly runs. A call whose signature does not
//    verify is answered 403 `badSignature`, the module's own answer at the same step (0.5 §12.3
//    step 2: nothing is fetched before possession). Anything this code cannot parse with
//    certainty (a controller's WebAuthn assertion, an unexpected shape) is passed on unjudged.
// 2. Rates. A call whose signature verified is charged to its acting key, and its signer (the
//    member, with every link key and agent acting under it) must have budget left. A key is
//    charged only once its possession is proved, so nobody can spend another key's budget by
//    naming it. A signer is charged only after the module allowed the call (the request ended
//    below 400), so naming another member as signer spends nothing of theirs; it is refused
//    early only when that member's own budget is spent, which costs that member nothing.
//    Over either: 429 `refused:window` (0.5 §12.4: a store MAY rate-limit keys) with Retry-After.
// 3. Turns. At most `maxInFlight` requests run at once; the rest wait in arrival order, at most
//    `maxQueue` of them and at most `queueMs` each. Past either: 503 with a jittered Retry-After
//    and no `result` (a result says something about the library, this only about the moment),
//    so a crowd that is turned away does not come back in one wave. History uploads and pending
//    objects (`authority`, `pending`: key changes, which must always get through) take no turn. A
//    turn is for the module's time, so nobody holds one while a body arrives or a long poll
//    waits (`withoutTurn`): a few slow uploads would otherwise keep every other library out.
import { createHash } from 'node:crypto';

export const ADMISSION_DEFAULTS = Object.freeze({
  enabled: true,
  perKeyPerMinute: 3000, // calls one acting key may make (50 a second: a catch-up of single reads fits)
  perKeyBurst: 600,
  perSignerPerMinute: 6000, // calls one member (with its links and agents) or controller may make
  perSignerBurst: 1200,
  maxInFlight: 32, // requests running at once, the whole relay
  maxQueue: 2048, // requests waiting for a turn
  queueMs: 5000, // the longest a request waits for a turn
  retryJitterS: 9, // Retry-After is the wait + a random 0..retryJitterS seconds: a crowd turned away comes back spread
  keys: 100_000, // buckets kept (least recently used dropped first)
});

/** Check `admission` settings (config file `admission`, createRelay's `admission`). */
export function admissionOptions(options) {
  if (options === undefined || options === null) return { ...ADMISSION_DEFAULTS };
  if (typeof options !== 'object' || Array.isArray(options)) throw new Error('admission must be an object of settings');
  for (const [key, value] of Object.entries(options)) {
    if (!(key in ADMISSION_DEFAULTS)) throw new Error(`admission.${key} is not an admission setting`);
    if (key === 'enabled') { if (typeof value !== 'boolean') throw new Error('admission.enabled must be true or false'); continue; }
    if (!Number.isSafeInteger(value) || value < (key === 'retryJitterS' ? 0 : 1)) throw new Error(`admission.${key} must be a positive integer`);
  }
  return { ...ADMISSION_DEFAULTS, ...options };
}

/** Sections that take no turn: key changes must always get through. */
const UNQUEUED = new Set(['authority', 'pending']);

/** A token bucket on real time; `tokens` may go below zero when charged after the fact. */
class Bucket {
  constructor(perMinute, burst, now) { this.rate = perMinute / 60_000; this.burst = burst; this.tokens = burst; this.at = now; }
  fill(now) { this.tokens = Math.min(this.burst, this.tokens + (now - this.at) * this.rate); this.at = now; }
  /** Milliseconds until one token is there (0: now). */
  wait(now) { this.fill(now); return this.tokens >= 1 ? 0 : Math.ceil((1 - this.tokens) / this.rate); }
}

/** Buckets by name, least recently used dropped past `max`. */
class Buckets {
  constructor(perMinute, burst, max) { this.perMinute = perMinute; this.burst = burst; this.max = max; this.map = new Map(); }
  get(name, now) {
    let b = this.map.get(name);
    if (b) this.map.delete(name);
    else b = new Bucket(this.perMinute, this.burst, now);
    this.map.set(name, b);
    if (this.map.size > this.max) this.map.delete(this.map.keys().next().value);
    return b;
  }
  peek(name) { return this.map.get(name) ?? null; }
}

const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** The parts of a `Colophon` call this code can judge, or null: `{body, signature, key, signer}`
 * for a member's or a raw controller's call, never for one carrying a WebAuthn assertion. */
export function parseCall(header) {
  const match = /^Colophon ([A-Za-z0-9_-]+)$/.exec(header ?? '');
  if (!match || match[1].length > 64 * 1024) return null;
  try {
    const envelope = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf8'));
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return null;
    const names = Object.keys(envelope).sort().join(',');
    if (names !== 'body,signature') return null; // an assertion, or anything else: not judged here
    if (typeof envelope.body !== 'string' || typeof envelope.signature !== 'string') return null;
    if (!B64.test(envelope.body) || !B64.test(envelope.signature)) return null;
    const body = Buffer.from(envelope.body, 'base64');
    const signature = Buffer.from(envelope.signature, 'base64');
    if (signature.length !== 64) return null;
    const call = JSON.parse(body.toString('utf8'));
    if (!call || typeof call !== 'object' || typeof call.key !== 'string' || !B64.test(call.key)) return null;
    const key = Buffer.from(call.key, 'base64');
    if (key.length !== 65 || key[0] !== 4) return null;
    const signer = call.signer && typeof call.signer === 'object' ? call.signer : null;
    const kind = signer && Object.keys(signer).length === 1 ? Object.keys(signer)[0] : null;
    if ((kind !== 'member' && kind !== 'controller') || typeof signer[kind] !== 'string') return null;
    return { body, signature, key, keyId: createHash('sha256').update(key).digest('hex').slice(0, 32), signer: `${kind}:${signer[kind]}` };
  } catch {
    return null;
  }
}

export class Admission {
  /** @param {object} options ADMISSION_DEFAULTS overrides @param {Function} HttpError */
  constructor(options, HttpError) {
    this.o = admissionOptions(options);
    this.HttpError = HttpError;
    this.byKey = new Buckets(this.o.perKeyPerMinute, this.o.perKeyBurst, this.o.keys);
    this.bySigner = new Buckets(this.o.perSignerPerMinute, this.o.perSignerBurst, this.o.keys);
    this.verifiers = new Map(); // keyId -> CryptoKey (least recently used dropped past 4,096)
    this.running = 0;
    this.waiting = []; // { resolve, reject, timer }
    this.turns = new WeakMap(); // request -> { held }, for a request that takes turns
    this.counters = { admitted: 0, badSignature: 0, keyLimited: 0, signerLimited: 0, shed: 0, queued: 0 };
  }

  retryAfter(ms = 0) {
    return String(Math.max(1, Math.ceil(ms / 1000)) + Math.floor(Math.random() * (this.o.retryJitterS + 1)));
  }

  async verifier(parsed) {
    let key = this.verifiers.get(parsed.keyId);
    if (key) { this.verifiers.delete(parsed.keyId); this.verifiers.set(parsed.keyId, key); return key; }
    key = await crypto.subtle.importKey('raw', parsed.key, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    this.verifiers.set(parsed.keyId, key);
    if (this.verifiers.size > 4096) this.verifiers.delete(this.verifiers.keys().next().value);
    return key;
  }

  /** Admit one request to home slot `slot` (budgets are per slot: a key and a signer belong to
   * one library).  Resolves with `done(status)`, to be called once when the
   * request has been answered; throws an HttpError (403, 429, 503) when it is refused here. */
  async admit(req, section, slot = '') {
    if (!this.o.enabled) return () => {};
    const { HttpError } = this;
    const now = Date.now();
    const parsed = parseCall(req.headers.authorization);
    let signer = null;
    if (parsed) {
      let valid;
      try {
        valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await this.verifier(parsed), parsed.signature, parsed.body);
      } catch { valid = null; } // not judged here: the module decides
      if (valid === false) {
        this.counters.badSignature += 1;
        req.resume();
        throw new HttpError(403, 'Forbidden', {}, { result: 'badSignature' });
      }
      if (valid) {
        const key = this.byKey.get(`${slot}\0${parsed.keyId}`, now);
        const keyWait = key.wait(now);
        const spent = this.bySigner.peek(`${slot}\0${parsed.signer}`);
        const signerWait = spent ? spent.wait(now) : 0;
        if (keyWait || signerWait) {
          this.counters[keyWait ? 'keyLimited' : 'signerLimited'] += 1;
          req.resume();
          throw new HttpError(429, 'Too many requests', { 'retry-after': this.retryAfter(Math.max(keyWait, signerWait)) }, { result: 'refused:window' });
        }
        key.tokens -= 1;
        signer = `${slot}\0${parsed.signer}`;
      }
    }
    const queued = !UNQUEUED.has(section);
    const turn = { held: false };
    if (queued) { await this.turn(req); turn.held = true; this.turns.set(req, turn); }
    this.counters.admitted += 1;
    let ended = false;
    return (status) => {
      if (ended) return;
      ended = true;
      this.turns.delete(req);
      if (turn.held) this.next();
      // Only a call the module allowed is charged to its signer.
      if (signer && status < 400) this.bySigner.get(signer, Date.now()).tokens -= 1;
    };
  }

  /** Wait for something outside the module (a body, a change) without the request's turn, and take a turn again after.
   * That one is never refused: what was sent would have to be sent again. The bodies held bound how many wait so. */
  async withoutTurn(req, wait) {
    const turn = this.turns.get(req);
    if (!turn?.held) return wait();
    turn.held = false;
    this.next();
    const found = await wait();
    await this.turn(req, false);
    turn.held = true;
    return found;
  }

  turn(req, shed = true) {
    if (this.running < this.o.maxInFlight) { this.running += 1; return Promise.resolve(); }
    if (shed && this.waiting.length >= this.o.maxQueue) {
      this.counters.shed += 1;
      req.resume();
      return Promise.reject(new this.HttpError(503, 'The home is busy', { 'retry-after': this.retryAfter() }));
    }
    this.counters.queued += 1;
    return new Promise((resolve, reject) => {
      const entry = { resolve, reject, timer: null };
      if (shed) entry.timer = setTimeout(() => {
        const i = this.waiting.indexOf(entry);
        if (i >= 0) this.waiting.splice(i, 1);
        this.counters.shed += 1;
        req.resume();
        reject(new this.HttpError(503, 'The home is busy', { 'retry-after': this.retryAfter() }));
      }, this.o.queueMs);
      this.waiting.push(entry);
    });
  }

  next() {
    const entry = this.waiting.shift();
    if (!entry) { this.running -= 1; return; }
    clearTimeout(entry.timer);
    entry.resolve(); // the turn passes straight on: `running` is unchanged
  }

  stats() { return { ...this.counters, running: this.running, waiting: this.waiting.length }; }
}
