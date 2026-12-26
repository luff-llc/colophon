// Pushes to a browser, by the Web Push standard: RFC 8030 for the request, RFC 8292 (VAPID) for who
// asks. A push carries no content: it says only that something waits, so the push service learns
// nothing about the library and there is nothing to encrypt. The queue is push.js's.
import { createHmac, createPrivateKey, createPublicKey, hkdfSync, sign } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';

/**
 * The push services of the browsers: Chrome, Edge on Android, Samsung and Opera (Google), Firefox (Mozilla),
 * Safari (Apple), Edge on Windows (Microsoft). `*.` stands for one or more labels. A member of a library
 * chooses the address, so this list is what keeps it from sending the home's requests anywhere else.
 */
const SERVICES = ['fcm.googleapis.com', '*.push.services.mozilla.com', 'web.push.apple.com', '*.notify.windows.com'];
/** Google's host answers for more than browser pushes: these are the paths Chrome's endpoints have. */
const GOOGLE_PATHS = ['/fcm/send/', '/wp/'];
const SERVICE = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** A push service keeps a push this long at most (RFC 8030 leaves the bound to it; the known ones take four weeks). */
const MAX_TTL_S = 28 * 24 * 3600;
/** A token may live a day (RFC 8292 §2); one is used for half its life. */
const TOKEN_LIFE_MS = 12 * 3_600_000;
const TOKENS_KEPT = 64;
/** A service that asks for longer is asked again after this. */
const MAX_WAIT_MS = 3_600_000;
const HOUR_S = 3600;
const SEND_MS = 10_000;
const ANSWER_BYTES = 4096;

/** The endpoint in a push route's address (`web:<URL>`), or null when it isn't one a browser gives. */
export function webAddress(address) {
  if (!/^web:https:\/\//.test(address) || address.includes('#')) return null;
  let endpoint;
  try { endpoint = new URL(address.slice('web:'.length)); } catch { return null; }
  // `port` is empty for 443.
  if (endpoint.protocol !== 'https:' || endpoint.port || endpoint.username || endpoint.password) return null;
  return { endpoint };
}

/** Check `push.web`: `{"key" (a P-256 private key, PEM), "contact" (mailto: or https), "services" (more push services)}`. */
export function webPushConfig({ key, contact, services = [] }) {
  let named;
  try { named = new URL(contact); } catch { /* said below */ }
  if (typeof contact !== 'string' || /\s/.test(contact) || !(named?.protocol === 'https:' || /^mailto:[^@]+@[^@]+$/.test(contact))) {
    throw new Error('push.web.contact must be a mailto: address or an https URL, where a push service can reach whoever runs this home');
  }
  if (!Array.isArray(services) || services.some((s) => typeof s !== 'string' || !SERVICE.test(s))) {
    throw new Error('push.web.services must list the host names of push services, such as push.example.org or *.push.example.org');
  }
  let privateKey;
  try { privateKey = createPrivateKey(key); } catch { throw new Error('push.web: the key is not a private key in PEM'); }
  if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('push.web: the key is not a P-256 key');
  const topicSecret = Buffer.from(hkdfSync('sha256', Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url'), '', 'colophon/push-web/topic/1', 32));
  const { x, y } = createPublicKey(privateKey).export({ format: 'jwk' });
  const publicKey = Buffer.concat([Buffer.from([4]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]).toString('base64url');
  return { privateKey, publicKey, topicSecret, contact, services: [...SERVICES, ...services] };
}

export class WebPushSender {
  /** `standIn` is a test's origin in place of every service. */
  constructor(config, { standIn, clock }) {
    Object.assign(this, config, { standIn, clock });
    this.tokens = new Map();
    /** When each service last took a push signed with this key. */
    this.accepted = new Map();
    this.agents = { 'http:': new http.Agent({ keepAlive: true }), 'https:': new https.Agent({ keepAlive: true }) };
  }

  can({ endpoint: { hostname, pathname } }) {
    if (hostname === 'fcm.googleapis.com' && !GOOGLE_PATHS.some((path) => pathname.startsWith(path))) return false;
    return this.services.some((s) => (s.startsWith('*.') ? hostname.endsWith(s.slice(1)) : hostname === s));
  }

  authorization(origin) {
    const now = this.clock();
    const held = this.tokens.get(origin);
    const age = held && now - held.at;
    if (held && age >= 0 && age < TOKEN_LIFE_MS / 2) return held.value;
    const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const body = `${part({ typ: 'JWT', alg: 'ES256' })}.${part({ aud: origin, exp: Math.floor((now + TOKEN_LIFE_MS) / 1000), sub: this.contact })}`;
    const signature = sign('sha256', Buffer.from(body), { key: this.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    const value = `vapid t=${body}.${signature}, k=${this.publicKey}`;
    this.tokens.delete(origin);
    if (this.tokens.size >= TOKENS_KEPT) this.tokens.delete(this.tokens.keys().next().value);
    this.tokens.set(origin, { at: now, value });
    return value;
  }

  /** Of one change at one endpoint, so a later push of it replaces one that still waits at the service. Two endpoints
   * get unrelated topics. */
  topic(object, endpoint) {
    return createHmac('sha256', this.topicSecret).update(`${object}\n${endpoint.href}`).digest().subarray(0, 24).toString('base64url');
  }

  /** Until the deadline, rounded up to a whole hour. */
  ttl(deadline) {
    const hours = Math.ceil((Date.parse(deadline) - this.clock()) / 1000 / HOUR_S);
    return hours > 0 ? Math.min(hours * HOUR_S, MAX_TTL_S) : 0;
  }

  /** One delivery, answered as `PushSender.send` does, or `unauthorized`: the service doesn't take this home's key,
   * for this endpoint (403) or at all. `why` never holds the address, nor what the service wrote. */
  async send({ endpoint }, { object, deadline }, signal) {
    const headers = {
      authorization: this.authorization(endpoint.origin), 'content-length': '0', urgency: 'high',
      ttl: String(this.ttl(deadline)), topic: this.topic(object, endpoint),
    };
    let answer;
    try { answer = await this.request(endpoint, headers, signal); }
    catch (error) { return { outcome: 'later', why: `${endpoint.hostname} did not answer (${error.code ?? 'no answer in time'})` }; }
    const { status } = answer;
    if (status === 200 || status === 201 || status === 202) {
      this.accepted.set(endpoint.origin, this.clock());
      return { outcome: 'sent' };
    }
    const why = `${endpoint.hostname} answered ${status}`;
    if (status === 404 || status === 410) return { outcome: 'gone', why };
    if (status === 401 || status === 403) {
      this.tokens.delete(endpoint.origin);
      return { outcome: 'unauthorized', why, status };
    }
    if (status === 429 || status >= 500) return { outcome: 'later', why, wait: this.wait(answer.retryAfter) };
    return { outcome: 'refused', why };
  }

  /** What `Retry-After` asks for, in seconds or as a date. */
  wait(text) {
    if (!text) return 0;
    const ms = /^\d+$/.test(text) ? Number(text) * 1000 : Date.parse(text) - this.clock();
    return ms > 0 ? Math.min(ms, MAX_WAIT_MS) : 0;
  }

  /** The status alone matters: a redirect is an answer like any other, and never followed. */
  request(endpoint, headers, stopping) {
    return new Promise((resolve, reject) => {
      if (this.closed) throw new Error('the home is stopping');
      const to = this.standIn ? new URL(endpoint.pathname + endpoint.search, this.standIn) : endpoint;
      const signal = AbortSignal.any([stopping, AbortSignal.timeout(SEND_MS)]);
      const request = (to.protocol === 'http:' ? http : https).request(to, {
        method: 'POST', agent: this.agents[to.protocol], headers: { host: endpoint.host, ...headers },
      });
      const cancel = () => { request.destroy(); reject(new Error('no answer in time')); };
      const end = () => signal.removeEventListener('abort', cancel);
      if (signal.aborted) { cancel(); return; }
      signal.addEventListener('abort', cancel, { once: true });
      request.on('error', (error) => { end(); reject(error); });
      request.on('response', (response) => {
        let read = 0;
        response.on('data', (chunk) => { read += chunk.length; if (read > ANSWER_BYTES) response.destroy(); });
        response.on('error', () => {});
        response.on('close', end);
        resolve({ status: response.statusCode, retryAfter: response.headers['retry-after'] });
      });
      request.end();
    });
  }

  close() {
    this.closed = true;
    for (const agent of Object.values(this.agents)) agent.destroy();
  }
}
