import { Buffer } from 'node:buffer';
import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { SecretDirectory } from '../session/node.js';
import { CliError, usage } from './args.js';
import { mcpLogger, type createMcpHandler } from './mcp.js';
import type { McpControl } from './mcp-control.js';
import { hex, McpPairings, randomSecret, sha256 } from './mcp-pairings.js';

declare const Bun: unknown;
declare const process: { platform: string };

type Handler = Awaited<ReturnType<typeof createMcpHandler>>;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const pairingPath = '/api/v1/pairings';
const jsonType = 'application/json';
const sealedInfo = 'marginalia-sealed-v1';
const requestAAD = encoder.encode(sealedInfo + ' request');
const replyAAD = encoder.encode(sealedInfo + ' reply');
const tagLength = 16;
const replayLifetime = 10 * 60_000;
const deviceError = { status: 500, contentType: jsonType, body: btoa('{"error":{"code":"deviceError"}}') };

interface Identity {
  origin: string;
  secret: string;
  device: string;
  key: JsonWebKey;
}

interface DeviceRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}

interface Envelope extends DeviceRequest { id: number }
interface DeviceReply { status: number; contentType: string; body: string }

export function mcpRelayOrigin(value: string): string {
  let url: URL;
  try { url = new URL(value); } catch { usage('Expected a Ligature HTTPS origin.'); }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (value !== url.origin && value !== url.origin + '/' ||
      url.protocol !== 'https:' && !(loopback && url.protocol === 'http:')) {
    usage('Expected a Ligature HTTPS origin or loopback HTTP origin.');
  }
  return url.origin;
}

export function requireRelayRuntime(): void {
  if (typeof Bun === 'undefined') {
    throw new CliError('runtimeRequired', 'MCP relay mode requires Bun for WebSocket headers. Run bun "$(command -v colophon)" with the same arguments.');
  }
}

async function relayIdentity(directory: SecretDirectory, origin: string): Promise<Identity> {
  const name = 'mcp-relay.json';
  if (!directory.read(name, 4096)) {
    const keys = await crypto.subtle.generateKey('X25519', true, ['deriveBits']) as CryptoKeyPair;
    const key = await crypto.subtle.exportKey('jwk', keys.privateKey);
    directory.insert(name, encoder.encode(JSON.stringify({ origin, secret: randomSecret(), device: crypto.randomUUID(), key })));
  }
  const identity = JSON.parse(decoder.decode(directory.read(name, 4096))) as Identity;
  if (identity.origin !== origin) throw new CliError('relayMismatch', 'This directory is already attached to a different relay origin.');
  return identity;
}

function envelope(value: unknown): value is Envelope {
  if (!value || typeof value !== 'object') return false;
  const request = value as Partial<Envelope>;
  return Number.isSafeInteger(request.id) && typeof request.method === 'string' && typeof request.path === 'string' &&
    typeof request.body === 'string' && !!request.headers && typeof request.headers === 'object';
}

function base64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function sealedBytes(value: unknown) {
  if (typeof value !== 'string') throw new Error();
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw new Error();
  return bytes;
}

function makeSealedRouter(key: JsonWebKey, route: (request: DeviceRequest) => Promise<DeviceReply>) {
  const privateKey = createPrivateKey({ key, format: 'jwk' });
  const devicePublic = sealedBytes(key.x);
  const seen = new Map<string, number>();

  return async (request: Envelope): Promise<DeviceReply> => {
    let inner: DeviceRequest & { ts: number; queued: boolean };
    let replyKey: Uint8Array;
    try {
      if (request.method !== 'POST') throw new Error();
      const bytes = Uint8Array.from(atob(request.body), byte => byte.charCodeAt(0));
      const outer = JSON.parse(decoder.decode(bytes)) as { v: unknown; epk: unknown; iv: unknown; ct: unknown };
      if (outer.v !== 1) throw new Error();
      const epk = sealedBytes(outer.epk);
      const iv = sealedBytes(outer.iv);
      const ct = sealedBytes(outer.ct);
      if (epk.length !== 32 || iv.length !== 12 || ct.length < tagLength) throw new Error();

      const publicKey = createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: epk.toString('base64url') }, format: 'jwk' });
      const shared = diffieHellman({ privateKey, publicKey });
      const material = new Uint8Array(hkdfSync('sha256', shared, Buffer.concat([epk, devicePublic]), sealedInfo, 64));
      const decipher = createDecipheriv('aes-256-gcm', material.subarray(0, 32), iv, { authTagLength: tagLength });
      decipher.setAAD(requestAAD);
      decipher.setAuthTag(ct.subarray(-tagLength));
      const plain = Buffer.concat([decipher.update(ct.subarray(0, -tagLength)), decipher.final()]);
      inner = JSON.parse(decoder.decode(plain)) as typeof inner;
      if (typeof inner.method !== 'string' || typeof inner.path !== 'string' || !inner.path.startsWith('/') ||
          !inner.headers || typeof inner.headers !== 'object' || Array.isArray(inner.headers) ||
          Object.values(inner.headers).some(value => typeof value !== 'string') || typeof inner.body !== 'string' ||
          !Number.isFinite(inner.ts) || Math.abs(Date.now() / 1000 - inner.ts) > 300 || typeof inner.queued !== 'boolean') {
        throw new Error();
      }

      const now = performance.now();
      for (const [nonce, expires] of seen) {
        if (expires > now) break;
        seen.delete(nonce);
      }
      const nonce = `${outer.epk}.${outer.iv}`;
      if (seen.has(nonce)) throw new Error();
      // Record the authenticated envelope before routing can yield.
      seen.set(nonce, now + replayLifetime);
      replyKey = material.subarray(32);
    } catch {
      return { status: 400, contentType: jsonType, body: '' };
    }

    const reply = inner.queued ? { status: 405, contentType: jsonType, body: '' } : await route(inner).catch(() => deviceError);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', replyKey, iv);
    cipher.setAAD(replyAAD);
    const ct = Buffer.concat([cipher.update(encoder.encode(JSON.stringify(reply))), cipher.final(), cipher.getAuthTag()]);
    return { status: 200, contentType: jsonType, body: base64(encoder.encode(JSON.stringify({
      v: 1, iv: Buffer.from(iv).toString('base64url'), ct: ct.toString('base64url'),
    }))) };
  };
}

function makeRouter(pairings: McpPairings, handler: Handler, proofKey: CryptoKey, log: ReturnType<typeof mcpLogger>) {
  const json = (status: number, value: unknown) => ({ status, contentType: jsonType, body: base64(encoder.encode(JSON.stringify(value))) });
  const error = (status: number, code: string, message: string) => json(status, { error: { code, message } });
  const unauthenticated = () => error(401, 'unauthorized', 'A valid agent key is required.');

  return async (request: DeviceRequest) => {
    const headers = new Map(Object.entries(request.headers).map(([name, value]) => [name.toLowerCase(), value]));
    if (request.method === 'POST' && request.path === pairingPath) {
      const proof = headers.get('x-marginalia-chat-proof');
      if (typeof proof !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(proof)) {
        return error(403, 'invalidProof', 'A valid relay chat proof is required.');
      }
      let bytes: Uint8Array<ArrayBuffer>;
      try { bytes = Uint8Array.from(atob(request.body), character => character.charCodeAt(0)); }
      catch { return error(400, 'invalidBody', 'Invalid pairing body.'); }
      const domain = encoder.encode('marginalia-oauth-pairing-v1\n');
      const signed = new Uint8Array(domain.length + bytes.length);
      signed.set(domain);
      signed.set(bytes, domain.length);
      const expected = await crypto.subtle.sign('HMAC', proofKey, signed);
      const supplied = Uint8Array.from(atob(proof.replaceAll('-', '+').replaceAll('_', '/')), character => character.charCodeAt(0));
      if (!timingSafeEqual(expected, supplied.buffer)) {
        return error(403, 'invalidProof', 'A valid relay chat proof is required.');
      }
      let body: { name?: unknown; client?: unknown; scopes?: unknown } | null;
      try { body = JSON.parse(decoder.decode(bytes)); } catch { return error(400, 'invalidBody', 'Invalid pairing body.'); }
      if (typeof body?.name !== 'string' || !body.name.trim() || body.name.length > 120 ||
          typeof body.client !== 'string' || body.client.length > 256 ||
          !Array.isArray(body.scopes) || body.scopes.length > 16 ||
          body.scopes.some(scope => typeof scope !== 'string' || scope.length > 64)) {
        return error(400, 'invalidBody', 'Expected pairing name, client and scopes.');
      }
      try {
        const pending = await pairings.request(body.name.trim(), body.client, body.scopes);
        log('pairing requested', { pairingId: pending.id, name: body.name, client: body.client, verificationCode: pending.code });
        return json(200, pending);
      } catch (failure) {
        if (!(failure instanceof CliError)) throw failure;
        return error(failure.code === 'tooManyPairings' ? 429 : 400, failure.code, failure.message);
      }
    }
    if (request.method === 'GET' && request.path.startsWith(pairingPath + '/')) {
      const secret = headers.get('x-pairing-secret');
      const result = typeof secret === 'string' ? await pairings.collect(request.path.slice(pairingPath.length + 1), secret) : undefined;
      if (result) return json(200, result);
    }
    if (request.path === '/mcp') {
      const auth = headers.get('authorization');
      const pairingId = typeof auth === 'string' && /^Bearer mrg_[a-f0-9]{64}$/.test(auth)
        ? await pairings.authorizedPairing(auth.slice(7)) : undefined;
      if (!pairingId) return unauthenticated();
      if (request.method !== 'POST') return error(405, 'methodNotAllowed', 'MCP requires POST.');
      let line: string;
      try { line = decoder.decode(Uint8Array.from(atob(request.body), character => character.charCodeAt(0))); }
      catch { return error(400, 'invalidBody', 'Invalid MCP body.'); }
      const reply = await handler.handleLine(line, pairingId, () => pairings.markUsed(pairingId));
      return reply === undefined ? { status: 202, contentType: jsonType, body: '' } : json(200, reply);
    }
    return error(404, 'notFound', 'Unknown device path.');
  };
}

export async function serveMcpRelay(handler: Handler, directory: SecretDirectory, origin: string,
  options: { out: (tunnel: string) => void; err: (line: string) => void; control: McpControl; signal?: AbortSignal }): Promise<void> {
  requireRelayRuntime();
  const identity = await relayIdentity(directory, origin);
  const secretHash = await sha256(identity.secret);
  const tunnel = hex(new Uint8Array(secretHash).subarray(0, 16));
  const proofKey = await crypto.subtle.importKey('raw', secretHash, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const log = mcpLogger(options.err);
  const pairings = new McpPairings(directory);
  const route = makeRouter(pairings, handler, proofKey, log);
  const routeSealed = makeSealedRouter(identity.key, route);
  const url = new URL(`/v1/tunnels/${tunnel}/connect`, origin);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  const headers = {
    Authorization: 'Bearer ' + identity.secret,
    'X-Marginalia-Device': identity.device,
    'X-Marginalia-Platform': process.platform === 'darwin' ? 'macOS' : 'server',
  };
  const BunWebSocket = WebSocket as unknown as new (url: URL, options: { headers: Record<string, string> }) => WebSocket;
  const signal = options.signal;
  options.out(tunnel);
  let backoff = 1000;
  let startupCode = true;
  let reconnect = false;
  let checkRequests: (() => void) | undefined;
  const history = new Set(pairings.events().map(({ id, event }) => `${id}:${event}`));
  const watch = setInterval(() => {
    try {
      for (const { id, event } of pairings.events()) {
        const key = `${id}:${event}`;
        if (!history.has(key)) {
          history.add(key);
          log(`pairing ${event}`, { pairingId: id });
        }
      }
      checkRequests?.();
    } catch {
      log('relay control error');
    }
  }, 200);

  try {
    while (!signal?.aborted) {
      if (reconnect) log('relay reconnect attempt');
      reconnect = true;
      await new Promise<void>(resolve => {
        let socket: WebSocket;
        try { socket = new BunWebSocket(url, { headers }); }
        catch { log('relay disconnected', { reason: 'could not open WebSocket' }); resolve(); return; }
        let heartbeat: ReturnType<typeof setInterval> | undefined;
        let codeRetry: ReturnType<typeof setTimeout> | undefined;
        let codeTimer: ReturnType<typeof setTimeout> | undefined;
        let minting = false;
        let request: string | undefined;
        let finished = false;
        let lastPong = performance.now();
        const timeout = setTimeout(() => finish('connection timed out'), 30_000);
        const abort = () => finish('server stopping');
        function finish(reason: string) {
          if (finished) return;
          finished = true;
          clearTimeout(timeout);
          clearTimeout(codeRetry);
          clearTimeout(codeTimer);
          clearInterval(heartbeat);
          checkRequests = undefined;
          signal?.removeEventListener('abort', abort);
          try { socket.close(); } catch { /* already closed */ }
          options.control.relay(false);
          log('relay disconnected', { reason });
          try { if (request) options.control.answerCode(request, { error: 'The relay connection closed before issuing a code.' }); }
          catch { log('relay control error'); }
          resolve();
        }
        const send = (message: unknown) => {
          if (finished) return;
          try { socket.send(JSON.stringify(message)); } catch { finish('WebSocket send failed'); }
        };
        const mint = () => {
          if (minting) return;
          request = options.control.nextCodeRequest();
          if (!startupCode && !request) return;
          minting = true;
          codeTimer = setTimeout(() => finish('selection code response timed out'), 8000);
          send({ type: 'pairing-code' });
        };
        socket.onopen = () => {
          if (finished) return;
          clearTimeout(timeout);
          lastPong = performance.now();
          options.control.relay(true);
          log('relay connected');
          send({ type: 'ready', key: identity.key.x });
          if (finished) return;
          backoff = 1000;
          checkRequests = mint;
          heartbeat = setInterval(() => {
            if (performance.now() - lastPong >= 45_000) finish('heartbeat timed out');
            else send({ type: 'ping' });
          }, 10_000);
        };
        socket.onmessage = event => {
          if (finished || typeof event.data !== 'string') return;
          let message: unknown;
          try { message = JSON.parse(event.data); } catch { return; }
          if (!message || typeof message !== 'object') return;
          const control = message as { type?: string; code?: string };
          if (control.type === 'ping') send({ type: 'pong' });
          if (control.type === 'pong') lastPong = performance.now();
          if (control.type === 'pairing-code' && minting) {
            if (typeof control.code === 'string' && /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}-?[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}$/.test(control.code)) {
              clearTimeout(codeTimer);
              clearTimeout(codeRetry);
              log('selection code issued', { code: control.code });
              try { if (request) options.control.answerCode(request, { code: control.code }); }
              catch { log('relay control error'); }
              startupCode = false;
              minting = false;
              request = undefined;
            } else {
              // The Worker stores the ready key asynchronously before it can mint a code.
              clearTimeout(codeRetry);
              codeRetry = setTimeout(() => send({ type: 'pairing-code' }), 1000);
            }
          }
          if (envelope(message)) {
            const sealed = message.path === '/sealed';
            const dispatch = sealed ? routeSealed : route;
            void dispatch(message).then(reply => send({ id: message.id, ...reply }), () => {
              send({ id: message.id, ...deviceError, ...(sealed && { body: '' }) });
            });
          }
        };
        socket.onerror = () => finish('WebSocket error');
        socket.onclose = event => finish(`WebSocket closed (${event.code})`);
        signal?.addEventListener('abort', abort, { once: true });
        if (signal?.aborted) abort();
      });

      if (signal?.aborted) break;
      await new Promise<void>(resolve => {
        const timer = setTimeout(finish, backoff);
        function finish() {
          clearTimeout(timer);
          signal?.removeEventListener('abort', finish);
          resolve();
        }
        signal?.addEventListener('abort', finish, { once: true });
        if (signal?.aborted) finish();
      });
      backoff = Math.min(backoff * 2, 60_000);
    }
  } finally { clearInterval(watch); }
}
