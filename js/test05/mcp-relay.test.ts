import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/cli/index.js';
import { createMcpHandler, mcpNamespaces } from '../src/cli/mcp.js';
import { startMcpControl } from '../src/cli/mcp-control.js';
import { serveMcpRelay } from '../src/cli/mcp-relay.js';
import { load, open } from '../src/cli/state.js';
import { FetchHomeTransport, type HomeTransport } from '../src/session/index.js';
import { SecretDirectory } from '../src/session/node.js';
import { BunRelayHost } from './relay-bun.ts';

const host = new BunRelayHost();
beforeAll(() => { BunRelayHost.module(); });
afterAll(() => host.stopAll());

interface Socket { send(text: string): void }
interface Server {
  port: number;
  upgrade(request: Request, options: { data: undefined }): boolean;
  stop(force: boolean): Promise<void>;
}
const serve = Bun.serve as unknown as (options: {
  hostname: string;
  port: number;
  fetch(request: Request, server: Server): Response | undefined;
  websocket: { message(socket: Socket, text: string): void };
}) => Server;

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const digest = (text: string) => crypto.subtle.digest('SHA-256', encoder.encode(text));
const hex = (bytes: ArrayBuffer) => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
const encode = (text: string) => btoa(Array.from(encoder.encode(text), byte => String.fromCharCode(byte)).join(''));
const base64url = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const fromBase64 = (text: string) => Uint8Array.from(atob(text), byte => byte.charCodeAt(0));
const fromBase64url = (text: string) => fromBase64(text.replaceAll('-', '+').replaceAll('_', '/'));

interface RelayReply { status: number; contentType: string; body: string }

// Mirror the Worker's WebCrypto path independently of the device's node:crypto opener.
async function sealRequest(deviceKey: string, inner: object) {
  const devicePublic = fromBase64url(deviceKey);
  const ephemeral = await crypto.subtle.generateKey('X25519', true, ['deriveBits']) as CryptoKeyPair;
  const epk = await crypto.subtle.exportKey('raw', ephemeral.publicKey);
  const device = await crypto.subtle.importKey('raw', devicePublic, 'X25519', false, []);
  const agreement = { name: 'X25519', public: device };
  const shared = await crypto.subtle.deriveBits(agreement, ephemeral.privateKey, 256);
  const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  const salt = new Uint8Array(64);
  salt.set(new Uint8Array(epk));
  salt.set(devicePublic, 32);
  const material = await crypto.subtle.deriveBits({
    name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('marginalia-sealed-v1'),
  }, hkdf, 512);
  const requestKey = await crypto.subtle.importKey('raw', material.slice(0, 32), 'AES-GCM', false, ['encrypt']);
  const replyKey = await crypto.subtle.importKey('raw', material.slice(32), 'AES-GCM', false, ['decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode('marginalia-sealed-v1 request') },
    requestKey, encoder.encode(JSON.stringify(inner)));
  return {
    envelope: { v: 1, epk: base64url(epk), iv: base64url(iv.buffer), ct: base64url(ct) },
    async openReply(reply: RelayReply) {
      expect(reply.status).toBe(200);
      const outer = JSON.parse(decoder.decode(fromBase64(reply.body)));
      expect(outer.v).toBe(1);
      expect(fromBase64url(outer.iv).length).toBe(12);
      const plain = await crypto.subtle.decrypt({
        name: 'AES-GCM', iv: fromBase64url(outer.iv), additionalData: encoder.encode('marginalia-sealed-v1 reply'),
      }, replyKey, fromBase64url(outer.ct));
      const result = JSON.parse(decoder.decode(plain)) as RelayReply;
      expect(result.contentType).toBe('application/json');
      return { status: result.status, body: result.body ? JSON.parse(decoder.decode(fromBase64(result.body))) : undefined };
    },
  };
}

function waitFor<T>(next: () => T | undefined): Promise<T> {
  return (async () => {
    for (let i = 0; i < 1000; i++) {
      const value = next();
      if (value !== undefined) return value;
      await Bun.sleep(10);
    }
    throw new Error('Timed out waiting for the fake relay.');
  })();
}

test('a Ligature device opens sealed OAuth and MCP calls, requires consent and rejects replay', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'colophon-js-mcp-relay-'));
  const owner = join(directory, 'owner');
  const reader = join(directory, 'reader');
  const source = join(directory, 'books.json');
  const abort = new AbortController();
  let relay: Server | undefined;
  let device: Promise<void> | undefined;
  let handler: Awaited<ReturnType<typeof createMcpHandler>> | undefined;
  let control: ReturnType<typeof startMcpControl> | undefined;
  let session: Awaited<ReturnType<typeof open>>['session'] | undefined;
  try {
    const port = await host.freePort();
    const origin = 'https://mcp-relay-home.test';
    const prefix = origin + '/v1/libraries/';
    const home = prefix + 'library1';
    const local = new URL(host.local(port)).origin;
    const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
    const transport: HomeTransport = {
      send: async (request, signal) => {
        expect(new URL(request.url).origin).toBe(origin);
        await host.touchClock(port);
        return inner.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
      },
    };
    const success = async <T>(dir: string, ...args: string[]): Promise<T> => {
      const out: string[] = [];
      const err: string[] = [];
      const code = await run(['--json', '--dir', dir, ...args], { out: line => out.push(line), err: line => err.push(line), transport });
      if (code !== 0) throw new Error(args[0] + ' failed: ' + err.join(' '));
      expect(out.length).toBe(1);
      return JSON.parse(out[0]!) as T;
    };

    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', signing.privateKey);
    await host.start({ port, account: 'ab'.repeat(32), base: prefix + 'home', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' } } });
    const { account } = await success<{ account: string }>(owner, 'create', '--home', home, '--namespaces', 'reading.books');
    writeFileSync(source, JSON.stringify({ items: [{ id: 1, title: 'The Dispossessed', author: 'Ursula K. Le Guin', status: 'Finished' }], notes: [] }));
    expect(await success(owner, 'import', 'books', source)).toMatchObject({ booksAdded: 1 });
    const { request } = await success<{ request: string }>(
      reader, 'request', '--account', account, '--home', home, '--role', 'agent', '--label', 'Library reader', '--read', 'reading.books');
    await success(owner, 'approve', request, '--read', 'reading.books');

    const state = new SecretDirectory(reader);
    const config = load(state)!;
    ({ session } = await open(state, config, { transport, readOnly: true }));
    await session.restore();
    handler = await createMcpHandler(session, config, mcpNamespaces(), { relay: true });

    let secret: string | undefined;
    let socket: Socket | undefined;
    let publicKey: string | undefined;
    let pong = false;
    let liveCode: string | undefined;
    let issued = 0;
    const replies = new Map<number, RelayReply>();
    let sequence = 0;
    let tunnel: string | undefined;
    const logs: string[] = [];
    relay = serve({
      hostname: '127.0.0.1', port: 0,
      fetch(request, server) {
        const identity = JSON.parse(readFileSync(join(reader, 'mcp-relay.json'), 'utf8')) as { secret: string; device: string };
        if (request.headers.get('authorization') !== 'Bearer ' + identity.secret) return new Response(null, { status: 401 });
        expect(request.headers.get('x-marginalia-device')).toBe(identity.device);
        expect(['macOS', 'server']).toContain(request.headers.get('x-marginalia-platform'));
        expect(new URL(request.url).pathname).toBe(`/v1/tunnels/${tunnel}/connect`);
        secret = identity.secret;
        if (server.upgrade(request, { data: undefined })) return;
        return new Response(null, { status: 426 });
      },
      websocket: {
        message(connection, text) {
          const message = JSON.parse(text);
          if (message.type === 'ready') {
            socket = connection;
            publicKey = message.key;
            connection.send('{"type":"ping"}');
          } else if (message.type === 'pairing-code') {
            liveCode = ++issued === 1 ? 'K7Q-2MF' : '8PQ-3NT';
            connection.send(JSON.stringify({ type: 'pairing-code', code: liveCode }));
          } else if (message.type === 'pong') {
            pong = true;
          } else if (typeof message.id === 'number') {
            replies.set(message.id, message);
          }
        },
      },
    });
    const noServer: string[] = [];
    expect(await run(['--dir', reader, 'mcp-code'], { err: line => noServer.push(line) })).toBe(1);
    expect(noServer[0]).toContain('notRunning');
    control = startMcpControl(state, 'relay', line => logs.push(line));
    device = serveMcpRelay(handler, state, `http://127.0.0.1:${relay.port}`, {
      out: value => { tunnel = value; }, err: line => logs.push(line), control, signal: abort.signal,
    });
    const connected = await waitFor(() => pong ? socket : undefined);
    expect(publicKey?.length).toBe(43);
    expect(tunnel).toBe(hex(await digest(secret!)).slice(0, 32));
    await waitFor(() => logs.find(line => line.includes('K7Q-2MF')));
    expect(await success(reader, 'mcp-code')).toEqual({ code: '8PQ-3NT' });
    expect(liveCode).toBe('8PQ-3NT');
    expect(issued).toBe(2);

    async function sendEnvelope(method: string, path: string, headers: object, body = '') {
      const id = ++sequence;
      connected.send(JSON.stringify({ id, method, path, headers, body: encode(body) }));
      const reply = await waitFor(() => replies.get(id));
      replies.delete(id);
      expect(reply.contentType).toBe('application/json');
      return reply;
    }

    const sendSealed = (envelope: object) => sendEnvelope('POST', '/sealed', {}, JSON.stringify(envelope));
    const seal = (method: string, path: string, headers: object, body = '', options: { ts?: number; queued?: boolean } = {}) =>
      sealRequest(publicKey!, { method, path, headers, body: encode(body), ts: Date.now() / 1000, queued: false, ...options });
    async function send(method: string, path: string, headers: object, body = '') {
      const { envelope, openReply } = await seal(method, path, headers, body);
      return openReply(await sendSealed(envelope));
    }

    const path = '/api/v1/pairings';
    const body = JSON.stringify({ name: 'ChatGPT', client: 'Chat app through Marginalia Relay. The relay can read what this app sends and receives.',
      scopes: ['library.read', 'library.text', 'library.add', 'insights.write', 'suggestions.write'] });
    expect((await send('POST', path, {}, body)).status).toBe(403);
    const key = await crypto.subtle.importKey('raw', await digest(secret!), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const proof = base64url(await crypto.subtle.sign('HMAC', key, encoder.encode('marginalia-oauth-pairing-v1\n' + body)));
    const pairing = await seal('POST', path, { 'x-marginalia-chat-proof': proof }, body);
    const tampered = fromBase64url(pairing.envelope.ct);
    tampered[tampered.length - 1] = tampered.at(-1)! ^ 1;
    expect(await sendSealed({ ...pairing.envelope, ct: base64url(tampered.buffer) })).toMatchObject({ status: 400, body: '' });
    const mismatch: string[] = [];
    const waiting = run(['--dir', reader, 'mcp-approve', '--wait', '3', '--code', 'wrong'],
      { err: line => mismatch.push(line) });
    const opened = await pairing.openReply(await sendSealed(pairing.envelope));
    expect(opened).toMatchObject({ status: 200, body: { state: 'pending', scopes: ['library.read'] } });
    expect(await sendSealed(pairing.envelope)).toMatchObject({ status: 400, body: '' });
    const { id, code, secret: pairingSecret } = opened.body;
    const poll = () => send('GET', path + '/' + id, { 'x-pairing-secret': pairingSecret });
    expect(logs.find(line => line.includes('pairing requested'))).toContain(code);
    expect(await poll()).toMatchObject({ status: 200, body: { state: 'pending' } });
    const directPoll = await sendEnvelope('GET', path + '/' + id, { 'x-pairing-secret': pairingSecret });
    expect(directPoll.status).toBe(200);
    expect(JSON.parse(decoder.decode(fromBase64(directPoll.body)))).toMatchObject({ state: 'pending' });
    expect(await success(reader, 'mcp-pairings')).toMatchObject([{ id, code, state: 'pending' }]);
    expect(await waiting).toBe(1);
    expect(mismatch[0]).toContain('ChatGPT');
    expect(mismatch[0]).toContain(code);
    expect(mismatch.at(-1)).toContain('codeMismatch');
    expect(await poll()).toMatchObject({ status: 200, body: { state: 'pending' } });
    expect(await success(reader, 'mcp-approve', '--wait', '1', '--code', code)).toMatchObject({ id, state: 'approved' });
    const approved = await poll();
    expect(approved).toMatchObject({ status: 200, body: { state: 'approved', scopes: ['library.read'] } });
    const { token } = approved.body;
    expect(token).toBeDefined();
    const stored = readFileSync(join(reader, 'mcp-pairings', `key-${id}`), 'utf8');
    expect(stored).toContain(hex(await digest(token)));
    expect(stored).not.toContain(token);
    expect(await poll()).toMatchObject({ status: 200, body: { state: 'collected' } });
    expect(await success(reader, 'mcp-pairings')).toMatchObject([{ id, state: 'approved' }]);

    const rpc = (agentKey: string, method: string, params?: object) => send('POST', '/mcp', {
      authorization: 'Bearer ' + agentKey,
    }, JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }));
    const auth = { authorization: 'Bearer ' + token };
    const initialize = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } });
    expect(await send('POST', '/mcp', auth, initialize)).toMatchObject({ status: 200, body: { result: { serverInfo: { name: 'colophon' } } } });
    expect((await send('POST', '/mcp', auth, '{"jsonrpc":"2.0","method":"notifications/initialized"}')).status).toBe(202);
    const directMcp = await sendEnvelope('POST', '/mcp', auth, initialize);
    expect(directMcp.status).toBe(200);
    expect(JSON.parse(decoder.decode(fromBase64(directMcp.body)))).toMatchObject({ result: { serverInfo: { name: 'colophon' } } });
    const queued = await seal('POST', '/mcp', auth, initialize, { queued: true });
    expect((await queued.openReply(await sendSealed(queued.envelope))).status).toBe(405);
    for (const offset of [-360, 360]) {
      const stale = await seal('POST', '/mcp', auth, initialize, { ts: Date.now() / 1000 + offset });
      expect(await sendSealed(stale.envelope)).toMatchObject({ status: 400, body: '' });
    }
    const listed = await rpc(token, 'tools/list');
    expect(listed.status).toBe(200);
    expect(listed.body.result.tools.map((tool: { name: string }) => tool.name)).toEqual(['search_library', 'get_item']);
    expect(await rpc(token, 'tools/call', { name: 'search_library', arguments: { kind: 'book', query: 'le guin' } }))
      .toMatchObject({ status: 200, body: { result: { structuredContent: { books: [{ id: '1', title: 'The Dispossessed' }] } } } });
    expect((await rpc('mrg_' + '0'.repeat(64), 'tools/list')).status).toBe(401);
    expect(await success(reader, 'mcp-revoke', id)).toMatchObject({ id, state: 'revoked' });
    expect((await rpc(token, 'tools/list')).status).toBe(401);
    expect(await sendSealed({})).toMatchObject({ status: 400, body: '' });
  } finally {
    abort.abort();
    try { await device; } finally {
      await relay?.stop(true);
      handler?.close();
      control?.close();
      session?.shutdown();
      rmSync(directory, { recursive: true, force: true });
    }
  }
}, 180_000);
