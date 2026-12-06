// `colophon inbox --watch` against the real relay with the smallest call allowance a home gives a member (64 signed
// calls in the two hours it keeps them). An idle watch spends none of them, a message still arrives at once, and a
// used-up allowance is waited out instead of ending the watch.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/cli/index.js';
import { webSocketFactory, type SocketFactory } from '../src/hosts/index.js';
import { FetchHomeTransport, type HomeTransport } from '../src/session/index.js';
import { BunRelayHost } from '../test05/relay-bun.ts';

const host = new BunRelayHost();
beforeAll(() => { BunRelayHost.module(); });
afterAll(() => host.stopAll());

const until = async (what: string, met: () => boolean, ms = 20_000): Promise<void> => {
  const end = performance.now() + ms;
  while (!met()) {
    if (performance.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
};

test('CLI: an idle inbox watch spends no signed calls, and waits when the call allowance is used up', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'colophon-js-watch-'));
  const owner = join(directory, 'owner');
  const agent = join(directory, 'agent');
  const port = await host.freePort();
  const origin = 'https://watch-home.test';
  const prefix = origin + '/v1/libraries/';
  const home = prefix + 'project1';
  const local = new URL(host.local(port)).origin;
  const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
  // Signed calls the home took, per state directory: each one is a row of the member's allowance.
  const taken = new Map<string, number>();
  const transport = (dir: string): HomeTransport => ({
    send: async (request, signal) => {
      await host.touchClock(port);
      const answer = await inner.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
      if (request.headers.some(h => h.name.toLowerCase() === 'authorization') && answer.status !== 429) taken.set(dir, (taken.get(dir) ?? 0) + 1);
      return answer;
    },
  });
  const socket: SocketFactory = (url, handlers) => webSocketFactory(undefined, true)(url.replace('wss://' + new URL(origin).host, local.replace(/^http/, 'ws')), handlers);
  const invoke = async (dir: string, ...args: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await run(['--json', '--dir', dir, ...args], { out: line => out.push(line), err: line => err.push(line), transport: transport(dir) });
    return { code, out, err };
  };
  const success = async <T>(dir: string, ...args: string[]): Promise<T> => {
    const result = await invoke(dir, ...args);
    if (result.code !== 0) throw new Error(args.slice(0, 2).join(' ') + ' failed: ' + result.err.join(' '));
    return JSON.parse(result.out[0]!) as T;
  };
  const clock = setInterval(() => { void host.touchClock(port); }, 250);
  const stop = new AbortController();
  let watching: Promise<number> | undefined;

  try {
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', signing.privateKey);
    // 256 rows shared by the account's principals: each gets the smallest share, 64.
    await host.start({ port, account: 'ab'.repeat(32), base: prefix + 'home', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' }, limits: { replayRows: 256 } } });
    const created = await success<{ account: string }>(owner, 'create', '--home', home, '--namespaces', 'notes');
    const asked = await success<{ request: string }>(agent, 'request', '--account', created.account, '--home', home, '--role', 'agent', '--label', 'Agent', '--write', 'notes');
    await success(owner, 'approve', asked.request);

    // The agent spends most of its allowance. A watch that polled every two seconds, two signed calls a time, ended
    // with `refused:window` about ten seconds from here.
    while ((taken.get(agent) ?? 0) < 50) await success(agent, 'inbox');

    const out: string[] = [];
    const err: string[] = [];
    let ended = false;
    watching = run(['--json', '--dir', agent, 'inbox', '--watch'], { out: line => out.push(line), err: line => err.push(line), transport: transport(agent), signal: stop.signal, watch: { socket } });
    void watching.then(() => { ended = true; });
    // The stream is up: its ticket was one signed call, and the exchange that follows it another two.
    await until('the watch to settle', () => out.length >= 1 && (taken.get(agent) ?? 0) >= 54, 15_000);
    await new Promise(resolve => setTimeout(resolve, 1_000));
    const settled = taken.get(agent)!;
    expect(settled).toBeLessThan(64);

    // Idle for longer than the polling watch lasted: nothing is spent, and the watch is still there.
    await new Promise(resolve => setTimeout(resolve, 12_000));
    expect(taken.get(agent)).toBe(settled);
    expect(ended).toBe(false);
    expect(err).toEqual([]);

    // A message from the owner arrives without a poll.
    const before = out.length;
    await success(owner, 'say', 'first');
    await until('the first message', () => out.slice(before).some(line => line.includes('first')), 5_000);

    // More messages use up what is left of the allowance. The watch says until when it waits, once, and goes on.
    for (let i = 0; i < 12 && err.length === 0; i++) {
      const shown = out.length;
      await success(owner, 'say', `more ${i}`);
      await until('a message or a refusal', () => out.length > shown || err.length > 0, 5_000);
    }
    expect(err.length).toBe(1);
    const waitingLine = JSON.parse(err[0]!) as { ok: boolean; waiting: boolean; code: string; message: string; retryAt: string };
    expect(waitingLine).toMatchObject({ ok: false, waiting: true, code: 'refused:window' });
    expect(waitingLine.message).toContain('call allowance for this member is used up');
    expect(Date.parse(waitingLine.retryAt)).toBeGreaterThan(Date.now() + 3_600_000);
    await success(owner, 'say', 'while waiting');
    await new Promise(resolve => setTimeout(resolve, 2_000));
    expect(ended).toBe(false);
    expect(err.length).toBe(1);

    // A single command with the same member says what happened and when to retry.
    const refused = await invoke(agent, 'inbox');
    expect(refused.code).toBe(1);
    const said = JSON.parse(refused.err[0]!) as { code: string; message: string; retryAt: string };
    expect(said.code).toBe('refused:window');
    expect(said.message).toContain('call allowance for this member is used up');
    expect(said.message).toContain(said.retryAt);

    stop.abort();
    expect(await watching).toBe(0);
  } finally {
    stop.abort();
    await watching?.catch(() => {});
    clearInterval(clock);
    rmSync(directory, { recursive: true, force: true });
  }
}, 120_000);
