// The 0.6 kinds journey through the `colophon` CLI against the real relay: an account that exists gains a namespace
// declared with kind documents, a second member is granted it, both write the same board item, and both read one
// merged record, again after each directory is reopened.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/cli/index.js';
import { FetchHomeTransport, type HomeTransport } from '../src/session/index.js';
import { BunRelayHost } from '../test05/relay-bun.ts';

const host = new BunRelayHost();
beforeAll(() => { BunRelayHost.module(); });
afterAll(() => host.stopAll());

const kindsFile = (name: string) => join(import.meta.dir, '..', '..', 'docs', 'domains', `${name}.kinds.json`);

test('CLI: a namespace added with kinds is granted to a second member, and both read one merged item after reopening', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'colophon-js-kinds-'));
  const owner = join(directory, 'owner');
  const agent = join(directory, 'agent');
  const early = join(directory, 'early');
  const port = await host.freePort();
  const origin = 'https://kinds-home.test';
  const prefix = origin + '/v1/libraries/';
  const home = prefix + 'project1';
  const local = new URL(host.local(port)).origin;
  const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
  const transport: HomeTransport = {
    send: async (request, signal) => {
      await host.touchClock(port);
      return inner.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
    },
  };
  // Every call is a fresh `run`: a new session over the directory, so each read below is a read after reopening.
  const invoke = async (dir: string, ...args: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await run(['--json', '--dir', dir, ...args], { out: line => out.push(line), err: line => err.push(line), transport });
    return { code, out, err };
  };
  const success = async <T>(dir: string, ...args: string[]): Promise<T> => {
    const result = await invoke(dir, ...args);
    if (result.code !== 0) throw new Error(args.slice(0, 2).join(' ') + ' failed: ' + result.err.join(' '));
    return JSON.parse(result.out[0]!) as T;
  };
  const refused = async (dir: string, code: string, ...args: string[]) => {
    const result = await invoke(dir, ...args);
    expect(result.code).toBe(1);
    expect(JSON.parse(result.err[0]!)).toMatchObject({ ok: false, code });
  };
  type Item = { id: string; kind: string; value: Record<string, unknown>; updated: { author: string } };
  type View = { value: { admitted: unknown[]; state: { records: { item: Item[]; message: Item[] }; invalid: number } } };

  try {
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', signing.privateKey);
    await host.start({ port, account: 'ab'.repeat(32), base: prefix + 'home', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' } } });
    const created = await success<{ account: string }>(owner, 'create', '--home', home, '--namespaces', 'notes');
    const request = (dir: string, label: string, ...access: string[]) => success<{ request: string }>(
      dir, 'request', '--account', created.account, '--home', home, '--role', 'agent', '--label', label, ...access);

    // A member admitted before the namespace exists.
    const before = await request(early, 'Early', '--write', 'notes');
    const earlyMember = await success<{ member: string }>(owner, 'approve', before.request);

    // The owner declares `board` from its kind file. The directory's own member moves to a fresh key with the grant.
    const firstOwner = (await success<{ member: string }>(owner, 'status')).member;
    const added = await success<{ namespace: string; kinds: string[]; member: string }>(owner, 'namespace', 'add', 'board', '--kinds', kindsFile('board'));
    expect(added).toMatchObject({ namespace: 'board', kinds: ['item', 'message'] });
    expect(added.member).not.toBe(firstOwner);
    const listed = await success<{ namespace: string; epoch: number; kinds: { name: string; merge: string }[] }[]>(owner, 'namespaces');
    expect(listed.map(entry => entry.namespace)).toEqual(['board', 'notes']);
    expect(listed[0]!.kinds).toEqual([{ name: 'item', version: 1, merge: 'fields' }, { name: 'message', version: 1, merge: 'append' }] as never);
    // Declaring it again with the same file changes nothing; with other kinds it is refused.
    await success(owner, 'namespace', 'add', 'board', '--kinds', kindsFile('board'));
    await refused(owner, 'refused:conflict', 'namespace', 'add', 'board', '--kinds', kindsFile('typeset'));
    const members = await success<{ member: string; revoked: boolean }[]>(owner, 'members');
    expect(members.find(m => m.member === firstOwner)?.revoked).toBe(true);

    // The earlier member's grant does not reach the new namespace.
    await refused(early, 'invalidCommand', 'write', 'board', 'message', '{"text":"no"}');
    expect(typeof earlyMember.member).toBe('string');

    // A second member asks for the new namespace and is granted it.
    const asked = await request(agent, 'Agent', '--write', 'board');
    const granted = await success<{ member: string; grant: { records: unknown[] } }>(owner, 'approve', asked.request);
    expect(granted.grant.records).toEqual([{ namespace: 'board', access: 'write' }]);

    // Each writes fields of the same item; the kind document refuses what it does not describe.
    await success(owner, 'write', 'board', 'item', '{"id":"ship-06","title":"Ship 0.6","state":"open"}');
    await success(agent, 'read', 'board');
    await success(agent, 'write', 'board', 'item', '{"id":"ship-06","state":"doing","owner":"Agent"}');
    await success(agent, 'write', 'board', 'message', '{"to":"Owner","text":"Picked it up"}');
    await refused(agent, 'malformed', 'write', 'board', 'item', '{"id":"ship-06","title":7}');
    await refused(agent, 'malformed', 'write', 'board', 'item', '{"id":"ship-06","script":"run()"}');
    await refused(agent, 'malformed', 'write', 'board', 'ghost', '{"id":"x"}');

    // Both read the same merged item and the message, and again from fresh sessions.
    for (let pass = 0; pass < 2; pass++) {
      const [fromOwner, fromAgent] = [await success<View>(owner, 'read', 'board'), await success<View>(agent, 'read', 'board')];
      expect(fromAgent.value.state).toEqual(fromOwner.value.state);
      expect(fromOwner.value.state.invalid).toBe(0);
      expect(fromOwner.value.state.records.item.length).toBe(1);
      expect(fromOwner.value.state.records.item[0]).toMatchObject({ id: 'ship-06', kind: 'item',
        value: { title: 'Ship 0.6', state: 'doing', owner: 'Agent' }, updated: { author: granted.member } });
      expect(fromOwner.value.state.records.message[0]!.value).toEqual({ to: 'Owner', text: 'Picked it up' });
      // A named query prints its answer without the view's envelope.
      const one = await success<Item>(owner, 'read', 'board', 'get', '{"kind":"item","id":"ship-06"}');
      expect(one.value.title).toBe('Ship 0.6');
      const page = await success<{ items: Item[]; nextCursor: string | null }>(agent, 'read', 'board', 'list', '{"kind":"message","limit":1}');
      expect(page).toMatchObject({ items: [{ kind: 'message' }], nextCursor: null });
    }
  } finally { rmSync(directory, { recursive: true, force: true }); }
}, 240_000);
