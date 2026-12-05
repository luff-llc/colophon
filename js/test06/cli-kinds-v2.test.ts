// The v2 kind and member-link commands against two accounts served by a real local relay.
import { beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/cli/index.js';
import { FetchHomeTransport, type HomeTransport } from '../src/session/index.js';
import { BunRelayHost } from '../test05/relay-bun.js';

beforeAll(() => { BunRelayHost.module(); });

test('CLI: v2 rules, additive updates, existing-member grants and a verified person', async () => {
  const relay = new BunRelayHost();
  const root = mkdtempSync(join(tmpdir(), 'colophon-js-kinds-v2-'));
  const project = join(root, 'project');
  const person = join(root, 'person');
  const member = join(root, 'member');
  const port = await relay.freePort();
  const origin = 'https://kinds-v2.test';
  const prefix = origin + '/v1/libraries/';
  const local = new URL(relay.local(port)).origin;
  const fetcher = new FetchHomeTransport({ allowingLoopbackHttp: true });
  const transport: HomeTransport = {
    send: async (request, signal) => {
      await relay.touchClock(port);
      return fetcher.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
    },
  };
  const invoke = async (directory: string, ...args: string[]) => {
    const output: string[] = [];
    const errors: string[] = [];
    const code = await run(['--json', '--dir', directory, ...args], { transport, out: line => output.push(line), err: line => errors.push(line) });
    return { code, output, errors };
  };
  const ok = async <T>(directory: string, ...args: string[]): Promise<T> => {
    const result = await invoke(directory, ...args);
    if (result.code) throw new Error(`${args[0]}: ${result.errors.join(' ')}`);
    return JSON.parse(result.output[0]!) as T;
  };
  try {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', pair.privateKey);
    await relay.start({ port, account: 'ac'.repeat(32), base: prefix + 'root', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' } } });
    const { account } = await ok<{ account: string }>(project, 'create', '--home', prefix + 'project1');
    const personal = await ok<{ account: string }>(person, 'create', '--home', prefix + 'person01', '--history', 'public');
    const request = await ok<{ request: string }>(member, 'request', '--account', account, '--home', prefix + 'project1',
      '--role', 'agent', '--label', 'Existing writer', '--write', 'notes');
    const admitted = await ok<{ member: string }>(project, 'approve', request.request);
    await ok(member, 'status');

    const document = {
      name: 'task', version: 2, merge: 'fields', maxBytes: 120, required: ['status'],
      fields: { status: { type: 'string' }, summary: { type: 'string' } },
      rules: { transitions: { status: { '': ['open'], open: ['done'] } }, requiredWhen: { 'status=done': ['summary'] } },
    };
    const kinds = join(root, 'kinds.json');
    writeFileSync(kinds, JSON.stringify([document]));
    const before = await ok<{ member: string }>(project, 'status');
    const after = await ok<{ member: string }>(project, 'namespaces', 'add', 'work', '--kinds', kinds, '--members', `${admitted.member}=write`);
    expect(after.member).toBe(before.member);
    await ok(member, 'write', 'work', 'task', '{"id":"x","status":"open"}');
    const refused = await invoke(member, 'write', 'work', 'task', '{"id":"x","status":"done"}');
    expect(refused.code).toBe(1);
    const failure = JSON.parse(refused.errors[0]!);
    expect(failure.code).toBe('malformed');
    expect(failure.message).toContain('requiredWhen');

    const next = join(root, 'next.json');
    writeFileSync(next, JSON.stringify({ ...document, version: 3, maxBytes: 200,
      rules: { ...document.rules, transitions: { status: { '': ['open'], open: ['done', 'doing'] } } } }));
    await ok(project, 'kinds', 'update', 'work', next);
    await ok(member, 'write', 'work', 'task', '{"id":"x","status":"doing"}');
    const read = await ok<{ value: { status: string }; updated: { author: string } }>(
      project, 'read', 'work', 'get', '{"kind":"task","id":"x"}');
    expect(read).toMatchObject({ value: { status: 'doing' }, updated: { author: admitted.member } });

    const proof = await ok<{ proof: string }>(person, 'members', 'link', admitted.member, '--project', account);
    await ok(project, 'members', 'link', admitted.member, '--proof', proof.proof);
    const listed = await ok<{ member: string; linkedPerson?: { account: string } }[]>(member, 'members', 'list');
    expect(listed.find(entry => entry.member === admitted.member)?.linkedPerson?.account).toBe(personal.account);
  } finally {
    await relay.stopAll();
    rmSync(root, { recursive: true, force: true });
  }
}, 60_000);
