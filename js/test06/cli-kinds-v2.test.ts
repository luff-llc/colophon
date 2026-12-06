// The v2 kind and member-link commands against two accounts served by a real local relay.
import { beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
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
  let advertise = true;
  const authorityUploads: { path: string; kinds: string[] }[] = [];
  const transport: HomeTransport = {
    send: async (request, signal) => {
      await relay.touchClock(port);
      if (request.method === 'POST' && /\/authority(?:\/v2)?$/.test(request.url)) {
        const { entries } = JSON.parse(new TextDecoder().decode(request.body)) as { entries: { body: string }[] };
        authorityUploads.push({
          path: new URL(request.url).pathname,
          kinds: entries.map(entry => JSON.parse(atob(entry.body)).kind as string),
        });
      }
      const answer = await fetcher.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
      if (!advertise) answer.headers = answer.headers.filter(header => header.name.toLowerCase() !== 'colophon-authority');
      return answer;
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
    const next = join(root, 'next.json');
    writeFileSync(next, JSON.stringify({ ...document, version: 3, maxBytes: 200,
      rules: { ...document.rules, transitions: { status: { '': ['open'], open: ['done', 'doing'] } } } }));
    const proof = await ok<{ proof: string }>(person, 'members', 'link', admitted.member, '--project', account);
    const plainKinds = join(root, 'plain.json');
    const { rules: _rules, ...plain } = document;
    writeFileSync(plainKinds, JSON.stringify([{ ...plain, version: 1 }]));
    const plainUpdate = join(root, 'plain-update.json');
    writeFileSync(plainUpdate, JSON.stringify({ ...plain, maxBytes: 200 }));
    advertise = false;
    // Plain v1 namespace declarations still work with no advertisement.
    await ok(project, 'namespace', 'add', 'plain', '--kinds', plainKinds);
    const authorityDir = join(project, 'records', 'authority');
    const held = readdirSync(authorityDir).sort();
    const uploadsBefore = authorityUploads.length;
    for (const [feature, args] of [
      ['kind rules', ['namespace', 'add', 'work', '--kinds', kinds]],
      ['sealed namespace.add', ['namespaces', 'add', 'sealed', '--kinds', plainKinds, '--members', `${admitted.member}=write`]],
      ['kind.update', ['kinds', 'update', 'plain', plainUpdate]],
      ['member.link', ['members', 'link', admitted.member, '--proof', proof.proof]],
    ] as const) {
      const rejected = await invoke(project, ...args);
      expect(rejected.code).toBe(1);
      const failure = JSON.parse(rejected.errors[0]!);
      expect(failure.code).toBe('unsupportedHomeAuthority');
      expect(failure.message).toContain(`Home ${prefix}project1 does not advertise support for ${feature}`);
      expect(readdirSync(authorityDir).sort()).toEqual(held);
      expect(authorityUploads.length).toBe(uploadsBefore);
    }
    advertise = true;
    await ok(project, 'namespaces', 'add', 'sealed', '--kinds', plainKinds, '--members', `${admitted.member}=write`);
    const before = await ok<{ member: string }>(project, 'status');
    const after = await ok<{ member: string }>(project, 'namespaces', 'add', 'work', '--kinds', kinds, '--members', `${admitted.member}=write`);
    expect(after.member).toBe(before.member);
    await ok(member, 'write', 'work', 'task', '{"id":"x","status":"open"}');
    const refused = await invoke(member, 'write', 'work', 'task', '{"id":"x","status":"done"}');
    expect(refused.code).toBe(1);
    const failure = JSON.parse(refused.errors[0]!);
    expect(failure.code).toBe('malformed');
    expect(failure.message).toContain('requiredWhen');

    await ok(project, 'kinds', 'update', 'work', next);
    await ok(member, 'write', 'work', 'task', '{"id":"x","status":"doing"}');
    const read = await ok<{ value: { status: string }; updated: { author: string } }>(
      project, 'read', 'work', 'get', '{"kind":"task","id":"x"}');
    expect(read).toMatchObject({ value: { status: 'doing' }, updated: { author: admitted.member } });

    await ok(project, 'members', 'link', admitted.member, '--proof', proof.proof);
    for (const kind of ['namespace.add.v2', 'kind.update', 'member.link']) {
      expect(new Set(authorityUploads.filter(upload => upload.kinds.includes(kind)).map(upload => upload.path)))
        .toEqual(new Set(['/v1/libraries/project1/authority/v2']));
    }
    const listed = await ok<{ member: string; linkedPerson?: { account: string } }[]>(member, 'members', 'list');
    expect(listed.find(entry => entry.member === admitted.member)?.linkedPerson?.account).toBe(personal.account);
  } finally {
    await relay.stopAll();
    rmSync(root, { recursive: true, force: true });
  }
}, 60_000);
