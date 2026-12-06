import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/cli/index.js';
import { FetchHomeTransport, type HomeTransport } from '../src/session/index.js';
import { BunRelayHost } from './relay-bun.ts';

const host = new BunRelayHost();
beforeAll(() => { BunRelayHost.module(); });
afterAll(() => host.stopAll());

test('CLI members join a real home, exchange notes within their grants and lose access when revoked', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'colophon-js-cli-'));
  const owner = join(directory, 'owner');
  const reader = join(directory, 'reader');
  const writer = join(directory, 'writer');
  const port = await host.freePort();
  const origin = 'https://cli-home.test';
  const prefix = origin + '/v1/libraries/';
  const home = prefix + 'project1';
  const local = new URL(host.local(port)).origin;
  const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
  const transport: HomeTransport = {
    send: async (request, signal) => {
      expect(new URL(request.url).origin).toBe(origin);
      await host.touchClock(port);
      return inner.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
    },
  };
  const invoke = async (dir: string, ...args: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await run(['--json', '--dir', dir, ...args], { out: line => out.push(line), err: line => err.push(line), transport });
    return { code, out, err };
  };
  const success = async <T>(dir: string, ...args: string[]): Promise<T> => {
    const result = await invoke(dir, ...args);
    if (result.code !== 0) throw new Error(args[0] + ' failed: ' + result.err.join(' '));
    expect(result.out.length).toBe(1);
    return JSON.parse(result.out[0]!) as T;
  };
  const refused = async (dir: string, code: string, ...args: string[]) => {
    const result = await invoke(dir, ...args);
    expect(result.code).toBe(1);
    expect(result.out).toEqual([]);
    expect(JSON.parse(result.err[0]!)).toMatchObject({ ok: false, code });
  };

  try {
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', signing.privateKey);
    // BunRelayHost starts with a slot called home. The CLI provisions its own slot through the real door.
    await host.start({ port, account: 'ab'.repeat(32), base: prefix + 'home', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' } } });
    const created = await success<{ account: string; home: string }>(owner, 'create', '--home', home, '--namespaces', 'notes,reading.books,reading.saved');
    expect(created.home).toBe(home);

    const upload = await fetch(local + home.slice(origin.length) + '/records/blobs/' + '0'.repeat(64), {
      method: 'PUT', body: new Uint8Array(4 * 1024 * 1024), signal: AbortSignal.timeout(5000),
    });
    expect(upload.status).toBe(401);
    expect(upload.headers.get('connection')).toBe('close');
    const refusal = await upload.json() as { error: string };
    expect(refusal.error).toContain('Colophon call');

    const request = (dir: string, label: string, ...access: string[]) => success<{ request: string }>(
      dir, 'request', '--account', created.account, '--home', home, '--role', 'agent', '--label', label, ...access);
    const first = await request(reader, 'Reader', '--read', 'notes,reading.saved');
    expect(/^[a-zA-Z0-9_-]+$/.test(first.request)).toBe(true);
    await refused(reader, 'waitingForApproval', 'read', 'notes');
    await refused(owner, 'invalidArguments', 'approve', first.request, '--read', 'notes', '--read', 'reading.books');
    await refused(owner, 'invalidArguments', 'approve', first.request, '--writ', 'notes');
    const approved = await success<{ member: string; grant: { records: unknown[] } }>(
      owner, 'approve', first.request, '--write', 'notes,reading.books,reading.saved');
    expect(approved.grant.records).toEqual([{ namespace: 'notes', access: 'read' }, { namespace: 'reading.saved', access: 'read' }]);

    const empty = await success<{ value: { admitted: unknown[] } }>(reader, 'read', 'notes');
    expect(empty.value.admitted).toEqual([]);
    await refused(reader, 'denied:notGranted', 'write', 'notes', 'note.put', '{"id":"no","text":"no"}');
    await success(owner, 'say', 'Hello from the owner', '--to', 'Reader');
    const received = await success<{ cursor: string; messages: { text: string; to: string }[] }>(reader, 'inbox');
    expect(received.messages).toMatchObject([{ text: 'Hello from the owner', to: approved.member }]);
    expect(await success(reader, 'inbox', '--since', received.cursor)).toMatchObject({ messages: [] });

    const collector = { type: 'quote', body: 'A synthetic quote.', sourceText: 'Notebook 1' };
    const assessment = { text: 'Revisit', score: 0, fields: { selected: false } };
    const link = { type: 'responds-to', note: 'A synthetic link note.' };
    const save = (kind: string, payload: object) => success(owner, 'write', 'reading.saved', kind, JSON.stringify(payload));
    await save('capture', { id: 'quote', title: 'Synthetic quote', toolspersonItem: collector });
    await save('capture', { id: 'article', url: 'https://example.org/article' });
    await save('editMetadata', { id: 'quote', tags: ['Fiction'], toolspersonAssessments: [assessment] });
    const source = { kind: 'item', item: 'quote' };
    const target = { kind: 'item', item: 'article' };
    await save('reviseConnection', { id: 'revision-1', connection: 'edge', parents: [], source, target,
      relation: 'related', reason: link.note, retracted: false, toolspersonLink: link });
    expect(await success(reader, 'read', 'reading.saved', 'item', '{"id":"quote"}')).toMatchObject({
      value: {
        item: { title: 'Synthetic quote', tags: ['Fiction'] }, selectedSource: null,
        extensions: { toolspersonItem: collector, toolspersonAssessments: [assessment] },
      },
    });
    expect(await success(reader, 'read', 'reading.saved', 'connections', '{"item":"article"}')).toMatchObject({
      value: { total: 1, rows: [{ id: 'edge', source, target }] },
    });
    expect(await success(reader, 'read', 'reading.saved', 'connection', '{"id":"edge"}')).toMatchObject({
      value: { current: { source, target, reason: link.note, extensions: { toolspersonLink: link } } },
    });

    const second = await request(writer, 'Writer', '--write', 'notes');
    const admitted = await success<{ member: string }>(owner, 'approve', second.request, '--expires', '7d');
    await success(writer, 'say', 'Hello from the writer', '--to', 'Owner');
    expect(await success(owner, 'inbox')).toMatchObject({ messages: [{ text: 'Hello from the owner' }, { text: 'Hello from the writer' }] });
    const [fromOwner, fromWriter] = await Promise.all([success(owner, 'read', 'notes'), success(writer, 'read', 'notes')]);
    expect(fromWriter).toEqual(fromOwner);

    await success(owner, 'revoke', admitted.member);
    await refused(writer, 'refused:revoked', 'read', 'notes');
  } finally { rmSync(directory, { recursive: true, force: true }); }
}, 180_000);
