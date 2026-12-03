import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run } from '../src/cli/index.js';
import { createMcpHandler, mcpNamespaces } from '../src/cli/mcp.js';
import { serveMcpHttp } from '../src/cli/mcp-io.js';
import { load, open } from '../src/cli/state.js';
import { FetchHomeTransport, HomeTransportError, type HomeTransport } from '../src/session/index.js';
import { SecretDirectory } from '../src/session/node.js';
import { BunRelayHost } from './relay-bun.ts';

const host = new BunRelayHost();
beforeAll(() => { BunRelayHost.module(); });
afterAll(() => host.stopAll());

test('a read-only MCP member reads imported books from a real home until revoked', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'colophon-js-mcp-'));
  const owner = join(directory, 'owner');
  const reader = join(directory, 'reader');
  const source = join(directory, 'books.json');
  const tokenFile = join(directory, 'token');
  const port = await host.freePort();
  const origin = 'https://mcp-home.test';
  const prefix = origin + '/v1/libraries/';
  const home = prefix + 'library1';
  const local = new URL(host.local(port)).origin;
  const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
  let homeCalls = 0;
  let homeMode: 'up' | 'down' | 'hang' = 'up';
  let onHang: (() => void) | undefined;
  const transport: HomeTransport = {
    send: async (request, signal) => {
      homeCalls++;
      if (homeMode === 'down') throw new HomeTransportError('offline', 'Home unreachable');
      if (homeMode === 'hang') {
        onHang?.();
        return new Promise(() => {});
      }
      expect(new URL(request.url).origin).toBe(origin);
      await host.touchClock(port);
      return inner.send({ ...request, url: local + request.url.slice(origin.length) }, signal);
    },
  };
  const success = async <T>(dir: string, ...args: string[]): Promise<T> => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await run(['--json', '--dir', dir, ...args], { out: line => out.push(line), err: line => err.push(line), transport });
    if (code !== 0) throw new Error(args[0] + ' failed: ' + err.join(' ') + out.join(' '));
    expect(out.length).toBe(1);
    return JSON.parse(out[0]!) as T;
  };

  try {
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', signing.privateKey);
    await host.start({ port, account: 'ab'.repeat(32), base: prefix + 'home', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' } } });
    const { account } = await success<{ account: string }>(owner, 'create', '--home', home, '--namespaces', 'notes,reading.books');

    writeFileSync(source, JSON.stringify({
      items: [
        { id: 1, title: 'The Dispossessed', author: 'Ursula K. Le Guin', status: 'Finished',
          started_date: '2025-01-02', finished_date: '2025-01-13', tags_json: '["fiction"]', notes: 'Reread later' },
        { id: 2, title: 'Kindred', author: 'Octavia E. Butler', status: 'Reading' },
        { id: 3, title: 'Parable of the Sower', author: 'Octavia E. Butler', status: 'Inbox' },
      ],
      notes: [
        { id: 10, reading_item_id: 1, content: 'A note about the ending', quote: 'A quotation', page: 33, created_at: '2025-01-13' },
        { id: 11, book_id: 2, body: 'A note about the beginning' },
      ],
    }));
    expect(await success(owner, 'import', 'books', source)).toMatchObject({
      booksAdded: 3, booksSkipped: 0, notesAdded: 2, notesSkipped: 0, droppedFields: [], refusals: [],
    });
    expect(await success(owner, 'import', 'books', source)).toMatchObject({
      booksAdded: 0, booksSkipped: 3, notesAdded: 0, notesSkipped: 2, droppedFields: [], refusals: [],
    });

    const { request } = await success<{ request: string }>(
      reader, 'request', '--account', account, '--home', home, '--role', 'agent', '--label', 'Library reader', '--read', 'reading.books');
    const { member } = await success<{ member: string }>(owner, 'approve', request, '--read', 'reading.books');
    const state = new SecretDirectory(reader);
    const config = load(state)!;
    const { session } = await open(state, config, { transport, readOnly: true });
    let handler: Awaited<ReturnType<typeof createMcpHandler>> | undefined;
    try {
      const beforeStartup = homeCalls;
      await session.restore();
      session.stopSync();
      // Advance the server's sync interval without changing the real home's clock.
      let now = 0;
      let expire!: () => void;
      handler = await createMcpHandler(session, config, mcpNamespaces('reading.books,notes'), {
        now: () => now, deadline: callback => { expire = callback; return () => {}; },
      });
      const warmCalls = homeCalls;
      expect(warmCalls).toBeGreaterThan(beforeStartup);
      const rpc = (method: string, params?: object) => JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
      expect(await handler.handleLine(rpc('initialize', { protocolVersion: '2025-03-26' }))).toMatchObject({
        result: { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'colophon' } },
      });
      const listed = await handler.handleLine(rpc('tools/list'));
      const tools = listed && 'result' in listed ? listed.result.tools as { name: string }[] : [];
      expect(tools.map(tool => tool.name)).toEqual(['library_overview', 'search_books', 'get_book', 'list_notes',
        'search_library', 'get_item']);
      expect(await handler.handleLine(rpc('tools/call', { name: 'search_library', arguments: { query: 'le guin' } })))
        .toMatchObject({ result: { structuredContent: { books: [{ id: '1', title: 'The Dispossessed' }] } } });
      now += 29_999;
      expect(await handler.handleLine(rpc('tools/call', { name: 'search_books', arguments: { query: 'LE GUIN', finished_year: 2025 } })))
        .toMatchObject({ result: { structuredContent: { books: [
          { id: '1', title: 'The Dispossessed', author: 'Ursula K. Le Guin', status: 'finished',
            started: '2025-01-02', finished: '2025-01-13', noteCount: 1 },
        ], nextCursor: null } } });
      expect(homeCalls).toBe(warmCalls);

      const token = crypto.randomUUID();
      writeFileSync(tokenFile, token + '\n', { mode: 0o600 });
      const http = await serveMcpHttp(handler, { port: 0, tokenFile, allowedOrigins: [] });
      try {
        const url = `http://127.0.0.1:${http.port}/mcp`;
        const body = rpc('tools/call', { name: 'get_book', arguments: { id: '1' } });
        const headers = { 'Content-Type': 'application/json' };
        expect((await fetch(url, { method: 'POST', headers, body })).status).toBe(401);
        now += 30_000;
        const response = await fetch(url, { method: 'POST', headers: { ...headers, Authorization: 'Bearer ' + token }, body });
        expect(response.status).toBe(200);
        expect(await response.json()).toMatchObject({ result: { structuredContent: {
          book: { id: '1', title: 'The Dispossessed', extensions: { source: { notes: 'Reread later' } } },
          notes: [{ id: '10', text: 'A note about the ending', quote: 'A quotation', location: '33', created: '2025-01-13' }],
        } } });
      } finally { http.close(); await http.closed; }

      const search = rpc('tools/call', { name: 'search_books' });
      homeMode = 'down';
      now += 30_000;
      const beforeOffline = homeCalls;
      const expectStale = (reply: Awaited<ReturnType<NonNullable<typeof handler>['handleLine']>>) => {
        expect(reply).toMatchObject({ result: { structuredContent: { stale: true } } });
        const data = reply && 'result' in reply ? reply.result.structuredContent as { books: { id: string }[]; lastSynced: string } : undefined;
        expect(data?.books.map(book => book.id).sort()).toEqual(['1', '2', '3']);
        expect(Number.isFinite(Date.parse(data?.lastSynced ?? ''))).toBe(true);
      };
      expectStale(await handler.handleLine(search));
      expect(homeCalls).toBeGreaterThan(beforeOffline);

      homeMode = 'hang';
      const hung = new Promise<void>(resolve => { onHang = resolve; });
      const timed = handler.handleLine(search);
      await hung;
      expire();
      expectStale(await timed);

      homeMode = 'up';
      await success(owner, 'revoke', member);
      now += 30_000;
      const refused = await handler.handleLine(rpc('tools/call', { name: 'search_books' }));
      expect(refused).toMatchObject({ result: { isError: true, structuredContent: { code: 'refused:revoked' } } });
      expect(refused && 'result' in refused ? Object.keys(refused.result.structuredContent as object).sort() : []).toEqual(['code', 'message']);
      homeMode = 'down';
      expect(await handler.handleLine(search)).toMatchObject({ result: { isError: true, structuredContent: { code: 'refused:revoked' } } });
    } finally { handler?.close(); session.shutdown(); }
  } finally { rmSync(directory, { recursive: true, force: true }); }
}, 180_000);

test('a server with a saved grant finds imported Reader articles through MCP', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'colophon-js-mcp-saved-'));
  const owner = join(directory, 'owner');
  const reader = join(directory, 'reader');
  const source = join(directory, 'reader.json');
  const port = await host.freePort();
  const origin = 'https://mcp-saved-home.test';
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
    if (code !== 0) throw new Error(args[0] + ' failed: ' + err.join(' ') + out.join(' '));
    expect(out.length).toBe(1);
    return JSON.parse(out[0]!) as T;
  };

  try {
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', signing.privateKey);
    await host.start({ port, account: 'ab'.repeat(32), base: prefix + 'home', jwk: { kty, crv, x, y, d }, peers: [],
      config: { provision: { enabled: true, prefix, gate: 'open' } } });
    const { account } = await success<{ account: string }>(owner, 'create', '--home', home, '--namespaces', 'reading.books,reading.saved');
    await success(owner, 'write', 'reading.books', 'addBook', JSON.stringify({ id: '1', title: 'Library Book', creator: 'A. Writer' }));
    writeFileSync(source, JSON.stringify({
      articles: [{
        id: '42', url: 'https://example.org/reading', title: 'Reading in the Library', author: 'A. Writer',
        content_md: 'Some saved reading.', content_html: '<p>Some saved reading.</p>',
        status: 'reading', ingestion_status: 'complete', added_at: 1_750_000_000_000,
        notes: [{ id: '8', article_id: '42', page_number: 2, note_md: 'Read this again.', source: 'user' }],
      }, {
        id: '43', url: 'https://example.org/archived', title: 'Archived link', status: 'archived',
        ingestion_status: 'failed', notes: [],
      }],
    }));
    expect(await success(owner, 'import', 'saved', source, '--dry-run')).toMatchObject({
      dryRun: true, imported: 2, unchanged: 0, skipped: {}, notes: { imported: 1, skipped: {} },
    });
    expect(await success(owner, 'import', 'saved', source)).toMatchObject({
      dryRun: false, imported: 2, unchanged: 0, skipped: {}, notes: { imported: 1, skipped: {} },
    });
    expect(await success(owner, 'import', 'saved', source)).toMatchObject({
      imported: 0, unchanged: 2, skipped: {}, notes: { imported: 0, unchanged: 1, skipped: {} },
    });

    const { request } = await success<{ request: string }>(reader, 'request', '--account', account,
      '--home', home, '--role', 'server', '--label', 'Saved reader', '--read', 'reading.saved');
    await success(owner, 'approve', request, '--read', 'reading.saved');
    const state = new SecretDirectory(reader);
    const config = load(state)!;
    const { session } = await open(state, config, { transport, readOnly: true });
    let handler: Awaited<ReturnType<typeof createMcpHandler>> | undefined;
    try {
      await session.restore();
      handler = await createMcpHandler(session, config, mcpNamespaces(), { relay: true });
      const rpc = (method: string, params?: object) => JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
      const call = (name: string, args: object) => handler!.handleLine(rpc('tools/call', { name, arguments: args }));
      const listed = await handler.handleLine(rpc('tools/list'));
      const tools = listed && 'result' in listed ? listed.result.tools as { name: string }[] : [];
      expect(tools.map(tool => tool.name)).toEqual(['search_library', 'get_item']);
      const found = await call('search_library', { query: 'library' });
      expect(found).toMatchObject({ result: { structuredContent: {
        saved: [{ id: 'reader:42', title: 'Reading in the Library', creator: 'A. Writer', consumption: 'inProgress', noteCount: 1 }],
        nextCursor: null,
      } } });
      const matches = found && 'result' in found ? found.result.structuredContent as { books?: unknown } : undefined;
      expect(matches?.books).toBeUndefined();
      const item = await call('get_item', { id: 'reader:42' });
      expect(item).toMatchObject({ result: { structuredContent: {
        item: { id: 'reader:42', url: 'https://example.org/reading' },
        notes: [{ textPreview: { text: 'Read this again.' } }],
      } } });
      const detail = item && 'result' in item ? item.result.structuredContent as { selectedSource?: string } : undefined;
      expect(/^[a-f0-9]{64}$/.test(detail?.selectedSource ?? '')).toBe(true);

      handler.close();
      handler = await createMcpHandler(session, config, mcpNamespaces());
      expect(await call('library_overview', {})).toMatchObject({ result: { structuredContent: {
        saved: { total: 2, readingNow: 1, archived: 1, notes: 1 }, totalNotes: 1,
      } } });
    } finally { handler?.close(); session.shutdown(); }
  } finally { rmSync(directory, { recursive: true, force: true }); }
}, 180_000);
