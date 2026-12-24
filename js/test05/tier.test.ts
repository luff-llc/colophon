import { beforeAll, expect, test } from 'bun:test';
import { checkTierListener, markedTier, pageTier, tierGuard, tierMark, tierWords, type AccessTier } from '../src/server/index.js';
import { init } from '../src/session/index.js';

beforeAll(async () => { await init(); });

const TIERS: readonly AccessTier[] = ['local', 'tailnet', 'tunnel', 'public'];
const PEER: Record<AccessTier, string> = { local: '127.0.0.1', tailnet: '100.101.102.103', tunnel: '127.0.0.1', public: '203.0.113.9' };
const html = (body: string, headers: Record<string, string> = {}) =>
  new Response(body, { headers: { 'Content-Type': 'text/html; charset=utf-8', ...headers } });
const ask = (listener: AccessTier, body: () => Response, headers: Record<string, string> = {}, peer = PEER[listener]) =>
  tierGuard(listener, body)(new Request('http://pages.test/', { headers }), peer);

test('a page is shown exactly where its tier reaches, and says which tier it has', async () => {
  for (const page of TIERS) for (const listener of TIERS) {
    const answer = await ask(listener, () => html(`<body>${tierMark(page)}secret</body>`));
    const reaches = TIERS.indexOf(listener) <= TIERS.indexOf(page);
    expect(answer.status).toBe(reaches ? 200 : 404);
    const text = await answer.text();
    expect(text.includes('secret')).toBe(reaches);
    if (reaches) {
      expect(answer.headers.get('Colophon-Tier')).toBe(page);
      expect(text).toContain(tierWords(page).about);
    }
  }
});

test('a page that does not say its tier is not shown on any listener', async () => {
  for (const listener of TIERS) for (const page of [
    () => html('<body>secret</body>'),
    // Text about the mark is not the mark.
    () => html('<body>secret &lt;p class="colophon-tier" data-colophon-tier="public"></body>'),
    () => html(tierMark('public') + 'secret', { 'Content-Encoding': 'gzip' }),
  ]) {
    const answer = await ask(listener, page);
    expect(answer.status).toBe(500);
    expect(await answer.text()).not.toContain('secret');
  }
  expect(markedTier(tierMark('public') + tierMark('tailnet'))).toBe('tailnet');
});

test('a tunnel pointed at a nearer listener is refused before the handler runs', async () => {
  let ran = 0;
  const page = () => { ran++; return html(tierMark('public')); };
  expect((await ask('local', page, { 'CF-Ray': '1' })).status).toBe(403);
  expect((await ask('tailnet', page, { 'Tailscale-Funnel-Request': '?1' }, '127.0.0.1')).status).toBe(403);
  expect((await ask('tailnet', page, {}, '192.168.1.4')).status).toBe(403);
  expect((await tierGuard('local', page)(new Request('http://pages.test/'), undefined)).status).toBe(403);
  expect(ran).toBe(0);
  expect((await ask('tunnel', page, { 'CF-Ray': '1' })).status).toBe(200);
  expect(() => checkTierListener('tailnet', '0.0.0.0')).toThrow('Tailscale');
});

test('proxy headers can only make a request look further away, and a mix of them takes the furthest', async () => {
  const page = () => html(tierMark('tailnet') + 'secret');
  // `tailscale serve` in front of a Tailscale listener on this computer.
  const serve = { 'Tailscale-User-Login': 'someone', 'X-Forwarded-For': '100.101.102.103' };
  expect((await ask('tailnet', page, serve, '127.0.0.1')).status).toBe(200);
  const further: Record<string, string>[] = [{ 'CF-Ray': '1' }, { 'CF-Connecting-IP': '203.0.113.9' }, { 'Tailscale-Funnel-Request': '?1' },
    { 'CF-Ray': '' }, { 'X-Real-IP': '100.101.102.103' }, { Via: '1.1 proxy' }, { Forwarded: 'for=100.101.102.103' }];
  for (const wider of further) {
    expect((await ask('tailnet', page, { ...serve, ...wider }, '127.0.0.1')).status).toBe(403);
    expect((await ask('local', page, wider)).status).toBe(403);
  }
  // Claiming to be near does nothing on a listener that is further away.
  const claims: Record<string, string>[] = [serve, { 'X-Forwarded-For': '127.0.0.1' }, { Forwarded: 'for=127.0.0.1' }];
  for (const claim of claims) {
    expect((await ask('tunnel', page, claim)).status).toBe(404);
    expect((await ask('public', page, claim)).status).toBe(404);
  }
});

test('a page in another charset keeps its bytes', async () => {
  const bytes = new Uint8Array([...new TextEncoder().encode(tierMark('public')), 0x63, 0x61, 0x66, 0xe9]);
  const answer = await ask('public', () => new Response(bytes, { headers: { 'Content-Type': 'text/html; charset=windows-1252' } }));
  expect(answer.status).toBe(200);
  expect(new Uint8Array(await answer.arrayBuffer())).toEqual(bytes);
  for (const [start, type] of [['', 'text/html; charset="utf-16le"'], ['\ufeff', 'text/html'], ['\ufeff', 'text/html; charset=utf-8']] as const) {
    const wide = new Uint8Array(Uint16Array.from(start + tierMark('public'), c => c.charCodeAt(0)).buffer);
    const utf16 = await ask('public', () => new Response(wide, { headers: { 'Content-Type': type } }));
    expect(utf16.status).toBe(200);
    expect(new Uint8Array(await utf16.arrayBuffer())).toEqual(wide);
  }
});

test('a byte-order mark is believed before the charset a page names', async () => {
  const page = '\ufeff' + tierMark('public');
  expect((await ask('public', () => new Response(page, { headers: { 'Content-Type': 'text/html; charset=utf-16le' } }))).status).toBe(200);
});

test('a page is compressed after the guard, not before it', async () => {
  for (const [encoding, status] of [['identity', 200], ['gzip', 500]] as const) {
    const answer = await ask('public', () => new Response(tierMark('public'), { headers: { 'Content-Type': 'text/html', 'Content-Encoding': encoding } }));
    expect(answer.status).toBe(status);
  }
});

test('a page of several parts takes the nearest declared tier, and an unreadable one is local', async () => {
  const declared: Record<string, unknown> = {
    notes: { value: { id: 'notes', tier: 'public' } }, 'reading.saved': { value: { id: 'reading.saved', tier: 'tailnet' } },
    odd: { value: { tier: 'everywhere' } }, refused: { ok: false, reason: 'notGranted' }, none: null,
  };
  const session = { query: async (_: string, __: string, args: string) => {
    const { id } = JSON.parse(args) as { id: string };
    if (id === 'throws') throw new Error('not configured');
    return JSON.stringify(declared[id] ?? null);
  } };
  expect(await pageTier(session, ['notes'])).toBe('public');
  expect(await pageTier(session, ['notes', 'reading.saved'])).toBe('tailnet');
  for (const id of ['odd', 'refused', 'none', 'throws']) expect(await pageTier(session, ['notes', id])).toBe('local');
  expect(await pageTier(session, [])).toBe('local');
});
