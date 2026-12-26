// Where a hosted library lives, as the app's service answers it: a place to look, never more than that.
import { expect, test } from 'bun:test';
import { findHostedLibrary, locateLibrary, type HomeRequest, type HomeTransport } from '../src/session/index.js';

const ID = 'ef'.repeat(32), HOME = `https://home.example/v1/libraries/${ID}`, SERVICE = 'https://service.example/';
const service = (status: number, answer: unknown, asked: HomeRequest[] = []): HomeTransport => ({ send: async request => {
  asked.push(request);
  return { status, headers: [], body: new TextEncoder().encode(typeof answer === 'string' ? answer : JSON.stringify(answer)) };
} });
const offline: HomeTransport = { send: async () => { throw new Error('offline'); } };
const PROOF = { store: 'site', siteGrant: 'grant' } as const;

test('a locate answer gives only the https home of the library that was asked for', async () => {
  const both = { found: true, library: ID, homes: [`http://plain.example/v1/libraries/${ID}`, 'https://name:word@home.example/', HOME] }, asked: HomeRequest[] = [];
  expect(await locateLibrary(SERVICE, ID, service(200, both, asked))).toBe(HOME);
  expect(asked[0]).toMatchObject({ method: 'POST', url: 'https://service.example/v1/locate' });
  expect(JSON.parse(new TextDecoder().decode(asked[0]!.body))).toEqual({ library: ID });
  for (const [status, answer] of [[200, { ...both, library: '00'.repeat(32) }], [200, { found: false }], [200, 'no JSON'], [200, { ...both, homes: ['http://plain.example/'] }], [404, both]] as const) {
    expect(await locateLibrary(SERVICE, ID, service(status, answer))).toBeUndefined();
  }
  expect(await locateLibrary(SERVICE, ID, offline)).toBeUndefined();
});

test('a purchase finds the library it pays for, and an unanswered lookup never says there is none', async () => {
  const found = service(200, { found: true, library: ID.toUpperCase(), homes: [HOME] });
  expect(await findHostedLibrary(SERVICE, PROOF, found)).toEqual({ kind: 'found', library: { libraryId: ID, home: HOME } });
  const why = async (proof: typeof PROOF | undefined, transport: HomeTransport) => { const l = await findHostedLibrary(SERVICE, proof, transport); return l.kind === 'failed' ? l.why : l.kind; };
  expect(await why(undefined, found)).toBe('noPurchase');
  expect(await why(PROOF, service(200, { found: false }))).toBe('notFound');
  expect(await why(PROOF, service(404, ''))).toBe('notFound');
  expect(await why(PROOF, service(409, { result: 'refused:spent' }))).toBe('codeUsed');
  for (const transport of [offline, service(503, ''), service(200, '<html>'), service(200, { found: true, library: ID, homes: [] })]) expect(await why(PROOF, transport)).toBe('unreachable');
});
