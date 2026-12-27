// Let a Device In from a browser that holds a key of the library (`LibraryFlow.letIn`), over real sessions: why a code
// is refused, that a carried request is let in only after its check was compared, and that no more is given than was
// asked for and shown.
import { beforeAll, expect, test } from 'bun:test';
import {
  glue, init, KeyCustodyError, LibraryFlow, MemoryMedium, partWords, plain, requestCheck, WebCryptoKeyProvider, type AsyncKeyProvider, type RequestInfo, type SigningStep,
} from '../src/session/index.js';
import { Device } from './support.ts';

beforeAll(async () => { await init(); });

const DAY = 86_400_000;
let now = 0;
const clock = (): number => now;

/** A request signed by `keys` for `account`, made by hand so that a test can ask for anything. */
async function request(account: string, options: { label?: string; kind?: glue.AccountMemberKind; terms?: string; madeMs?: number; edit?: (body: string) => string } = {}): Promise<Uint8Array> {
  const keys = await WebCryptoKeyProvider.generate(), { signing, agreement } = await keys.publicKeys();
  const prepared = glue.AccountRequest.prepare(new glue.RequestSpec(account, signing, agreement, options.label ?? 'Ana’s laptop', options.kind ?? glue.AccountMemberKind.Device,
    options.terms ?? '{"records":[{"access":"write","namespace":"notes"}]}', glue.account_format_date(BigInt(options.madeMs ?? now - 1000)), undefined, undefined, []));
  const step = plain<SigningStep>(prepared.step());
  if (options.edit) {
    // What this version would not write itself, signed all the same.
    const body = new TextEncoder().encode(options.edit(new TextDecoder().decode(step.body)));
    return new TextEncoder().encode(JSON.stringify({ body: base64(body), signature: base64(await keys.sign(body)) }));
  }
  return plain<RequestInfo>(prepared.finish(new glue.Signature(await keys.sign(step.body), undefined, undefined))).raw;
}
const base64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const line = (raw: Uint8Array): string => base64(raw).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const idOf = (raw: Uint8Array): string => plain<RequestInfo>(glue.account_request_info(raw)).member;

async function library(key?: AsyncKeyProvider) {
  now = Date.parse('2026-12-01T09:00:00Z');
  const owner = await Device.make({ now: clock, namespaces: ['notes', 'tasks'], owner: key });
  await owner.session.create();
  const flow = new LibraryFlow(owner.session, { appName: 'Notes' });
  await flow.ownKey();
  const members = () => owner.session.members.map(m => m.id);
  return { owner, flow, letIn: flow.letIn, account: owner.session.libraryId!, members };
}

test('a code that is no request this browser can allow says why, and none of them uses up a try', async () => {
  const { owner, flow, letIn, account } = await library();
  const why = async (code: string) => { expect(await letIn.read(code, 'relayed')).toBeUndefined(); return flow.state.letInProblem; };
  for (const code of ['', 'hello there', '{"a":1}', '{"body":1', line(new TextEncoder().encode('not json')), 'A'.repeat(1 << 18)]) {
    expect(await why(code)).toEqual({ kind: 'notARequest' });
  }
  const real = new TextDecoder().decode(await request(account));
  const forged = JSON.parse(real) as { body: string };
  forged.body = btoa(atob(forged.body).replace('laptop', 'tablet'));
  expect(await why(JSON.stringify(forged))).toEqual({ kind: 'notARequest' });
  expect(await why('{"keyRequest":{"v":1}}')).toEqual({ kind: 'keyRequest' });
  expect(await why(line(await request('ab'.repeat(32))))).toEqual({ kind: 'otherLibrary' });
  expect(await why(line(await owner.session.exportRequest()))).toEqual({ kind: 'thisDevice' });
  expect(await why(line(await request(account, { madeMs: now - 8 * DAY })))).toEqual({ kind: 'ended', atMs: now - DAY });
  expect(await why(line(await request(account, { kind: glue.AccountMemberKind.Server })))).toEqual({ kind: 'notARequest' });
  // A limit this version doesn't know is never left out in silence.
  for (const edit of ['"terms":{"onlyAtNight":true,', '"terms":{"records":[{"access":"write","namespace":"notes","onlyAtNight":true}]}}']) {
    expect(await why(line(await request(account, { edit: body => body.replace(edit.endsWith(',') ? '"terms":{' : /"terms":.*$/, edit) })))).toEqual({ kind: 'unknownTerms' });
  }
  // More refusals than the five tries an hour: a good request is still read.
  expect((await letIn.read(real, 'relayed'))?.name).toBe('Ana’s laptop');
  const words = flow.words;
  const said = (['notARequest', 'otherLibrary', 'thisDevice', 'keyRequest', 'comparingAnother', 'tooManyTries', 'notPlain', 'unknownTerms'] as const)
    .map(kind => words.letInProblem({ kind }));
  expect(new Set(said).size).toBe(said.length);
  await flow.close(); owner.close();
});

test('a name that could change how the words beside it look can’t be let in', async () => {
  const { owner, flow, letIn, account } = await library();
  expect(await letIn.read(line(await request(account, { edit: body => body.replace('laptop', 'pot\u202epal') })), 'camera')).toBeUndefined();
  expect(flow.state.letInProblem).toEqual({ kind: 'notPlain' });
  owner.close();
});

test('a carried request is let in only after the person said that both devices show the same', async () => {
  const { owner, flow, letIn, account, members } = await library();
  const raw = await request(account);
  const asking = (await letIn.read(line(raw), 'relayed'))!;
  expect(asking.check).toBe(requestCheck(raw));
  expect(asking.comparesCheck).toBe(true);
  // A library made by this version asks for a newer app than the first ones, and the request doesn't say which it is from.
  expect(asking.needsNewVersion).toBe(true);
  expect(flow.words.letIn(asking, now).lines.filter(l => !flow.words.letIn({ ...asking, needsNewVersion: false }, now).lines.includes(l)))
    .toEqual(['Make sure the app that asks is up to date. An older version can’t open your library.']);
  // The check is the first line, before anything the request says of itself.
  const { lines } = flow.words.letIn(asking, now);
  expect(lines[0]).toContain(asking.check!);
  expect(lines[0]).not.toContain(asking.name);
  expect(await letIn.allow(asking)).toBe(false);
  expect(flow.state.notice).toEqual({ kind: 'checkNotCompared', name: 'Ana’s laptop' });
  // What the caller's copy says of the check decides nothing.
  expect(await letIn.allow({ ...asking, comparesCheck: false, check: undefined })).toBe(false);
  expect(members()).not.toContain(idOf(raw));
  const compared = (await letIn.confirm(asking))!;
  expect(compared.comparesCheck).toBe(false);
  expect(await letIn.allow(compared)).toBe(true);
  expect(flow.state.notice).toBeUndefined();
  expect(members()).toContain(idOf(raw));
  owner.close();
});

test('They Don’t Match and Don’t Allow end it, also while They Match is being taken', async () => {
  const { owner, flow, letIn, account, members } = await library();
  const raw = await request(account);
  let asking = (await letIn.read(line(raw), 'relayed'))!;
  await letIn.differs(asking);
  expect(flow.state.notice).toEqual({ kind: 'checkDiffered', name: 'Ana’s laptop', asking: 'device' });
  expect(await letIn.confirm(asking)).toBeUndefined();
  expect(await letIn.allow(asking)).toBe(false);

  asking = (await letIn.read(line(raw), 'relayed'))!;
  const [confirmed, , allowed] = await Promise.all([letIn.confirm(asking), letIn.refuse(asking), letIn.allow(asking)]);
  expect(confirmed).toBeUndefined();
  expect(allowed).toBe(false);

  // An earlier reading can't be allowed once another request was read in its place.
  const first = (await letIn.read(line(raw), 'camera'))!;
  const other = await request(account, { label: 'Another' });
  await letIn.read(line(other), 'relayed');
  expect(await letIn.allow(first)).toBe(false);
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
  expect(members()).not.toContain(idOf(raw));
  expect(members()).not.toContain(idOf(other));
  owner.close();
});

test('an approval that didn’t go through can be given again for the same review, and is given once', async () => {
  const key = await WebCryptoKeyProvider.generate(), sign = key.sign.bind(key);
  let closes = false;
  key.sign = async body => { if (closes) throw new KeyCustodyError('cancelled', 'the prompt was closed'); return sign(body); };
  const { owner, flow, letIn, account, members } = await library(key);
  const raw = await request(account), before = owner.session.members.length;
  const asking = (await letIn.confirm((await letIn.read(line(raw), 'relayed'))!))!;
  closes = true;
  expect(await letIn.allow(asking)).toBe(false);
  expect(flow.state.notice).toEqual({ kind: 'passkeyCancelled' });
  expect(members()).not.toContain(idOf(raw));
  closes = false;
  // Pressed twice: one approval, and the second finds the review spent.
  expect(await Promise.all([letIn.allow(asking), letIn.allow(asking)])).toEqual([true, false]);
  expect(members().filter(id => id === idOf(raw)).length).toBe(1);
  expect(owner.session.members.length).toBe(before + 1);
  await flow.close(); owner.close();
});

test('a part this list doesn’t know is named whole', () => {
  expect([partWords('library.purchases'), partWords('x.purchases'), partWords('purchases')]).toEqual(['purchases', '“x.purchases”', '“purchases”']);
});

test('five requests read and not confirmed within the hour are the limit, and a review lasts ten minutes', async () => {
  const { owner, flow, letIn, account, members } = await library();
  const raw = await request(account);
  const late = (await letIn.read(line(raw), 'relayed'))!;
  now += 10 * 60_000;
  expect(await letIn.confirm(late)).toBeUndefined();
  expect(flow.state.notice).toEqual({ kind: 'checkTooLate', name: 'Ana’s laptop' });
  for (let n = 0; n < 4; n++) await letIn.differs((await letIn.read(line(raw), 'relayed'))!);
  expect(await letIn.read(line(raw), 'relayed')).toBeUndefined();
  expect(flow.state.letInProblem).toEqual({ kind: 'tooManyTries' });
  now += 3_600_000;
  const again = (await letIn.read(line(raw), 'camera'))!;
  now += 10 * 60_000;
  expect(await letIn.allow(again)).toBe(false);
  expect(flow.state.notice).toEqual({ kind: 'checkTooLate', name: 'Ana’s laptop' });
  expect(members()).not.toContain(idOf(raw));
  owner.close();
});

test('it gives what was asked for and shown, never more, and says what was left out', async () => {
  const { owner, flow, letIn, account } = await library();
  const ends = now + 30 * DAY, chat = 'https://chat.example';
  const raw = await request(account, { label: 'Helper', kind: glue.AccountMemberKind.Agent, terms: JSON.stringify({
    depth: 1, expires: glue.account_format_date(BigInt(ends)), records: [{ access: 'propose', kinds: ['note.put'], namespace: 'notes' }, { access: 'read', namespace: 'tasks' }],
    services: [{ audience: chat, purposes: ['read', 'send'] }],
  }) });
  const asking = (await letIn.read(line(raw), 'camera'))!;
  expect(asking).toMatchObject({ kind: 'agent', comparesCheck: false, reads: ['notes', 'tasks'], changes: [], suggests: ['notes'], askedEndMs: ends, endsMs: ends, allowedServices: [], asksForMore: true });
  expect(asking.operations.map(o => [o.namespace, o.suggests, [...o.usual, ...o.extra]])).toEqual([['notes', true, ['note.put']]]);
  expect(flow.words.letIn(asking, now).lines).toContain(`It asks to sign for ${chat} — read and send. It won’t get that.`);

  // A later end than was asked for, no end, or a service it didn't ask for: nothing is signed, and it can still be answered.
  for (const wider of [{ endsMs: ends + 1 }, { endsMs: undefined }, { allowedServices: [{ audience: chat, purposes: ['delete'] }] }]) {
    expect(await letIn.allow({ ...asking, ...wider })).toBe(false);
    expect(flow.state.notice).toEqual({ kind: 'couldNotFinish' });
  }
  const chosen = { ...asking, reads: [], suggests: [], endsMs: now + DAY, allowedServices: [{ audience: chat, purposes: ['read'] }] };
  expect(await letIn.allow(chosen)).toBe(true);
  expect(flow.state.notice).toEqual({ kind: 'letInWithLess', name: 'Helper', sent: true });
  const member = owner.session.members.find(m => m.id === idOf(raw))!;
  expect(Number(member.expiresMs)).toBe(now + DAY);
  expect(member.grant).toMatchObject({ readable: ['notes', 'tasks'], proposalOnly: ['notes'], writable: [] });
  // The services as they were signed: only the purpose that was chosen, and no sessions of its own.
  const medium = owner.medium as MemoryMedium;
  const signed = medium.listing().filter(e => e.path.startsWith('authority/')).map(e => atob((JSON.parse(new TextDecoder().decode(medium.read(e.path))) as { body?: string }).body ?? ''));
  const admission = signed.find(body => body.includes(chat))!;
  expect(admission).toContain(`"services":[{"audience":"${chat}","purposes":["read"]}]`);
  expect(admission).not.toContain('"depth"');
  owner.close();
});

test('a browser without a key of the library lets nobody in', async () => {
  const { owner, account } = await library();
  const guest = await Device.make({ medium: (owner.medium as MemoryMedium).copy(p => p.startsWith('authority/')), now: clock });
  await guest.session.restore();
  await owner.session.approve(...await (async () => {
    const { request: asked, pairing } = await owner.session.scanRequest(await guest.session.exportRequest());
    return [asked, pairing] as const;
  })());
  const flow = new LibraryFlow(guest.session, { appName: 'Notes' });
  await flow.ownKey();
  expect(flow.letIn.allowed).toBe(false);
  const asking = await flow.letIn.read(line(await request(account)), 'camera');
  if (asking) expect(await flow.letIn.allow(asking)).toBe(false);
  if (asking) expect(flow.state.notice).toEqual({ kind: 'cannotLetIn' });
  guest.close(); owner.close();
});
