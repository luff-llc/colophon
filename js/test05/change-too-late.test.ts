// A change made here as the connection to the home was lost, which came there too late for it to take: this browser goes on, and the
// person is told which change it was and why, over the real relay.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { init, LibraryFlowWords, removedAtHome } from '../src/session/index.js';
import { lostChange } from '../src/session/web-library.js';
import { flowLibrary } from './flow-library.ts';
import { BunRelayHost } from './relay-bun.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const TOO_LATE = 'Your library’s home takes a change only within five minutes, and this browser couldn’t reach it in time. If this keeps happening, check that its date and time are right. Make your change again if you still want it.';

test('a removal that reaches the home too late did not happen, is told, and is made again', async () => {
  const { owner, state, settle, join, later, flowOf } = await flowLibrary(host);
  const phone = await join('Phone'), id = phone.session.memberId!;
  const words = new LibraryFlowWords('Notes', 'browser'), name = () => 'Phone';
  const flow = await flowOf(owner);
  const revoked = () => owner.session.state.members.find(m => m.id === id)!.revokedAt !== undefined;

  state.cut = true;
  await owner.session.revoke(id);
  expect(revoked()).toBe(true);
  later(6 * 60_000);
  state.cut = false;
  await settle(owner);
  expect(revoked()).toBe(false);
  const told = owner.session.notices.cameSecond!;
  expect(told.changes.map(c => [c.event, c.tooLate])).toEqual([['revoked', true]]);
  expect(told.stillIn).toEqual([id]);
  expect(words.changesLost(told, name)).toEqual({ title: 'A change you made didn’t happen', answer: 'Let Them Stay', lines: [
    told.changes[0]!.text, '“Phone” is still in your library.', 'What you write in this browser stays here until you remove them again or let them stay.', TOO_LATE] });

  // The kit says it without being asked, in the notice every app draws and on the page mountWebLibrary draws.
  const { notice } = flow.state;
  expect(notice).toMatchObject({ kind: 'changesLost', names: { [id]: 'Phone' } });
  expect(flow.words.notice(notice!)).toBe(['A change you made didn’t happen.', ...words.changesLost(told, name).lines].join(' '));
  const status = lostChange(owner.session, words);
  expect([status.lines, status.answer?.label, status.again]).toEqual([['A change you made didn’t happen.', ...words.changesLost(told, name).lines], 'Let Them Stay', undefined]);
  flow.dismissNotice();
  await settle(owner);
  expect(flow.state.notice).toBeUndefined();

  // Made again, it goes through as any change does.
  await owner.session.revoke(id);
  await settle(owner);
  expect(revoked()).toBe(true);
  expect(owner.session.notices.cameSecond?.stillIn ?? []).toEqual([]);
  await phone.session.syncNow();
  expect(removedAtHome(phone.session.state)).toBe(true);
}, 120_000);

test('what the person answers on the page is no longer said there', async () => {
  const { owner, state, settle, join, later, flowOf } = await flowLibrary(host);
  const id = (await join('Phone')).session.memberId!, words = new LibraryFlowWords('Notes', 'browser');
  const flow = await flowOf(owner);
  state.cut = true;
  await owner.session.revoke(id);
  later(6 * 60_000);
  state.cut = false;
  await settle(owner);
  expect(flow.state.notice?.kind).toBe('changesLost');
  await lostChange(owner.session, words).answer!.run();
  expect(lostChange(owner.session, words)).toEqual({ lines: [] });
  expect(flow.state.notice).toBeUndefined();
}, 120_000);

test('the words say why each change did not happen', () => {
  const words = new LibraryFlowWords('Notes', 'browser'), name = (id: string) => id.toUpperCase();
  const change = (text: string, tooLate: boolean) => ({ id: text, event: 'law', text, tooLate });
  const lost = { changes: [change('One.', false)], stillIn: ['a', 'b'], held: 2n, waiting: 1n, again: 1n };
  expect(words.changesLost(lost, name)).toEqual({ title: 'A change you made didn’t happen', answer: 'Let Them Stay', again: 'Write It Again', lines: ['One.', '“A” and “B” are still in your library.',
    'What you write in this browser stays here until you remove them again or let them stay. 2 things are waiting.',
    'Another of your devices changed the library first. Make your change again if you still want it.',
    '1 thing you wrote in this browser after a change that didn’t happen can’t reach your other devices yet. Nothing is deleted.'] });
  const both = words.changesLost({ changes: [change('One.', false), change('Two.', true)], stillIn: [], held: 0n, waiting: 0n, again: 0n }, name);
  expect(both).toEqual({ title: 'A change you made didn’t happen', answer: 'I’ve Seen This', lines: ['One.', 'Two.',
    'Another of your devices changed the library first, or this browser couldn’t reach your library’s home within five minutes. Make your changes again if you still want them.'] });
  expect(words.changesLost({ changes: [], stillIn: [], held: 0n, waiting: 3n, again: 0n }, name).title).toBe('Some of what you wrote here is waiting');
});
