// A device removed elsewhere can't fetch the entry that removed it: its home only refuses its calls. The session says so,
// and what is on the device stays readable.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, init, LibraryFlowWords, type LibraryReason, librarySyncStatus, type MemoryMedium, removedAtHome } from '../src/session/index.js';
import { BunRelayHost } from './relay-bun.ts';
import { authorityOnly, settle, untilApproved } from './journey.ts';
import { admitted, approveByScan, assert, Device, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

test('a device removed elsewhere is told that its home says so', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/removed-${crypto.randomUUID().slice(0, 8)}`);
  const first = await Device.make({ homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  const homes = [{ endpoint: `${relay.base}/`, transport: relay.transport() }];
  const settled = async (d: Device): Promise<void> => assert(await settle(d), () => d.describe());
  let second: Device | undefined;
  try {
    await first.session.create();
    first.session.stopSync();
    await note(first.session, 'kept');
    await settled(first);
    second = await Device.make({ medium: authorityOnly(first.medium as MemoryMedium), homes, createWithoutHome: true });
    await second.session.restore();
    second.session.stopSync();
    await second.session.syncNow();
    expect(removedAtHome(second.session.state)).toBe(false); // asked, not yet let in
    await approveByScan(second.session, first.session);
    await settled(first);
    await untilApproved(second);
    await settled(second);
    expect(removedAtHome(second.session.state)).toBe(false);

    let why: LibraryReason | undefined;
    const seen = second.session.observeExchanges(() => reason => { why = reason; });
    await first.session.revoke(second.session.memberId!);
    await settled(first);
    expect(await second.session.syncNow()).toBe(false);
    expect(removedAtHome(second.session.state)).toBe(true);
    seen();
    expect(why).toEqual({ code: 'removed', sinceMs: null, canStillRead: true });
    expect(second.session.phase.kind).toBe('ready');
    const status = librarySyncStatus(second.session.state, true), words = new LibraryFlowWords('Notes', 'browser');
    expect(status.kind).toBe('removed');
    expect(words.rowStatus(status, 'home.test')).toBe('Removed');
    expect(words.syncLine(status)).toContain('Your home says this browser was removed from your library.');
    expect(await admitted(second.session)).toBe(1);
    expect(removedAtHome(first.session.state)).toBe(false);
  } finally { second?.close(); first.close(); }
}, 60_000);

test('access that ended, or a refusal by another home, is no removal', () => {
  const state = (code: string, home = 'main') => ({
    homes: [{ id: 'main', primary: true }, { id: 'other', primary: false }],
    homeIssues: [{ home, problem: { kind: 'remoteCallRefused', code } }],
    homeFaults: [{ home, fault: { kind: glue.ExchangeFaultKind.Unauthorized } }],
  }) as unknown as Parameters<typeof removedAtHome>[0];
  expect(removedAtHome(state('refused:revoked'))).toBe(true);
  expect(removedAtHome(state('refused:expired'))).toBe(false);
  expect(removedAtHome(state('refused:revoked', 'other'))).toBe(false);
  expect(removedAtHome({ ...state('refused:revoked'), homeIssues: [] })).toBe(false);
});
