// Access given a later end comes back to a member that is past the end it knows of, through the session against the real
// relay: renewed after its end, and renewed before it while the member's app was closed. The core decides what such a
// member may ask (`a_member_past_its_end_learns_of_its_renewal_through_the_home`); this is that a session gets there.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { type HomeTransport, init, type MemoryMedium, removedAtHome } from '../src/session/index.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { admitted, Device, equal, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

const T0 = Date.parse('2026-11-20T09:00:00Z');
const iso = (ms: number): string => new Date(ms).toISOString().replace('.000Z', 'Z');

for (const [name, late, removed] of [
  ['a member renewed after its end works again after a sync', true, false],
  ['a member renewed in time while it was away works again after a sync', false, false],
  ['a member removed after its end is told that it was removed', true, true],
  ['a member that the rules ended is told so, and that it was removed once it is', false, true],
  ['a member removed while its time runs is told that it was removed', false, 'in time'],
] as const) {
  test(name, async () => {
    let now = T0;
    const clock = (): number => now;
    const relay = await RelayHome.make(host, `https://home.test/v1/accounts/renewed-${crypto.randomUUID().slice(0, 8)}`, clock);
    const devices: Device[] = [];
    const sync = async (device: Device, until: () => boolean): Promise<void> => {
      for (let n = 0; n < 6; n++) {
        now += 1000;
        await device.session.syncNow();
        await relay.tick();
        if (until()) return;
      }
      throw new Error(`did not settle: ${device.describe()}`);
    };
    const clean = (d: Device) => () => d.session.state.syncState.kind === 'idle' && d.session.homeIssues.length === 0 && d.session.homeFaults.length === 0;
    try {
      const owner = await Device.make({ now: clock, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
        request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
      devices.push(owner);
      await owner.session.create();
      owner.session.stopSync();
      await sync(owner, clean(owner));
      // A home from before 0.8 said `revoked` of an end that the library's rules set too.
      let old = false;
      const inner = relay.transport();
      const older: HomeTransport = { send: async (request, signal) => {
        const answer = await inner.send(request, signal);
        const said = new TextDecoder().decode(answer.body);
        return old && said.includes('refused:expired') ? { ...answer, body: new TextEncoder().encode(said.replace('refused:expired', 'refused:revoked')) } : answer;
      } };
      const app = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport: older }] });
      devices.push(app);
      await app.session.restore();
      app.session.stopSync();
      const { request, pairing } = await owner.session.scanRequest(await app.session.exportRequest());
      const end = T0 + 600_000;
      await owner.session.approve(request, pairing, { expires: iso(end) });
      await sync(owner, clean(owner));
      await sync(app, () => app.session.phase.kind === 'ready');

      if (removed) {
        const told = async (): Promise<unknown[]> => {
          await app.session.syncNow();
          return [...app.session.state.homeIssues.map(i => i.problem), removedAtHome(app.session.state)];
        };
        if (late) now = end + 1;
        else if (removed !== 'in time') {
          // The library's rules end it sooner than its terms, while it is away: that is an end, by its home's word.
          const sooner = T0 + 300_000;
          await owner.session.performAct('member.limit', { member: app.session.memberId, scope: { notes: 'write' }, expires: sooner / 1000 });
          await sync(owner, clean(owner));
          now = Math.max(now, sooner + 1001);
          expect(await told()).toEqual([{ kind: 'remoteCallRefused', code: 'refused:expired' }, false]);
          // With an older home it reads as removed. So the home is updated before the app.
          old = true;
          expect(await told()).toEqual([{ kind: 'remoteCallRefused', code: 'refused:revoked' }, true]);
          old = false;
        }
        await owner.session.revoke(app.session.memberId!);
        await sync(owner, clean(owner));
        expect(await told()).toEqual([{ kind: 'remoteCallRefused', code: 'refused:revoked' }, true]);
        return;
      }
      const renew = async (): Promise<void> => {
        await owner.session.performAct('member.access', { member: app.session.memberId, records: [], expires: iso(T0 + 90 * 86_400_000) });
        await sync(owner, clean(owner));
      };
      if (!late) await renew();
      now = end + 10_000;
      if (late) {
        await app.session.syncNow();
        equal(app.session.phase.kind, 'denied', app.describe());
        // Its home knows more than it does, but nothing of a later end: its access ended, and nobody removed it.
        await owner.session.performAct('member.limit', { member: app.session.memberId, scope: { notes: 'write' }, expires: end / 1000 });
        await sync(owner, clean(owner));
        await app.session.syncNow();
        expect(app.session.state.homeIssues.map(i => i.problem)).toEqual([{ kind: 'remoteCallRefused', code: 'refused:expired' }]);
        equal(removedAtHome(app.session.state), false, app.describe());
        await owner.session.performAct('member.limit', { member: app.session.memberId, scope: { notes: 'write' } });
        await renew();
      }
      await sync(app, () => app.session.phase.kind === 'ready' && clean(app)());
      await note(app.session, 'back');
      await sync(app, clean(app));
      await sync(owner, clean(owner));
      expect(await admitted(owner.session)).toBe(1);
    } finally { for (const d of devices) d.close(); }
  }, 60_000);
}

test('a change of law that drops a member is a removal, also after its end', async () => {
  let now = T0;
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/dropped-${crypto.randomUUID().slice(0, 8)}`, clock);
  const homes = [{ endpoint: `${relay.base}/`, transport: relay.transport() }];
  const owner = await Device.make({ now: clock, homes: [{ ...homes[0]!, request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  let app: Device | undefined;
  const sync = async (device: Device): Promise<void> => { for (let n = 0; n < 4; n++) { now += 1000; await device.session.syncNow(); await relay.tick(); } };
  try {
    await owner.session.create();
    owner.session.stopSync();
    await sync(owner);
    app = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), homes });
    await app.session.restore();
    app.session.stopSync();
    const { request, pairing } = await owner.session.scanRequest(await app.session.exportRequest());
    const end = T0 + 600_000;
    await owner.session.approve(request, pairing, { expires: iso(end) });
    await sync(owner);
    await sync(app);
    equal(app.session.phase.kind, 'ready', app.describe());

    // No session drafts a law, so this signs one below it.
    const member = app.session.memberId!;
    const worker = (owner.session as any).worker;
    await worker.withOwner(undefined, async (engine: any, custody: unknown, id: string, waiting: AbortSignal) => {
      const { law } = JSON.parse(engine.run((e: any) => e.law_show_json()));
      law.grants = law.grants.filter((g: { id: string }) => g.id !== member);
      await worker.byLaw(engine, custody, id, JSON.stringify({ operation: 'amend', law }), waiting);
    });
    await sync(owner);
    await sync(app);
    const problems = (): unknown[] => app!.session.state.homeIssues.map(i => i.problem);
    expect(problems()).toEqual([{ kind: 'remoteCallRefused', code: 'refused:revoked' }]);
    equal(removedAtHome(app.session.state), true, app.describe());
    now = end + 1;
    await sync(app);
    expect(problems()).toEqual([{ kind: 'remoteCallRefused', code: 'refused:revoked' }]);
    // The change reaches it another way, such as a shared folder: now its own check says so.
    await app.medium.write(owner.medium.listing().filter(e => e.path.startsWith('authority/')).map(e => ({ path: e.path, bytes: owner.medium.read(e.path) })));
    await sync(app);
    equal(app.session.phase.kind, 'denied', app.describe());
    expect(problems()).toEqual([{ kind: 'callRefused', code: 'refused:revoked' }]);
    equal(removedAtHome(app.session.state), false, 'it knows so itself');
  } finally { app?.close(); owner.close(); }
}, 60_000);
