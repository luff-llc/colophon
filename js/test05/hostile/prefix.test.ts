import { expect, test } from 'bun:test';
import { startProxy } from '../../../relay/hostile/proxy.js';
import { init, MemoryDeviceSecrets, MemoryMedium, MemoryPrivateStore } from '../../src/session/index.js';
import { authorityOnly, settle, untilApproved } from '../journey.ts';
import { BunRelayHost } from '../relay-bun.ts';
import { admitted, approveByScan, Device, note, RelayHome, sameBytes } from '../support.ts';

for (const mode of ['withhold', 'rollback']) {
  test(`S: recover after ${mode} during approval`, async () => {
    await init();
    let proxy: ReturnType<typeof startProxy> | undefined;
    class Host extends BunRelayHost {
      override local(port: number): string {
        proxy ??= startProxy(port);
        return super.local(proxy.port);
      }
    }
    const host = new Host();
    const devices: Device[] = [];
    try {
      const home = await RelayHome.make(host, 'https://home.test/v1/accounts/prefix');
      const config = { endpoint: home.base + '/', transport: home.transport() };
      const owner = await Device.make({ history: 'public', homes: [{ ...config, request: async id => {
        await home.start(id, []);
        return home.memberRequest(id);
      } }] });
      devices.push(owner);
      await owner.session.create();
      owner.session.stopSync();
      expect(await settle(owner)).toBe(true);
      const medium = authorityOnly(owner.medium as MemoryMedium);
      const prefix = authorityOnly(medium).snapshot();
      const options = { medium, homes: [config], secrets: new MemoryDeviceSecrets(), privateStore: new MemoryPrivateStore() };
      const joining = await Device.make(options);
      devices.push(joining);
      await joining.session.restore();
      joining.session.stopSync();

      const control = `http://127.0.0.1:${proxy!.controlPort}/attacks`;
      const enable = async (names: string[]) => {
        const response = await fetch(control, { method: 'PUT', body: JSON.stringify(names) });
        expect(response.status).toBe(200);
        return response.json() as Promise<{ fired: Record<string, number> }>;
      };
      await enable([mode]);
      // Capture the genuine pre-approval head. The public history allows this unsigned read.
      if (mode === 'rollback') expect((await fetch(host.local(home.port) + '/head')).status).toBe(200);
      await approveByScan(joining.session, owner.session);
      await owner.session.syncNow();
      await note(owner.session, 'during');
      await home.tick();
      await joining.session.syncNow();
      const authority = (device: Device) => device.medium.listing().filter(e => e.path.startsWith('authority/'));
      const size = (device: Device) => authority(device).reduce((sum, e) => sum + device.medium.read(e.path).length, 0);
      expect(authority(joining).length).toBeLessThanOrEqual(authority(owner).length);
      expect(size(joining)).toBeLessThanOrEqual(size(owner));
      for (const { path } of authority(joining)) expect(sameBytes(joining.medium.read(path), owner.medium.read(path))).toBe(true);
      for (const [path, bytes] of prefix) expect(sameBytes(joining.medium.read(path), bytes)).toBe(true);
      joining.close();
      const reopened = await Device.make({ ...options, member: joining.member, owner: joining.owner });
      devices.push(reopened);
      await reopened.session.restore();
      reopened.session.stopSync();
      expect((await enable([])).fired[mode]).toBeGreaterThan(0);
      expect(await settle(owner)).toBe(true);
      await untilApproved(reopened);
      expect(await settle(reopened)).toBe(true);
      expect(await admitted(reopened.session)).toBe(1);
      await note(reopened.session, 'after-restart');
      expect(await settle(reopened)).toBe(true);
      expect(await settle(owner)).toBe(true);
      expect(await admitted(owner.session)).toBe(2);
      expect(await admitted(reopened.session)).toBe(2);
      await owner.session.revoke(reopened.session.memberId!);
    } finally {
      for (const d of devices) d.close();
      try { await proxy?.stop(); } finally { await host.stopAll(); }
    }
  }, 180_000);
}
