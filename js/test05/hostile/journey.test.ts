import { expect, test } from 'bun:test';
import { startProxy } from '../../../relay/hostile/proxy.js';
import { init } from '../../src/session/index.js';
import { journey } from '../journey.ts';
import { BunRelayHost } from '../relay-bun.ts';

test('signed writes, revocation and veto through the HTTP proxy', async () => {
  await init();
  const proxies = new Map<number, ReturnType<typeof startProxy>>();
  class Host extends BunRelayHost {
    override local(port: number): string {
      let proxy = proxies.get(port);
      if (!proxy) {
        proxy = startProxy(port);
        proxies.set(port, proxy);
      }
      return super.local(proxy.port);
    }
  }
  const host = new Host();
  try {
    await journey(host, 'members', 1);
    expect(proxies.size).toBe(1);
  } finally {
    try { await Promise.all([...proxies.values()].map(p => p.stop())); }
    finally { await host.stopAll(); }
  }
}, 600_000);
