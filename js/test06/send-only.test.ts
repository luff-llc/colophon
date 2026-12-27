// `sendOnly` beside a stream host: a wake runs an ordinary exchange, which sends everything, so the two don't go together.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { init } from '../src/session/index.js';
import { BunRelayHost } from '../test05/relay-bun.ts';
import { world } from './world.ts';

const host = new BunRelayHost();
beforeAll(async () => { BunRelayHost.module(); await init(); });
afterAll(async () => { await host.stopAll(); });

test('while a stream host listens a list is refused, and once it stopped the list goes', async () => {
  const w = await world(host);
  try {
    const { session } = w.a.device;
    const receipt = await session.perform({ namespace: 'listening.podcasts', kind: 'follow', payloadJson: JSON.stringify({ id: 'a', url: 'https://example.org/f', title: 'a' }) }, session.observedRevision);
    if (receipt.kind !== 'saved') throw new Error('not kept');
    const ids = [receipt.operationId];
    w.a.startStream();
    await expect(session.sendOnly(ids)).rejects.toMatchObject({ code: 'invalidCommand' });
    w.a.stream.stop();
    w.a.stream.stop();
    const result = await session.sendOnly(ids);
    expect(['sent', 'alreadyThere']).toContain(result.homes[0]!.records[0]!.state);
    expect(session.streamHosts).toBe(0);
  } finally { await w.stop(); }
}, 30_000);
