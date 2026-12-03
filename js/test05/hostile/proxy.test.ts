import { expect, test } from 'bun:test';
import { startProxy } from '../../../relay/hostile/proxy.js';

test('reject a non-loopback listener before binding', () => {
  expect(() => startProxy(1, { hostname: '0.0.0.0' })).toThrow('loopback required');
});

test('controls select a suffix fault, count replacements and restore forwarding', async () => {
  const page = { entries: ['fixture'], receipts: [], more: true, fork: false };
  const origin = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: () => Response.json(page) });
  try {
    const proxy = startProxy(origin.port!);
    try {
      const control = `http://127.0.0.1:${proxy.controlPort}/attacks`;
      const data = `http://127.0.0.1:${proxy.port}/v1/libraries/home/authority?after=0`;
      const configure = (names: string[]) => fetch(control, { method: 'PUT', body: JSON.stringify(names) });
      expect(await (await fetch(data)).json()).toEqual(page);
      expect((await configure(['withhold'])).status).toBe(200);
      expect((await configure(['missing'])).status).toBe(400);
      expect(await (await fetch(data)).json()).toEqual({ ...page, entries: [], more: false });
      expect(await (await fetch(control)).json()).toEqual({ active: ['withhold'], fired: { withhold: 1, rollback: 0 } });
      expect((await configure([])).status).toBe(200);
      expect(await (await fetch(data)).json()).toEqual(page);
    } finally { await proxy.stop(); }
  } finally { await origin.stop(true); }
});
