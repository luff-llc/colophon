import { withhold } from './attacks/withhold.js';
import { rollback } from './attacks/rollback.js';

const factories = new Map([['withhold', () => withhold], ['rollback', rollback]]);

export function startProxy(upstreamPort, { hostname = '127.0.0.1' } = {}) {
  if (hostname !== '127.0.0.1') throw new Error('loopback required');
  if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) throw new Error('invalid upstream port');
  const active = new Map();
  const fired = Object.fromEntries([...factories.keys()].map(name => [name, 0]));
  const data = Bun.serve({ hostname, port: 0, async fetch(req) {
    const url = new URL(req.url);
    const path = /^\/v1\/libraries\/home(\/.*)$/.exec(url.pathname)?.[1];
    const headers = new Headers(req.headers);
    for (const name of ['host', 'connection', 'transfer-encoding', 'content-length']) headers.delete(name);
    headers.set('accept-encoding', 'identity');
    let response = await fetch(`http://127.0.0.1:${upstreamPort}${url.pathname}${url.search}`, {
      method: req.method, headers, body: req.body, redirect: 'manual', decompress: false,
    });
    for (const attack of [...active.values()]) {
      if (response.status !== 200 || !attack.matches(req.method, path)) continue;
      const replacement = await attack.transform(response);
      if (replacement) {
        fired[attack.name]++;
        response = replacement;
      }
    }
    // A concrete body also gives support_relay's small HTTP/1 reader Content-Length framing.
    const out = new Headers(response.headers);
    for (const key of ['connection', 'transfer-encoding']) out.delete(key);
    const body = req.method === 'HEAD' || [204, 205, 304].includes(response.status) ? null : await response.arrayBuffer();
    return new Response(body, { status: response.status, headers: out });
  } });
  let control;
  try {
    control = Bun.serve({ hostname, port: 0, async fetch(req) {
      if (new URL(req.url).pathname !== '/attacks') return new Response(null, { status: 404 });
      if (req.method === 'PUT') {
        const names = await req.json().catch(() => null);
        if (!Array.isArray(names) || names.some(n => !factories.has(n)) || new Set(names).size !== names.length)
          return new Response('expected distinct registered names', { status: 400 });
        const next = names.map(n => [n, active.get(n) ?? factories.get(n)()]);
        active.clear();
        for (const [name, attack] of next) active.set(name, attack);
      } else if (req.method !== 'GET') return new Response(null, { status: 405 });
      return Response.json({ active: [...active.keys()], fired });
    } });
  } catch (error) {
    data.stop(true);
    throw error;
  }
  return { port: data.port, controlPort: control.port, async stop() {
    await Promise.all([data.stop(true), control.stop(true)]);
  } };
}

if (import.meta.main) {
  const proxy = startProxy(Number(process.argv[2]), { hostname: process.argv[3] });
  console.log(JSON.stringify({ port: proxy.port, controlPort: proxy.controlPort }));
  for await (const _ of Bun.stdin.stream()) { /* parent owns the pipe */ }
  await proxy.stop();
}
