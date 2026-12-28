// The relay under load, in a process of its own so the driver's work is not counted against it.
// Started by `rush.js`; not a test. Reads one JSON line of options on stdin, starts the relay,
// prints `{"port"}`, then answers each further stdin line `stats` with one JSON line: the CPU
// this process used, the event loop's worst delay and the home module's calls by op, since the
// last `stats`.
import { createInterface } from 'node:readline';
import { startRelay } from '../../relay.js';
import { HomeModule } from '../../home.js';

const lines = createInterface({ input: process.stdin });
const it = lines[Symbol.asyncIterator]();
const options = JSON.parse((await it.next()).value);

const wasm = await HomeModule.load(options.wasm);
const call = wasm.call.bind(wasm);
let calls = new Map();
wasm.call = (request) => {
  const start = performance.now();
  try { return call(request); } finally {
    const s = calls.get(request.op) ?? { n: 0, ms: 0 };
    s.n += 1; s.ms += performance.now() - start;
    calls.set(request.op, s);
  }
};

// The event loop's delay: a 50 ms timer, and how late it ran.
let lagMax = 0;
let expected = performance.now() + 50;
setInterval(() => {
  const now = performance.now();
  lagMax = Math.max(lagMax, now - expected);
  expected = now + 50;
}, 50).unref();

const t0 = options.t0;
const relay = await startRelay({
  port: 0, host: '127.0.0.1', dataDir: options.dataDir, libraries: options.libraries,
  tickMs: options.tickMs, clock: () => options.now + (Date.now() - t0),
  home: { key: options.homeKey, wasm }, limits: options.limits ?? { requestsPerMinute: 0 },
  ...(options.stream ? { stream: options.stream } : {}),
  ...(options.admission ? { admission: options.admission } : {}),
  clientAddress: { header: 'CF-Connecting-IP', trustedPeers: ['127.0.0.1', '::1'] },
});
console.log(JSON.stringify({ port: relay.port }));

let cpu = process.cpuUsage();
let wall = performance.now();
for await (const line of it) {
  if (line === 'stats') {
    const used = process.cpuUsage(cpu);
    const seconds = (performance.now() - wall) / 1000;
    const ops = {};
    for (const [op, s] of [...calls].sort()) ops[op] = { n: s.n, ms: Math.round(s.ms) };
    console.log(JSON.stringify({
      seconds: Number(seconds.toFixed(2)),
      cpuSeconds: Number(((used.user + used.system) / 1e6).toFixed(2)),
      lagMaxMs: Math.round(lagMax),
      rssMB: Math.round(process.memoryUsage().rss / 1e6),
      ops,
    }));
    cpu = process.cpuUsage(); wall = performance.now(); lagMax = 0; calls = new Map();
  } else if (line === 'close') break;
}
await relay.close();
process.exit(0);
