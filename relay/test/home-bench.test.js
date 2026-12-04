// Fixture setup (outside timing):
// COLOPHON_HOME_BENCH_STATE=/tmp/home-bench.json cargo test --release -p colophon-home-wasm \
//   --lib export_handle_benchmark_fixture -- --ignored
// COLOPHON_HOME_BENCH_STATE=/tmp/home-bench.json bun test test/home-bench.test.js
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { HomeModule } from '../home.js';

const fixture = process.env.COLOPHON_HOME_BENCH_STATE;
test('benchmark stateless and warm stateful record_due', { skip: !fixture }, async () => {
  const { state, now, transitions, pending } = JSON.parse(await readFile(fixture, 'utf8'));
  const wasm = process.env.COLOPHON_HOME_WASM ?? new URL('../../target/wasm32-unknown-unknown/release/colophon_home_wasm.wasm', import.meta.url);
  const module = await HomeModule.load(wasm);
  const { handle } = module.call({ op: 'slot_load', state });
  try {
    const warm = module.call({ op: 'record_due', handle, now });
    assert.equal(warm.state, undefined);
    assert.equal(warm.settled, true);
    const median = (samples) => samples.sort((a, b) => a - b)[Math.floor(samples.length / 2)];
    const timed = (req) => { const start = performance.now(); const result = module.call(req); return [performance.now() - start, result]; };
    const stateless = [];
    const stateful = [];
    // Different clock readings exercise forward-clock reuse, rather than identical-request memoization.
    for (let i = 1; i <= 7; i++) {
      const [a, full] = timed({ op: 'record_due', state, now: now + i });
      const [b, cached] = timed({ op: 'record_due', handle, now: now + i });
      delete full.state;
      assert.deepEqual(cached, full);
      stateless.push(a); stateful.push(b);
    }
    const a = median(stateless); const b = median(stateful);
    console.log(JSON.stringify({ transitions, pending, stateBytes: JSON.stringify(state).length,
      statelessMedianMs: a, statefulMedianMs: b, speedup: a / b,
      statelessMs: stateless, statefulMs: stateful }));
  } finally { module.call({ op: 'slot_unload', handle }); }
});
