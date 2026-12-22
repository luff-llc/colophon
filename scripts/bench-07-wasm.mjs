// A fresh Bun process compiles and instantiates the same C-ABI module the relay loads.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const [wasm, out] = process.argv.slice(2);
assert.equal(process.argv.length, 4, 'usage: bench-07-wasm.mjs MODULE.wasm OUT.json');
const bytes = await readFile(wasm);
const start = performance.now();
const module = await WebAssembly.compile(bytes);
const instance = new WebAssembly.Instance(module, {});
const sample = performance.now() - start;

const { colophon_alloc, colophon_free, colophon_home, memory } = instance.exports;
assert.equal(typeof colophon_alloc, 'function');
assert.equal(typeof colophon_free, 'function');
assert.equal(typeof colophon_home, 'function');
assert.ok(memory instanceof WebAssembly.Memory);
assert.ok(Number.isFinite(sample) && sample > 0);
await writeFile(out, JSON.stringify({
  pid: process.pid,
  wasm_bytes: bytes.length,
  wasm_sha256: createHash('sha256').update(bytes).digest('hex'),
  metrics: { wasm_cold_load_ms: { sample, checks: [{ home_abi: 'instantiated' }] } },
}, null, 2) + '\n');
