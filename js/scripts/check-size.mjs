// Every first visit to a web page downloads the browser module, so its size has a budget.
// Usage, after js/scripts/build.sh: node js/scripts/check-size.mjs [MODULE.wasm]
// What to do when it fails, and how to raise a budget: docs/performance.md, "Size of the browser module".
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

/** Bytes: about 5% over what the module took when the budget was last set. */
const budget = { raw: 11_950_000, gzip: 3_650_000 };

const path = process.argv[2] ?? new URL('../dist/wasm/colophon_wasm_bg.wasm', import.meta.url);
const module = readFileSync(path);
const size = { raw: module.length, gzip: gzipSync(module, { level: 9 }).length };
let failed = false;
if (WebAssembly.Module.customSections(new WebAssembly.Module(module), 'name').length > 0) {
  console.error('check-size: the module carries its function names; build it with js/scripts/build.sh');
  failed = true;
}
for (const kind of ['raw', 'gzip']) {
  const over = size[kind] > budget[kind];
  (over ? console.error : console.log)(`check-size: ${kind} ${size[kind]} bytes, budget ${budget[kind]}${over ? ': OVER' : ''}`);
  failed ||= over;
}
if (failed) process.exit(1);
