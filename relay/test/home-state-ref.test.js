// The module keeps a state it was sent under a ref; the host sends the ref alone while the
// instance holds it, and the state again when it does not.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HomeModule } from '../home.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const target = process.env.CARGO_TARGET_DIR ?? path.join(here, '../../target');
const wasm = process.env.COLOPHON_HOME_WASM ?? path.join(target, 'wasm32-unknown-unknown/release/colophon_home_wasm.wasm');
const ready = existsSync(wasm);
if (!ready && (process.env.CI || process.env.COLOPHON_REQUIRE_RELAY)) throw new Error(`Home module missing: ${wasm}`);

describe('states named by ref', { skip: ready ? false : 'module not built' }, () => {
  test('each state answers for itself, and a dropped one is sent again', async () => {
    const m = await HomeModule.load(wasm);
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const point = Buffer.from(await crypto.subtle.exportKey('raw', pair.publicKey)).toString('base64');
    const HOME = m.call({ op: 'identity', signing: point }).id;
    const a = m.call({ op: 'init', home: HOME, account: 'ab'.repeat(32) }).state;
    const b = m.call({ op: 'init', home: HOME, account: 'ef'.repeat(32) }).state;
    const account = (state) => m.call({ op: 'status', state, now: 0 }).account;
    assert.equal(account(a), 'ab'.repeat(32));
    assert.equal(account(b), 'ef'.repeat(32));
    assert.equal(account(a), 'ab'.repeat(32));
    assert.equal(m.sentStates, 2, 'each state was sent once');
    // A new instance holds nothing: the state goes again.
    m.instance = null;
    assert.equal(account(b), 'ef'.repeat(32));
    assert.equal(m.sentStates, 3);
    // A ref the instance does not hold is refused as such; `call` then sends the state again.
    assert.throws(() => m.send({ op: 'status', stateRef: 'missing', now: 0 }), (e) => e.unknownState === true);
    m.held.add('s1'); m.instance = new WebAssembly.Instance(m.module, {});
    assert.equal(account(a), 'ab'.repeat(32));
  });
});
