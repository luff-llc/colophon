// The page of the browser run: the same journeys as under Bun, and what only a browser has (IndexedDB, CryptoKey
// handles kept across a reload, a real WebAuthn ceremony with the PRF extension). The relays are started by the test
// server on request and reached through its same-origin proxy (the relay sends no CORS headers).
import {
  ColophonSession, FetchHomeTransport, glue, IndexedDBMedium, IndexedDBPrivateStore, init, keyIdOf, Library, LibraryFlow, LibraryOutbox, MemoryMedium, mountWebLibrary, PasskeyProvider, requestCheck,
  WebCryptoDeviceSecrets, WebCryptoKeyProvider, WebCryptoKeyStore, type HomeConfiguration, type KeyDescriptor, type PurchaseProof, type WebLibraryScreen,
} from '../../src/session/index.js';
import { withHomeStatus } from '../../src/session/errors.js';
import { privateClaimStore } from '../../src/hosts/index.js';
import { journey, journeys } from '../journey.ts';
import { LIBRARY_TAB, LibraryTab, libraryTab } from './library-tabs.ts';
import { nowPlayingCases, nowPlayingSecondTab, NOW_PLAYING_TAB } from './now-playing.ts';
import { admitted, approveByScan, assert, Device, equal, note, RelayHome, sleep, type RelayHost } from '../support.ts';

const lines: string[] = [];
const failures: string[] = [];
const log = (line: string): void => { lines.push(line); console.log(line); };
const report = { done: false, failures, lines };
(globalThis as unknown as { __colophon: typeof report }).__colophon = report;

const control = async <T>(path: string, body?: unknown): Promise<T> => {
  const response = await fetch(`/control/${path}`, { method: 'POST', body: JSON.stringify(body ?? {}) });
  if (!response.ok) throw new Error(`control ${path}: ${response.status} ${await response.text()}`);
  return await response.json() as T;
};
const host: RelayHost = {
  freePort: async () => (await control<{ port: number }>('port')).port,
  start: async spec => { await control('start', spec); },
  local: port => `${location.origin}/relay/${port}`,
  touchClock: async () => { /* the proxy sets the relay's clock before it forwards */ },
  stopAll: async () => { await control('stop'); },
};

async function run(name: string, body: () => Promise<void>): Promise<void> {
  const started = performance.now();
  try { await body(); log(`PASS ${name} [${Math.round(performance.now() - started)} ms]`); }
  catch (error) { failures.push(name); log(`FAIL ${name}: ${error instanceof Error ? `${error.message}\n${error.stack ?? ''}` : String(error)}`); }
}
const text = (s: string): Uint8Array => new TextEncoder().encode(s);
const rejects = async (promise: Promise<unknown>, check: (error: unknown) => boolean, what: string): Promise<void> => {
  let error: unknown; let threw = false;
  try { await promise; } catch (e) { threw = true; error = e; }
  assert(threw && check(error), () => `${what}: ${threw ? String(error) : 'did not fail'}`);
};
const settle = async (device: { session: ColophonSession }): Promise<boolean> => {
  for (let n = 0; n < 40; n++) {
    if (await device.session.syncNow() && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return true;
    await sleep(150);
  }
  return false;
};

async function main(): Promise<void> {
  await init('/colophon_wasm_bg.wasm');
  log(`engine: ${navigator.userAgent}`);

  for (const [name, history, homes] of journeys) await run(name, () => journey(host, history, homes, log));

  await run('an IndexedDB batch is all or none, survives a reopen, and a second tab cannot make it replace a record', async () => {
    const name = `colophon-test-${crypto.randomUUID()}`;
    const a = await IndexedDBMedium.open(name);
    await a.write([{ path: 'ops/b.json', bytes: text('held') }]);
    await rejects(a.write([{ path: 'ops/a.json', bytes: text('a') }, { path: 'ops/b.json', bytes: text('different') }, { path: 'ops/c.json', bytes: text('c') }]),
      e => (e as { reason?: string }).reason === 'conflict', 'a conflict in the middle refuses the batch');
    await rejects(a.write([{ path: 'ops/ok.json', bytes: text('1') }, { path: '../escape', bytes: text('x') }]), e => (e as { reason?: string }).reason === 'invalidPath', 'a bad path refuses the batch');
    equal(a.listing().map(e => e.path).join(), 'ops/b.json', 'nothing of a refused batch is in memory');
    // A second instance over the same database (another tab) writes a record this instance has not read yet.
    const b = await IndexedDBMedium.open(name);
    equal(b.listing().map(e => e.path).join(), 'ops/b.json', 'nothing of a refused batch is in the database');
    let hinted = 0;
    a.changes(() => { hinted++; });
    const fromB = b.write([{ path: 'ops/z.json', bytes: text('from b') }]);
    // Sent before `a` hears of it: the transaction itself finds the record, and none of this batch is stored.
    const stale = a.write([{ path: 'ops/y.json', bytes: text('y') }, { path: 'ops/z.json', bytes: text('from a') }, { path: 'state/s.json', bytes: text('s') }]);
    await fromB;
    await rejects(stale, e => (e as { reason?: string }).reason === 'conflict', 'the database, not the stale copy, decides');
    for (let n = 0; n < 100 && !a.listing().some(e => e.path === 'ops/z.json'); n++) await sleep(10);
    equal(a.listing().map(e => e.path).join(), 'ops/b.json,ops/z.json', 'the first instance re-read what the second wrote, and holds none of its own refused batch');
    assert(hinted > 0, 'a change in another instance wakes this one');
    await a.write([{ path: 'state/s.json', bytes: text('1') }, { path: 'blobs/chunk', bytes: new Uint8Array(70_000).fill(7) }]);
    await a.write([{ path: 'state/s.json', bytes: text('2') }]);
    a.close(); b.close();
    const again = await IndexedDBMedium.open(name);
    equal(again.listing().map(e => e.path).join(), 'blobs/chunk,ops/b.json,ops/z.json,state/s.json', 'a reopen holds exactly what was committed');
    equal(new TextDecoder().decode(again.read('state/s.json')), '2', 'a replaceable path holds its latest bytes');
    equal(again.readBlob('blobs/chunk').length, 70_000, 'a blob chunk reads back');
    equal(again.readBlob('blobs/none').length, 0, 'a chunk not held is empty');
    again.close();
    await IndexedDBMedium.destroy(name);
  });

  await run('a store made by an earlier page opens, and a tab reads only what was written since it last looked', async () => {
    const name = `colophon-test-${crypto.randomUUID()}`;
    await new Promise<void>((resolve, reject) => {
      const open = indexedDB.open(name, 1);
      open.onupgradeneeded = () => { for (const store of ['records', 'meta']) open.result.createObjectStore(store); };
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction(['records', 'meta'], 'readwrite');
        tx.objectStore('records').put({ b: text('old'), v: 1 }, 'ops/old.json'); tx.objectStore('meta').put(1, 'generation');
        tx.oncomplete = () => { open.result.close(); resolve(); };
      };
    });
    const a = await IndexedDBMedium.open(name), b = await IndexedDBMedium.open(name);
    equal(new TextDecoder().decode(a.read('ops/old.json')), 'old', 'what it held is held');
    await b.write([{ path: 'ops/new.json', bytes: text('new') }]);
    const read = new Set<unknown>();
    const all = IDBIndex.prototype.getAllKeys;
    IDBIndex.prototype.getAllKeys = function (this: IDBIndex, ...args: Parameters<IDBIndex['getAllKeys']>) {
      const request = all.apply(this, args);
      request.addEventListener('success', () => { for (const path of request.result) read.add(path); });
      return request;
    };
    try { await a.reload(); } finally { IDBIndex.prototype.getAllKeys = all; }
    equal([...read].join(), 'ops/new.json', 'only the new row is read');
    equal(a.listing().map(e => e.path).join(), 'ops/new.json,ops/old.json', 'and it holds both');
    a.close(); b.close();
    await IndexedDBMedium.destroy(name);
  });

  await run('a change kept by one page is read by the next, sealed on disk', async () => {
    const name = `colophon-outbox-${crypto.randomUUID()}`;
    const first = new LibraryOutbox(new IndexedDBPrivateStore(name), new WebCryptoDeviceSecrets(`${name}-key`));
    const ticket = await first.add({ namespace: 'notes', kind: 'note.put', payloadJson: '{"id":"a","text":"a private line"}' });
    equal(ticket.fate.kind, 'waiting', 'it is kept');
    first.close();
    const store = new IndexedDBPrivateStore(name);
    const [file] = await store.list('outbox-');
    assert(file !== undefined && !new TextDecoder('latin1').decode(await store.read(file)).includes('private line'), 'nothing readable is on disk');
    const second = new LibraryOutbox(store, new WebCryptoDeviceSecrets(`${name}-key`));
    equal((await second.waiting()).map(item => item.id).join(), ticket.id, 'the next page has it');
    second.close();
  });

  await run('a claim save is a compare-and-set across IndexedDB clients: of many racing from one fence, exactly one is stored', async () => {
    const name = `colophon-claims-${crypto.randomUUID().slice(0, 8)}`;
    const clients = Array.from({ length: 8 }, () => new IndexedDBPrivateStore(name));
    const results = await Promise.all(clients.map((c, k) => privateClaimStore(c, 'cell').save({ claim: `claim-${k}`, fence: { generation: 1, seq: 0 } }, undefined)));
    equal(results.filter(r => r === 'stored').length, 1, 'one save is stored');
    const next = await Promise.all(clients.map((c, k) => privateClaimStore(c, 'cell').save({ claim: `next-${k}`, fence: { generation: 2, seq: 0 } }, { generation: 1, seq: 0 })));
    equal(next.filter(r => r === 'stored').length, 1, 'one save from the held fence is stored');
    const held = await privateClaimStore(clients[0]!, 'cell').load();
    equal(held?.fence.generation, 2, 'the newest fence is held');
    for (const c of clients) await c.close();
  });

  await nowPlayingCases(run, control);

  await run('device keys are non-extractable CryptoKeys that survive a reopen; the sealed-state key is derived, never stored', async () => {
    const store = new WebCryptoKeyStore(`colophon-keys-${crypto.randomUUID()}`);
    const first = await WebCryptoKeyProvider.openOrCreate('member', store);
    const [racedA, racedB] = await Promise.all([WebCryptoKeyProvider.openOrCreate('raced', store), WebCryptoKeyProvider.openOrCreate('raced', store)]);
    equal(await keyIdOf(racedA), await keyIdOf(racedB), 'two opens racing end with one key');
    await store.close();
    const reopened = new WebCryptoKeyStore(store.name);
    const second = await WebCryptoKeyProvider.openOrCreate('member', reopened);
    equal(await keyIdOf(second), await keyIdOf(first), 'the same key after a reopen');
    const pairs = await reopened.read('member');
    assert(pairs && !pairs.signing.privateKey.extractable && !pairs.agreement.privateKey.extractable, 'the stored private keys are non-extractable');
    await rejects(crypto.subtle.exportKey('pkcs8', pairs.signing.privateKey), () => true, 'the browser refuses to export the private key');
    await rejects(crypto.subtle.exportKey('jwk', pairs.agreement.privateKey), () => true, 'the browser refuses to export the agreement key');
    assert((await second.sign(text('x'))).length === 64, 'it signs');
    const secrets = new WebCryptoDeviceSecrets(`colophon-device-${crypto.randomUUID()}`);
    const account = 'a'.repeat(64);
    const k1 = await secrets.key(account); const k2 = await secrets.key(account); const other = await secrets.key('b'.repeat(64));
    const hex = (s: typeof k1): string => s.lend(b => [...b].join(','));
    assert(k1.size === 32 && hex(k1) === hex(k2) && hex(k1) !== hex(other), 'the device key is stable per account and differs between accounts');
    await secrets.remove(account);
    const k3 = await secrets.key(account);
    assert(hex(k3) !== hex(k1), 'a removed device key cannot be made again');
    for (const k of [k1, k2, k3, other]) k.close();
  });

  await run('a browser hides a redirect: nothing is followed and the pass would be abandoned', async () => {
    const transport = new FetchHomeTransport({ allowingLoopbackHttp: true });
    await rejects(transport.send({ method: 'GET', url: `${location.origin}/redirect/head`, headers: [{ name: 'Authorization', value: 'Colophon x' }], body: new Uint8Array(0) }),
      e => (e as { reason?: string }).reason === 'redirected', 'an opaque redirect is refused');
    const reached = await (await fetch('/control/redirect-target-hits', { method: 'POST', body: '{}' })).json() as { hits: number };
    equal(reached.hits, 0, 'the redirect target was never asked');
    await rejects(new FetchHomeTransport().send({ method: 'GET', url: 'http://127.0.0.1:9/head', headers: [], body: new Uint8Array(0) }),
      e => (e as { reason?: string }).reason === 'insecureEndpoint', 'plain http is refused without the testing option');
  });

  await run('a passkey owner (WebAuthn with PRF) creates an account on browser storage, signs in again after a reload, and approves a device', async () => {
    const tag = crypto.randomUUID().slice(0, 8);
    const relay = await RelayHome.make(host, `https://home.test/v1/accounts/passkey-${tag}`);
    const homes = (creating: boolean): HomeConfiguration[] => [{ endpoint: `${relay.base}/`, transport: relay.transport(),
      request: creating ? async account => { await relay.start(account, []); return relay.memberRequest(account); } : undefined }];
    const passkey = await PasskeyProvider.register({ rpId: location.hostname, rpName: 'Colophon test', userName: 'owner' }, {
      create: async options => {
        const credential = await navigator.credentials.create(options);
        assert(credential instanceof PublicKeyCredential, 'the browser returns a public-key credential');
        const response = credential.response as AuthenticatorAttestationResponse;
        const attestation = new Uint8Array(response.attestationObject);
        await rejects(Promise.resolve().then(() => glue.parse_registration(attestation, 'other.example')),
          error => typeof error === 'string' && error.includes('registration RP hash'), 'registration is bound to its RP');
        return credential;
      },
      get: options => navigator.credentials.get(options),
    });
    const descriptor: KeyDescriptor = await passkey.keyDescriptor();
    equal(descriptor.rp, location.hostname, 'registration returns the RP ID');
    equal(descriptor.signing.length, 65, 'registration extracts the uncompressed ES256 public key');
    equal(descriptor.authorityOrigins.join(), location.origin, 'the passkey names this origin as an authority origin');
    assert(descriptor.origins.includes(location.origin), 'an authority origin is also among the origins');
    const names = { medium: `colophon-lib-${tag}`, private: `colophon-private-${tag}`, keys: `colophon-keys-${tag}`, device: `colophon-device-${tag}` };
    const open = async (owner: PasskeyProvider, creating: boolean) => {
      const medium = await IndexedDBMedium.open(names.medium);
      const privateStore = new IndexedDBPrivateStore(names.private); const keyStore = new WebCryptoKeyStore(names.keys); const secrets = new WebCryptoDeviceSecrets(names.device);
      const session = new ColophonSession({ memberLabel: 'Browser', namespaces: ['notes'], medium, privateStore, keys: await WebCryptoKeyProvider.openOrCreate('member', keyStore),
        ownerController: owner, homes: homes(creating), deviceSecrets: secrets, history: 'members' });
      return { session, medium, close: async () => { session.shutdown(); medium.close(); await privateStore.close(); await keyStore.close(); await secrets.close(); } };
    };
    const describe = (s: ColophonSession): string => `${JSON.stringify(s.phase)} ${s.lastError ?? ''} ${JSON.stringify(s.homeIssues)}`;
    const first = await open(passkey, true);
    await first.session.create();
    first.session.stopSync();
    equal(first.session.phase.kind, 'ready', `created with a passkey: ${describe(first.session)}`);
    await note(first.session, 'from the browser');
    assert(await settle(first), () => `the browser syncs with the home: ${describe(first.session)}`);
    const member = first.session.memberId;
    await first.session.flushCheckpoint();
    await first.close();

    // A reload: nothing but the databases and the passkey's public descriptor is carried over.
    const again = await open(new PasskeyProvider(descriptor), false);
    await again.session.restore();
    again.session.stopSync();
    equal(again.session.phase.kind, 'ready', `signed in again: ${describe(again.session)}`);
    equal(again.session.memberId, member, 'the same device key after the reload');
    equal(await admitted(again.session), 1, 'the note is read after the reload');
    equal(again.session.worker.engineForTests()!.run(e => { const i = e.open_info(); const m = i.mode; i.free(); return m; }), glue.OpenMode.Resumed, 'the saved state was resumed');
    // A second device asks; the passkey owner unlocks its PRF slot and signs the approval by assertion.
    const asking = await Device.make({ medium: new MemoryMedium([...again.medium.listing()].filter(e => e.path.startsWith('authority/')).map(e => [e.path, again.medium.read(e.path)] as const)),
      homes: homes(false) });
    await asking.session.restore();
    asking.session.stopSync();
    await approveByScan(asking.session, again.session);
    assert(again.session.members.some(m => m.id === asking.session.memberId), 'the passkey owner approved the second device');
    assert(await settle(again), () => describe(again.session));
    for (let n = 0; n < 20 && asking.session.phase.kind !== 'ready'; n++) { await asking.session.syncNow(); await asking.session.refresh(); await sleep(100); }
    equal(asking.session.phase.kind, 'ready', `the second device learnt its approval: ${asking.describe()}`);
    assert(await settle(asking), () => asking.describe());
    equal(await admitted(asking.session), 1, 'the second device reads the note');
    // Locking drops the engine; unlocking the member is silent (no passkey prompt is needed to read).
    again.session.lock();
    equal(again.session.phase.kind, 'locked', 'locked');
    await again.session.unlock();
    equal(again.session.phase.kind, 'ready', 'unlocked without the passkey');
    asking.close();
    await again.close();
    for (const name of Object.values(names)) await new Promise<void>(resolve => { const r = indexedDB.deleteDatabase(name); r.onsuccess = r.onerror = r.onblocked = () => resolve(); });
  });

  await run('a passkey made on the page is added to the library, and a browser that was only let in changes it with that passkey', async () => {
    const relay = await RelayHome.make(host, `https://home.test/v1/accounts/chosen-${crypto.randomUUID().slice(0, 8)}`);
    const homes: HomeConfiguration[] = [{ endpoint: `${relay.base}/`, transport: relay.transport(), request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }];
    const maker = await Device.make({ homes });
    await maker.session.create(); maker.session.stopSync();
    assert(await settle(maker), () => maker.describe());
    const options = { appName: 'Notes', relyingParty: location.hostname };
    const adding = new LibraryFlow(maker.session, options);
    equal(await adding.passkeys.add(), 'added', `the page's own prompt made a passkey: ${JSON.stringify(adding.state.notice)}`);
    const browser = await Device.make({ homes, medium: maker.medium });
    await browser.session.restore(); browser.session.stopSync();
    await approveByScan(browser.session, maker.session);
    await browser.session.refresh();
    const flow = new LibraryFlow(browser.session, options);
    equal(flow.passkeys.usable.length, 1, 'the passkey may sign from this page');
    equal(await flow.passkeys.use(), true, `the browser has the passkey: ${JSON.stringify(flow.state.notice)}`);
    await flow.keys.remove(await keyIdOf(maker.owner));
    equal(browser.session.libraryKeys.length, 1, `the passkey signed the change: ${JSON.stringify(flow.state.notice)}`);
    await adding.close(); await flow.close(); maker.close(); browser.close();
  });

  await run('the web join screen shows the check of the request it shows', async () => {
    const prefix = `check-${crypto.randomUUID().slice(0, 8)}`;
    const main = document.createElement('main');
    const views: WebLibraryScreen[] = [];
    await mountWebLibrary(main, {
      appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes',
      wasm: new URL('/colophon_wasm_bg.wasm', location.href),
      renderer: {
        screen: view => { views.push(view); return document.createElement('div'); },
        status: () => document.createElement('div'), page: () => document.createElement('div'),
      },
      content: () => { throw new Error('nothing was let in'); },
    });
    views.at(-1)!.address!.onSubmit(`${'a'.repeat(64)} https://home.example`);
    for (let n = 0; n < 200 && views.at(-1)!.id !== 'join.waiting'; n++) await sleep(25);
    const waiting = views.at(-1)!;
    equal(waiting.id, 'join.waiting', 'the request is made');
    const signed = Uint8Array.from(atob(waiting.request!.text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
    const check = requestCheck(signed);
    assert(waiting.lines.some(line => line.includes(check)), () => `no line shows ${check}: ${waiting.lines.join(' | ')}`);
    localStorage.removeItem(`${prefix}.library`);
  });

  await run('starting over asks first while changes wait in this browser', async () => {
    const port = await host.freePort();
    const relay = await RelayHome.make({ ...host, freePort: async () => port }, host.local(port));
    const owner = await Device.make({ history: 'public', homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
      request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await owner.session.create();
    assert(await settle(owner), () => owner.describe());
    const prefix = `over-${crypto.randomUUID().slice(0, 8)}`;
    const views: WebLibraryScreen[] = [];
    let opened = false;
    let over: string[] = [];
    // What goes with the request it posts at the home.
    let named: string | null = null;
    const fetches = globalThis.fetch;
    globalThis.fetch = Object.assign((input: RequestInfo | URL, init?: RequestInit) => {
      const sent = new Request(input, init);
      if (sent.method === 'POST' && sent.url.endsWith('/requests')) named = sent.headers.get('colophon-reads');
      return fetches(input, init);
    }, fetches);
    await mountWebLibrary(document.createElement('main'), {
      appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes',
      wasm: new URL('/colophon_wasm_bg.wasm', location.href),
      renderer: {
        screen: view => { views.push(view); return document.createElement('div'); },
        status: view => { over = view.lines; return document.createElement('div'); }, page: () => document.createElement('div'),
      },
      content: () => { opened = true; return { root: document.createElement('div'), refresh: () => {}, dispose: () => {} }; },
    });
    const at = async (id: string): Promise<WebLibraryScreen> => {
      for (let n = 0; n < 400 && views.at(-1)?.id !== id; n++) await sleep(25);
      equal(views.at(-1)?.id, id, 'the screen shown');
      return views.at(-1)!;
    };
    const press = (view: WebLibraryScreen, id: string): void => view.actions.find(a => a.id === id)!.run();
    const change = (id: string) => ({ namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id, text: id }) });
    views.at(-1)!.address!.onSubmit(`${owner.session.libraryId} ${relay.base}`);

    // While it waits to be let in.
    await at('join.waiting');
    // Its request waits at the home too, where a Don't Allow reaches it, and the screen says when it ends.
    for (let n = 0; n < 400 && !views.at(-1)!.lines[0]!.includes('listed there'); n++) await sleep(25);
    const waiting = views.at(-1)!;
    assert(waiting.lines[0]!.includes('listed there') && waiting.lines.some(line => line.includes('The request ends on ')), () => waiting.lines.join(' | '));
    // It named what it reads there, once the home had said that it takes that.
    equal(named, glue.account_reads_header('Sepia', ''), 'what the app said it reads with its request');
    globalThis.fetch = fetches;
    const library = Library.shared!;
    const early = await library.write(change('early'));
    press(waiting, 'join.startOver');
    const asked = await at('library.startOver');
    assert(asked.lines[0]!.startsWith('One change waits'), () => asked.lines.join(' | '));
    press(asked, 'library.startOver.cancel');
    await at('join.waiting');
    equal(library.outbox.fate(early.id)?.kind, 'waiting', 'the change is still kept');

    // After its access ended.
    const shown = waiting.request!.text.replaceAll('-', '+').replaceAll('_', '/');
    const scanned = await owner.session.scanRequest(Uint8Array.from(atob(shown), c => c.charCodeAt(0)));
    await owner.session.approve(scanned.request, scanned.pairing);
    assert(await settle(owner), () => owner.describe());
    for (let n = 0; n < 400 && !opened; n++) { if (n % 40 === 0) press(views.at(-1)!, 'join.check'); await sleep(50); }
    assert(opened, 'let in');
    equal((await library.outbox.settled(early.id))?.kind, 'applied', 'the change went in');
    // The line over the content says when the home can't take anything, and goes away by itself.
    assert(await settle({ session: library.session! }), 'synced');
    assert(!over.some(line => line.includes('Not synced')), () => over.join(' | '));
    const real = globalThis.fetch;
    globalThis.fetch = Object.assign(async () => new Response('', { status: 500 }), { preconnect: () => {} });
    try { await library.session!.syncNow(); } finally { globalThis.fetch = real; }
    assert(over.some(line => line.startsWith('Not synced since ') && line.includes('Your home isn’t working right now.')), () => over.join(' | '));
    assert(await settle({ session: library.session! }) && !over.some(line => line.includes('Not synced')), () => over.join(' | '));
    // Its home's word: access that ran out is no removal, and a removal holds until the home takes this browser's calls again.
    const refusing = async (result: string): Promise<void> => {
      const { fetch } = globalThis;
      globalThis.fetch = Object.assign(async () => new Response(JSON.stringify({ result }), { status: 403 }), { preconnect: () => {} });
      try { await library.session!.syncNow(); } finally { globalThis.fetch = fetch; }
    };
    const drawn = views.length;
    await refusing('refused:expired');
    equal(views.length, drawn, 'access that ran out is no removal');
    opened = false;
    await refusing('refused:revoked');
    equal(views.at(-1)!.title, 'This browser was removed from your library', 'the home says so');
    globalThis.fetch = Object.assign(async () => { throw new TypeError('Failed to fetch'); }, { preconnect: () => {} });
    try { await library.session!.syncNow(); } finally { globalThis.fetch = real; }
    assert(!opened && views.at(-1)!.id === 'library.denied', 'no answer changes nothing');
    assert(await settle({ session: library.session! }) && opened, 'the home takes it again: the library shows');
    await owner.session.revoke(library.session!.memberId!);
    assert(await settle(owner), () => owner.describe());
    for (let n = 0; n < 40 && library.session!.phase.kind !== 'denied'; n++) { await library.session!.syncNow(); await sleep(100); }
    const denied = await at('library.denied');
    const late = await library.write(change('late'));
    press(denied, 'library.rejoin');
    press(await at('library.startOver'), 'library.startOver.cancel');
    await at('library.denied');
    equal(library.outbox.fate(late.id)?.kind, 'waiting', 'nothing was dropped');
    library.close();
    owner.close();
    localStorage.removeItem(`${prefix}.library`);
  });

  await run('the ways to a library come in order, and Find My Library asks the app’s service with the purchase, and asks the library it names to let this browser in', async () => {
    const prefix = `find-${crypto.randomUUID().slice(0, 8)}`, views: WebLibraryScreen[] = [], main = document.createElement('main');
    const account = 'ab'.repeat(32), home = `${location.origin}/nobody/v1/libraries/${account}`, real = globalThis.fetch, asked: string[] = [];
    let purchase: PurchaseProof | undefined, answer: Response | undefined;
    globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      if (!String(input instanceof Request ? input.url : input).endsWith('/v1/locate')) return real(input, init);
      asked.push(input instanceof Request ? await input.text() : new TextDecoder().decode(init!.body as Uint8Array<ArrayBuffer>));
      if (!answer) throw new TypeError('offline');
      return answer;
    }, { preconnect: () => {} });
    try {
      await mountWebLibrary(main, {
        appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', meetingHome: location.origin, hosted: { origin: 'https://service.example', purchase: async () => purchase },
        wasm: new URL('/colophon_wasm_bg.wasm', location.href),
        renderer: { screen: view => { views.push(view); return document.createElement('div'); }, status: () => document.createElement('div'), page: () => document.createElement('div') },
        content: () => ({ root: document.createElement('div'), refresh: () => {}, dispose: () => {} }),
      });
      const find = async (until: string): Promise<WebLibraryScreen> => {
        const landing = views.at(-1)!;
        landing.actions.find(a => a.id === 'join.findLibrary')!.run();
        for (let n = 0; n < 200 && (views.at(-1)! === landing || views.at(-1)!.id !== until); n++) await sleep(25);
        equal(views.at(-1)!.id, until, 'after Find My Library');
        return views.at(-1)!;
      };
      equal(views.at(-1)!.actions.map(a => a.id).join(), 'join.findLibrary,join.anotherDevice,join.byAddress', 'the purchase first, the address last');
      assert(!views.at(-1)!.address, 'the address has its own screen');
      views.at(-1)!.actions.at(-1)!.run();
      assert(views.at(-1)!.id === 'join.address' && views.at(-1)!.address, 'By Its Address asks for it');
      views.at(-1)!.actions.at(-1)!.run();
      assert((await find('join.landing')).notice.textContent!.includes('no purchase here'), 'no purchase is said');
      equal(asked.length, 0, 'nothing is asked without one');
      purchase = { store: 'site', siteGrant: 'grant' };
      assert((await find('join.landing')).notice.textContent!.includes('Couldn’t look'), 'no answer never says that there is none');
      answer = new Response(JSON.stringify({ found: true, library: account, homes: [home] }));
      await find('join.waiting');
      equal(asked.at(-1)!, '{"proof":{"store":"site","siteGrant":"grant"}}', 'the purchase is passed on as it is');
      const saved = JSON.parse(localStorage.getItem(`${prefix}.library`)!) as { account: string; home: string };
      equal(`${saved.account} ${saved.home}`, `${account} ${home}`, 'it asks the library that was named');
    } finally { globalThis.fetch = real; Library.shared?.close(); localStorage.removeItem(`${prefix}.library`); }
  });

  await run('a home that no longer has the library says so, with Leave This Library, and one that never answered for it is an address to check', async () => {
    const prefix = `gone-${crypto.randomUUID().slice(0, 8)}`, views: WebLibraryScreen[] = [], real = globalThis.fetch;
    const account = 'cd'.repeat(32), home = `${location.origin}/nobody/v1/libraries/${account}`;
    let status = 404;
    const offline = (): never => { throw new TypeError('Failed to fetch'); };
    globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> =>
      String(input instanceof Request ? input.url : input).startsWith(home) ? status === 0 ? offline() : new Response(status === 403 ? '{"result":"refused:revoked"}' : '', { status }) : real(input, init), { preconnect: () => {} });
    try {
      await mountWebLibrary(document.createElement('main'), {
        appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', wasm: new URL('/colophon_wasm_bg.wasm', location.href),
        renderer: { screen: view => { views.push(view); return document.createElement('div'); }, status: () => document.createElement('div'), page: () => document.createElement('div') },
        content: () => { throw new Error('nothing was let in'); },
      });
      const until = async (what: string, is: (view: WebLibraryScreen) => boolean): Promise<WebLibraryScreen> => {
        for (let n = 0; n < 200 && !is(views.at(-1)!); n++) await sleep(25);
        assert(is(views.at(-1)!), () => `${what}: ${views.at(-1)!.id} ${views.at(-1)!.notice.textContent}`);
        return views.at(-1)!;
      };
      views.at(-1)!.address!.onSubmit(`${account} ${home}`);
      const asked = await until('a wrong address keeps the request', v => v.id === 'join.waiting' && v.notice.textContent!.includes('copied the whole line'));
      status = 403;
      asked.actions.find(a => a.id === 'join.check')!.run();
      await until('the home answered', v => v.notice.textContent!.includes('Not let in yet'));
      const drawn = views.length;
      status = 0;
      asked.actions.find(a => a.id === 'join.check')!.run();
      await until('offline, with the last check', v => v.notice.textContent === 'Not online. This browser keeps asking when it’s back. Checked just now.');
      equal(views.length, drawn, 'the code stayed on the screen');
      status = 404;
      asked.actions.find(a => a.id === 'join.check')!.run();
      const gone = await until('the home lost it', v => v.id === 'library.homeGone');
      equal(gone.title, 'Your library’s home no longer has it', 'the title');
      equal(gone.actions.map(a => a.id).join(), 'library.retry,library.problem.leave', 'the ways on');
      status = 403;
      gone.actions[0]!.run();
      await until('it has it again', v => v.id === 'join.waiting');
    } finally { globalThis.fetch = real; Library.shared?.close(); localStorage.removeItem(`${prefix}.library`); }
  });

  await run('a page that can’t open its library says that the home no longer has it only when that home answered for it before', async () => {
    for (const reached of [false, true]) {
      const prefix = `failed-${crypto.randomUUID().slice(0, 8)}`, views: WebLibraryScreen[] = [];
      localStorage.setItem(`${prefix}.library`, JSON.stringify({ id: crypto.randomUUID(), account: 'cd'.repeat(32), home: `${location.origin}/nobody`, ...(reached ? { reached } : {}) }));
      try {
        await mountWebLibrary(document.createElement('main'), {
          appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', wasm: new URL('/colophon_wasm_bg.wasm', location.href),
          renderer: { screen: view => {
            // The first read of the library gets a 404.
            if (view.id === 'join.opening') throw withHomeStatus(new Error('nothing there'), { status: 404 });
            views.push(view); return document.createElement('div');
          }, status: () => document.createElement('div'), page: () => document.createElement('div') },
          content: () => { throw new Error('nothing was let in'); },
        });
        const { id, title, lines, actions } = views.at(-1)!;
        equal(id, 'join.failed', 'it did not open');
        if (reached) equal(title, 'Your library’s home no longer has it', 'the home had it');
        else {
          equal(title, 'Sepia couldn’t open your library', 'the title');
          assert(lines.join().includes('Check that you copied the whole line'), () => lines.join());
          equal(actions.map(a => a.id).join(), 'join.retry,join.startOver', 'the ways on');
        }
      } finally { localStorage.removeItem(`${prefix}.library`); }
    }
  });

  await run('a page that opens offline says that it can’t reach the library, and opens by itself once online', async () => {
    const frame = document.createElement('iframe');
    const told = new Promise<string>(resolve => { window.addEventListener('message', event => { if (event.source === frame.contentWindow) resolve(String(event.data)); }); });
    frame.src = `/?role=${OFFLINE_LAUNCH}`;
    document.body.append(frame);
    try { equal(await Promise.race([told, sleep(20_000).then(() => 'nothing')]), 'library.unreachable library.retry Can’t reach your library yet, then join.landing', 'the screens in order'); }
    finally { frame.remove(); }
  });

  await run('a browser with no address shows a short code, and the device that types it lets it in after the check; it opens again offline', async () => {
    const port = await host.freePort();
    const relay = await RelayHome.make({ ...host, freePort: async () => port }, host.local(port));
    const owner = await Device.make({ history: 'public', memberKind: glue.AccountMemberKind.Device, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
      request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await owner.session.create();
    assert(await settle(owner), () => owner.describe());
    const prefix = `code-${crypto.randomUUID().slice(0, 8)}`;
    const views: WebLibraryScreen[] = [];
    let opened = false, over: string[] = [], page: string[] = [];
    const mount = () => mountWebLibrary(document.createElement('main'), {
      appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', meetingHome: location.origin,
      wasm: new URL('/colophon_wasm_bg.wasm', location.href),
      renderer: {
        screen: view => { views.push(view); return document.createElement('div'); },
        status: view => { over = view.lines; return document.createElement('div'); }, page: view => { page = view.lines; return document.createElement('div'); },
      },
      content: (_session, handle) => { opened = true; handle.page(); return { root: document.createElement('div'), refresh: () => {}, dispose: () => {} }; },
    });
    await mount();
    views.at(-1)!.actions.find(a => a.id === 'join.anotherDevice')!.run();
    for (let n = 0; n < 200 && !views.at(-1)!.shortCode; n++) await sleep(25);
    const flow = new LibraryFlow(owner.session, { appName: 'Sepia', meetingHome: location.origin, transport: new FetchHomeTransport() });
    const asking = await flow.letIn.enterCode(views.at(-1)!.shortCode!.text.toLowerCase());
    assert(asking, () => JSON.stringify(flow.state));
    const waiting = views.at(-1)!;
    equal(waiting.id, 'join.waiting', 'the browser asks the library that answered');
    assert(waiting.lines[0]!.includes('answered this browser’s code'), () => waiting.lines.join(' | '));
    assert(asking.comparesCheck && waiting.lines.some(line => line.includes(asking.check!)), 'both show the same check');
    const compared = await flow.letIn.confirm(asking);
    assert(compared && await flow.letIn.allow(compared), () => JSON.stringify(flow.state));
    assert(await settle(owner), () => owner.describe());
    // Let in, and its own person hasn't compared the check: nothing opens.
    for (let n = 0; n < 400 && views.at(-1)!.id !== 'join.compare'; n++) { if (n % 40 === 0) views.at(-1)!.actions.find(a => a.id === 'join.check')?.run(); await sleep(50); }
    const compares = views.at(-1)!;
    equal(compares.id, 'join.compare', 'the browser asks its own person');
    equal(compares.lines[0], asking.check, 'with the same check');
    assert(!opened && Library.shared!.session!.libraryId === undefined, 'nothing of the library is open');
    compares.actions.find(a => a.id === 'join.check.matches')!.run();
    for (let n = 0; n < 400 && !opened; n++) await sleep(50);
    assert(opened, 'it opens after They Match');
    await flow.close();
    Library.shared!.close();

    // The next load, while no home answers and the session is busy from the start: what this browser keeps is enough.
    const online = globalThis.fetch, { requestJoin } = ColophonSession.prototype;
    opened = false;
    globalThis.fetch = Object.assign(() => new Promise<Response>(() => {}), { preconnect: () => {} });
    ColophonSession.prototype.requestJoin = () => new Promise(() => {});
    try {
      await Promise.race([mount(), sleep(10_000)]);
      assert(opened, () => `it opens again offline, not ${views.at(-1)!.id}`);
      equal(page.join(), 'Not synced yet since you opened Sepia. Changes stay on this browser until it has.', 'its Library section says so');
      equal(over.join(), '', 'and nothing over the content, as nothing is wrong');
    } finally { globalThis.fetch = online; ColophonSession.prototype.requestJoin = requestJoin; }
    Library.shared!.close(); owner.close();
    localStorage.removeItem(`${prefix}.library`);
  });

  for (const match of [true, false]) await run(`the check of a short code is asked again after a reload and in every tab, and ${match ? 'They Match in one opens the library in both, also after a decline' : 'They Don’t Match in one forgets the request in both'}`, async () => {
    const port = await host.freePort();
    const relay = await RelayHome.make({ ...host, freePort: async () => port }, host.local(port));
    const owner = await Device.make({ history: 'public', memberKind: glue.AccountMemberKind.Device, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
      request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await owner.session.create();
    assert(await settle(owner), () => owner.describe());
    const prefix = `tabs-${crypto.randomUUID().slice(0, 8)}`, flow = new LibraryFlow(owner.session, { appName: 'Sepia', meetingHome: location.origin, transport: new FetchHomeTransport() });
    const kept = () => JSON.parse(localStorage.getItem(`${prefix}.library`) ?? 'null') as { id: string; compared?: string; meeting?: string } | null;
    const one = await LibraryTab.open(control, prefix, 'one');
    let two: LibraryTab | undefined;
    try {
      await one.at('join.landing');
      one.press('join.anotherDevice');
      const { shortCode } = await one.at('join.code', view => view.shortCode !== undefined);
      const asking = await flow.letIn.enterCode(shortCode!);
      assert(asking, () => JSON.stringify(flow.state));
      const first = await one.at('join.waiting', view => view.actions.includes('join.check.matches'));
      assert(first.lines.some(line => line.includes(asking.check!) && line.includes('Choose They Match here')), () => first.lines.join(' | '));
      // Another tab, as after a reload: it asks about the same request.
      two = await LibraryTab.open(control, prefix, 'two');
      equal((await two.at('join.waiting', view => view.actions.includes('join.check.matches'))).request, first.request, 'one request in both tabs');
      let review = asking;
      if (match) {
        // Turned down first, then let in all the same: a decline is the home's word, and Check asks the library.
        await flow.letIn.refuse(asking);
        assert(flow.state.notice === undefined, () => JSON.stringify(flow.state));
        for (const tab of [one, two]) { tab.press('join.check'); await tab.at('join.declined'); }
        review = (await flow.letIn.read(first.request!, 'relayed'))!;
      }
      const compared = await flow.letIn.confirm(review);
      assert(compared && await flow.letIn.allow(compared), () => JSON.stringify(flow.state));
      assert(await settle(owner), () => owner.describe());
      one.press('join.check');
      await one.at('join.compare');
      two.press('join.check');
      equal((await two.at('join.compare')).lines[0], asking.check, 'let in, and still asked');
      const attempt = kept()!, before = one.load;
      const databases = async () => (await indexedDB.databases()).filter(d => d.name?.startsWith(`${prefix}-${attempt.id}`)).map(d => d.name);
      const records = await IndexedDBMedium.open(`${prefix}-${attempt.id}-records`);
      equal(records.listing().length, 0, 'nothing of the library is kept');
      records.close();
      if (match) {
        two.press('join.check.matches');
        await two.at('content');
        await one.at('content');
        equal(kept()?.compared, asking.check, 'the answer is kept with the check it was for');
        // An answer that was for another request opens nothing at the next load: the person is asked about this one.
        localStorage.setItem(`${prefix}.library`, JSON.stringify({ ...kept(), compared: 'AAAA AAAA AAAA' }));
        const three = await LibraryTab.open(control, prefix, 'three');
        try {
          equal((await three.at('join.compare')).lines[0], asking.check, 'asked again, with the check of the request that is kept');
          assert(!three.shown.includes('content'), 'nothing opened before the answer');
          three.press('join.check.matches');
          await three.at('content');
          equal(kept()?.compared, asking.check, 'and kept');
        } finally { await three.close(); }
      } else {
        two.press('join.check.differs');
        assert((await two.at('join.landing')).said.startsWith('The two devices didn’t show the same'), () => JSON.stringify(two!.view));
        await one.at('join.landing');
        assert(one.load !== before, 'the other tab shows what is kept now');
        equal(kept(), null, 'the request is forgotten');
        for (const tab of [one, two]) assert(!tab.shown.includes('content'), 'nothing opened');
        // Deleted at the first load that finds no other tab holding them.
        const again = await LibraryTab.open(control, prefix, 'three');
        try { await again.at('join.landing'); equal((await databases()).join(), '', 'its key and all it kept are gone'); } finally { await again.close(); }
      }
    } finally { await one.close(); await two?.close(); await flow.close(); owner.close(); localStorage.removeItem(`${prefix}.library`); }
  });

  await run('leaving in one tab deletes the key and everything kept, in every tab, and says when another tab keeps them', async () => {
    const port = await host.freePort();
    const relay = await RelayHome.make({ ...host, freePort: async () => port }, host.local(port));
    const owner = await Device.make({ history: 'public', memberKind: glue.AccountMemberKind.Device, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
      request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await owner.session.create();
    assert(await settle(owner), () => owner.describe());
    const prefix = `leave-${crypto.randomUUID().slice(0, 8)}`, flow = new LibraryFlow(owner.session, { appName: 'Sepia', meetingHome: location.origin, transport: new FetchHomeTransport() });
    const databases = async () => (await indexedDB.databases()).flatMap(d => d.name?.startsWith(`${prefix}-`) ? [d.name] : []);
    const one = await LibraryTab.open(control, prefix, 'one');
    let two: LibraryTab | undefined, held: IDBDatabase | undefined;
    try {
      await one.at('join.landing');
      one.press('join.anotherDevice');
      const { shortCode } = await one.at('join.code', view => view.shortCode !== undefined);
      const asking = await flow.letIn.enterCode(shortCode!);
      assert(asking, () => JSON.stringify(flow.state));
      // They Match here first, before the other device lets this browser in: it opens by itself then.
      await one.at('join.waiting', view => view.actions.includes('join.check.matches'));
      one.press('join.check.matches');
      await one.at('join.waiting', view => !view.actions.includes('join.check.matches'));
      const compared = await flow.letIn.confirm(asking);
      assert(compared && await flow.letIn.allow(compared), () => JSON.stringify(flow.state));
      assert(await settle(owner), () => owner.describe());
      one.press('join.check');
      await one.at('content');
      assert(!one.shown.includes('join.compare'), 'it is asked once');
      two = await LibraryTab.open(control, prefix, 'two');
      await two.at('content');
      equal((await databases()).length, 4, 'both use one set');

      // This page has the keys open and closes them for nobody, as a tab that stopped running does.
      const keys = (await databases()).find(name => name.endsWith('-keys'))!;
      held = await new Promise<IDBDatabase>((resolve, reject) => { const open = indexedDB.open(keys); open.onsuccess = () => resolve(open.result); open.onerror = () => reject(open.error); });
      one.press('library.leave');
      const { lines: [question] } = await one.at('content', view => view.lines.length > 0);
      assert(question!.includes('Once they are deleted, this browser can’t open your library again without a new approval.') && question!.endsWith('Leaving doesn’t end this browser’s access: to do that, remove it on another of your devices.'), () => question!);
      one.press('library.leave.confirm');
      for (const tab of [one, two]) await tab.at('join.landing', view => view.said === 'Another tab still holds the key and what Sepia kept here. Close Sepia’s other tabs to delete them.');
      equal((await databases()).join(), keys, 'the other tab closed what it had open');
      held.close();
      for (const tab of [one, two]) await tab.at('join.landing', view => view.said === '');
      equal((await databases()).join(), '', 'the key is gone, and no tab made any of it again');
      equal(localStorage.getItem(`${prefix}.discarded`), null, 'nothing is left to delete');
    } finally { held?.close(); await one.close(); await two?.close(); await flow.close(); owner.close(); localStorage.removeItem(`${prefix}.library`); }
  });

  await run('a browser that was removed says so in every tab, says what was never sent, and asks again with a new key that opens the library', async () => {
    const port = await host.freePort();
    const relay = await RelayHome.make({ ...host, freePort: async () => port }, host.local(port));
    // The history is the members' own, so the home only refuses the calls of a browser that was removed.
    const owner = await Device.make({ homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
      request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await owner.session.create();
    assert(await settle(owner), () => owner.describe());
    const prefix = `removed-${crypto.randomUUID().slice(0, 8)}`, key = `${prefix}.library`;
    const kept = () => JSON.parse(localStorage.getItem(key)!) as { id: string; account: string; home: string };
    localStorage.setItem(key, JSON.stringify({ id: crypto.randomUUID(), account: owner.session.libraryId, home: relay.base }));
    /** Lets in the browser that shows `request`; its member ID. */
    const letIn = async (request: string): Promise<string> => {
      const { request: asking, pairing } = await owner.session.scanRequest(Uint8Array.from(atob(request.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)));
      const before = new Set(owner.session.members.map(m => m.id));
      await owner.session.approve(asking, pairing);
      assert(await settle(owner), () => owner.describe());
      return owner.session.members.find(m => !before.has(m.id))!.id;
    };
    const one = await LibraryTab.open(control, prefix, 'one');
    let two: LibraryTab | undefined;
    try {
      const first = await one.at('join.waiting'), member = await letIn(first.request!);
      one.press('join.check');
      await one.at('content');
      two = await LibraryTab.open(control, prefix, 'two');
      await two.at('content');
      one.sync();
      await sleep(1000);

      await owner.session.revoke(member);
      assert(await settle(owner), () => owner.describe());
      one.sync();
      const removed = await one.at('library.denied');
      equal(removed.title, 'This browser was removed from your library', 'the title');
      assert(removed.lines[0]!.startsWith('Your home says that another device removed this browser.'), () => removed.lines.join(' | '));
      equal(removed.actions.join(), 'library.rejoin,library.problem.leave', 'the ways on');
      await two.at('library.denied');
      const attempt = kept(), { load } = one;

      // Nothing that was never sent goes without a word.
      one.write('late');
      await one.at('library.denied', view => view.lines.some(line => line.startsWith('One change waits')));
      one.press('library.rejoin');
      assert((await one.at('library.startOver')).lines[0]!.startsWith('One change waits'), () => JSON.stringify(one.view));
      one.press('library.startOver.cancel');
      await one.at('library.denied');
      equal(kept().id, attempt.id, 'nothing was dropped');
      one.press('library.rejoin');
      await one.at('library.startOver');
      one.press('library.startOver.confirm');

      const again = await one.at('join.waiting', view => view.request !== undefined);
      assert(again.request !== first.request && one.load !== load, 'a new request');
      equal((await two.at('join.waiting')).request, again.request, 'the same one in both tabs');
      equal(kept().account, attempt.account, 'to the same library');
      const next = await letIn(again.request!);
      assert(next !== member, 'with a new key');
      for (const tab of [one, two]) { tab.press('join.check'); await tab.at('content'); }
    } finally { await one.close(); await two?.close(); owner.close(); localStorage.removeItem(key); }
  });

  await run('a page that Back brings back goes on only with the library that is still kept', async () => {
    const prefix = `back-${crypto.randomUUID().slice(0, 8)}`, key = `${prefix}.library`;
    localStorage.setItem(key, JSON.stringify({ id: crypto.randomUUID(), account: 'cd'.repeat(32), home: `${location.origin}/nobody` }));
    const tab = await LibraryTab.open(control, prefix, 'one');
    try {
      await tab.at('join.waiting');
      const { load } = tab;
      tab.back();
      await sleep(500);
      await tab.at('join.waiting');
      equal(tab.load, load, 'nothing changed, so it stays as it was');
      tab.back(key);
      await tab.at('join.landing');
      assert(tab.load !== load, 'the library was left meanwhile: it starts again');
    } finally { await tab.close(); localStorage.removeItem(key); }
  });

  await run('a store that another tab deletes is closed, and never made again', async () => {
    const name = `colophon-deleted-${crypto.randomUUID()}`, account = 'ab'.repeat(32);
    const keys = new WebCryptoKeyStore(`${name}-keys`), files = new IndexedDBPrivateStore(`${name}-files`), secrets = new WebCryptoDeviceSecrets(`${name}-device`);
    await WebCryptoKeyProvider.openOrCreate('member', keys);
    await files.write('a', text('kept'));
    (await secrets.key(account)).close();
    for (const store of ['keys', 'files', 'device']) await IndexedDBMedium.destroy(`${name}-${store}`);
    await rejects(keys.read('member'), () => true, 'the keys');
    await rejects(files.write('b', text('late')), () => true, 'the files');
    await rejects(secrets.key(account), () => true, 'the device key');
    assert(!(await indexedDB.databases()).some(d => d.name?.startsWith(name)), 'nothing was made again');
  });

  await run('a code that was cancelled asks no library, also when it is answered while the home is being asked', async () => {
    const prefix = `cancel-${crypto.randomUUID().slice(0, 8)}`, views: WebLibraryScreen[] = [], real = globalThis.fetch;
    let answered: (() => void) | undefined, asked = 0;
    globalThis.fetch = Object.assign(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = String(input instanceof Request ? input.url : input), method = init?.method ?? 'GET';
      if (!url.includes('/v1/meetings/')) return real(input, init);
      const meeting = { label: 'Sepia on the web', endsMs: Date.now() + 600_000 };
      if (method === 'PUT') return new Response(JSON.stringify(meeting), { status: 201 });
      if (method !== 'GET') return new Response('{}');
      asked++;
      await new Promise<void>(resolve => { answered = resolve; });
      return new Response(JSON.stringify({ ...meeting, answer: { account: 'ab'.repeat(32), home: location.origin, from: 'Someone' } }));
    }, { preconnect: () => {} });
    try {
      await mountWebLibrary(document.createElement('main'), {
        appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', meetingHome: location.origin, wasm: new URL('/colophon_wasm_bg.wasm', location.href),
        renderer: { screen: view => { views.push(view); return document.createElement('div'); }, status: () => document.createElement('div'), page: () => document.createElement('div') },
        content: () => { throw new Error('nothing was let in'); },
      });
      views.at(-1)!.actions.find(a => a.id === 'join.anotherDevice')!.run();
      for (let n = 0; n < 400 && asked === 0; n++) await sleep(25);
      equal(asked, 1, 'the home is being asked');
      views.at(-1)!.actions.find(a => a.id === 'join.code.cancel')!.run();
      answered!();
      await sleep(200);
      equal(views.at(-1)!.id, 'join.landing', 'the first screen stays');
      equal(localStorage.getItem(`${prefix}.library`), null, 'no library is asked');
    } finally { globalThis.fetch = real; }
  });

  await run('every push shows the one notification of a change that waits', async () => {
    const registration = await navigator.serviceWorker.register('/push-worker.js');
    try {
      await navigator.serviceWorker.ready;
      equal(Notification.permission, 'granted', 'the run allows notifications');
      // Seldom, and not at once: Chrome drops a notification that it is asked about before it is on the screen.
      const shown = async (): Promise<(Notification & { renotify?: boolean })[]> => { for (let n = 0; n < 5; n++) { await sleep(1000); const all = await registration.getNotifications(); if (all.length > 0) return all; } return []; };
      await control('push');
      const [notice] = await shown();
      equal([notice?.title, notice?.body].join(' / '), 'A change to your library is waiting / Open the app to see it.', 'its words');
      await control('push');
      const after = await shown();
      equal(after.length, 1, 'a second push replaces it');
      equal(after[0]!.renotify, true, 'and alerts again, as it can be another change');
      notice?.close();
    } finally { await registration.unregister(); }
  });

  await run('a passkey without PRF is refused: there is no fallback secret', async () => {
    await control('authenticator', { prf: false });
    try {
      let outcome = 'registered';
      let provider: PasskeyProvider | undefined;
      try { provider = await PasskeyProvider.register({ rpId: location.hostname, rpName: 'Colophon test', userName: 'no-prf' }); }
      catch (error) { outcome = (error as { outcome?: string }).outcome ?? String(error); }
      if (provider) {
        // An authenticator that does not say at registration: the first PRF evaluation must fail, not invent a secret.
        await rejects(provider.prf(crypto.getRandomValues(new Uint8Array(32))), e => (e as { outcome?: string }).outcome === 'unsupportedHere', 'a PRF evaluation with no output fails');
        const device = await Device.make({ owner: provider });
        await device.session.create();
        assert(device.session.phase.kind !== 'ready', 'an account is not created over a passkey with no PRF');
        device.close();
      } else equal(outcome, 'unsupportedHere', 'registration refuses a passkey with no PRF');
    } finally { await control('authenticator', { prf: true }); }
  });

  await host.stopAll();
}

/** The page in a frame, whose first request for the engine gets no answer. */
const OFFLINE_LAUNCH = 'offline-launch';
async function offlineLaunch(): Promise<void> {
  const views: WebLibraryScreen[] = [], real = globalThis.fetch;
  globalThis.fetch = Object.assign(async () => { throw new TypeError('Failed to fetch'); }, { preconnect: () => {} });
  const mounted = mountWebLibrary(document.createElement('main'), {
    appName: 'Sepia', storagePrefix: `launch-${crypto.randomUUID().slice(0, 8)}`, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', wasm: new URL('/colophon_wasm_bg.wasm', location.href),
    renderer: { screen: view => { views.push(view); return document.createElement('div'); }, status: () => document.createElement('div'), page: () => document.createElement('div') },
    content: () => { throw new Error('nothing was let in'); },
  });
  for (let n = 0; n < 100 && views.length === 0; n++) await sleep(25);
  const [first] = views;
  globalThis.fetch = real;
  window.dispatchEvent(new Event('online'));
  await mounted;
  parent.postMessage(`${first?.id} ${first?.actions.map(a => a.id).join()} ${first?.title}, then ${views.at(-1)?.id}`, location.origin);
}

// The same page opened as a second tab by the now-playing case runs only that tab's part.
const role = new URLSearchParams(location.search).get('role') ?? '';
if (role.startsWith(`${NOW_PLAYING_TAB}.`)) void nowPlayingSecondTab(role.slice(NOW_PLAYING_TAB.length + 1));
else if (role.startsWith(`${LIBRARY_TAB}.`)) void libraryTab(role.slice(LIBRARY_TAB.length + 1));
else if (role === OFFLINE_LAUNCH) offlineLaunch().catch(error => { parent.postMessage(String(error), location.origin); });
else main().catch(error => { failures.push('main'); log(`FAIL main: ${error instanceof Error ? error.stack ?? error.message : String(error)}`); }).finally(() => { report.done = true; });
