/**
 * File-backed storage for Node and Bun: tests, command-line tools and agents. Not for browsers (`indexeddb.ts`).
 */
import * as fs from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createHash, createPrivateKey, createPublicKey, randomUUID } from 'node:crypto';
import { StorageError } from './errors.js';
import { WebCryptoKeyProvider, type AsyncKeyProvider } from './keys.js';
import { ChangeHints, planBatch, RecordPaths, type MediumEntry, type MediumWrite, type RecordMedium } from './medium.js';
import type { DeviceSecretStore, PrivateStore } from './private.js';
import { SecretBytes, withEntropy } from './secrets.js';

declare const process: { pid: number; kill(pid: number, signal: number): boolean };

/** Test hook: called at each point of a batch where a crash is interesting. Throwing (or killing the process) there simulates one. */
export type FileMediumStep = 'staged' | 'committed' | 'applied' | 'cleaned';
export interface FileMediumOptions { onStep?: (step: FileMediumStep, index?: number) => void }

interface BatchItem { path: string; file: string; sha256: string; size: number }

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

function writeDurably(path: string, bytes: Uint8Array): void {
  const fd = fs.openSync(path, 'wx', 0o600);
  try {
    let at = 0;
    while (at < bytes.length) at += fs.writeSync(fd, bytes, at, bytes.length - at);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}
/** How old a lock that names no process must be before it is taken over. */
const STALE_NAMELESS_LOCK_MS = 5_000;
/** The process ID a lock names (`pid:random`), or 0 when it names none. */
function lockHolderPid(holder: string): number {
  const match = /^([1-9][0-9]{0,9}):./.exec(holder);
  return match ? Number(match[1]) : 0;
}
function lockAgeMs(path: string): number {
  try { return Date.now() - fs.lstatSync(path).mtimeMs; } catch { return 0; }
}
function syncDirectory(path: string): void {
  let fd: number;
  try { fd = fs.openSync(path, 'r'); } catch { return; }
  try { fs.fsyncSync(fd); } catch { /* not every file system syncs a directory */ } finally { fs.closeSync(fd); }
}
function sleep(ms: number): void { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }

/**
 * A folder as the record store. Reads go to the disk. A `write` is published through a journal in
 * `.colophon.nosync/`: every file of the batch is staged and synchronised with a record of the batch, the staging
 * folder is renamed to `commit-…` (the commit point), and only then are the files renamed into place. A failure or a
 * kill before the commit point leaves nothing; after it, the next `listing`, `write` or open completes the batch
 * (a committed batch is never discarded: if it cannot be completed the store is `unavailable`, not partly written).
 * A lock file with its holder's token keeps two processes from publishing at once; a dead holder's lock is taken over
 * (see `locked`).
 */
export class FileMedium implements RecordMedium {
  private readonly journal: string;
  private readonly hints = new ChangeHints();
  private readonly onStep: (step: FileMediumStep, index?: number) => void;

  constructor(readonly root: string, options: FileMediumOptions = {}) {
    this.onStep = options.onStep ?? (() => {});
    this.journal = join(root, '.colophon.nosync');
    fs.mkdirSync(this.journal, { recursive: true });
    this.locked(() => this.recover());
  }

  listing(): MediumEntry[] {
    return this.locked(() => {
      this.recover();
      const out: MediumEntry[] = [];
      const walk = (directory: string, prefix: string): void => {
        for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
          if (entry.name.startsWith('.')) continue;
          const full = join(directory, entry.name); const path = prefix + entry.name;
          if (entry.isSymbolicLink()) throw StorageError.unavailable(`a symbolic link in the record store: ${path}`);
          if (entry.isDirectory()) walk(full, path + '/');
          else if (entry.isFile()) { const s = fs.lstatSync(full); out.push({ path, version: `${s.size}:${s.mtimeMs}` }); }
        }
      };
      try { walk(this.root, ''); } catch (error) {
        throw error instanceof StorageError ? error : StorageError.unavailable('the record store could not be listed', error);
      }
      return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    });
  }

  read(path: string): Uint8Array {
    const bytes = this.held(path);
    if (!bytes) throw StorageError.unavailable(`Missing record: ${path}`);
    return bytes;
  }
  readBlob(path: string): Uint8Array { return this.held(path) ?? new Uint8Array(0); }

  /** The bytes at `path`, or nothing. A path that leaves the root through a symbolic link is refused. */
  private held(path: string): Uint8Array | undefined {
    RecordPaths.validate(path);
    this.settle();
    const full = join(this.root, path);
    if (!fs.existsSync(full)) return undefined;
    try {
      if (fs.realpathSync(full) !== join(fs.realpathSync(this.root), path)) throw StorageError.unavailable(`a symbolic link in the record store: ${path}`);
      const stat = fs.lstatSync(full);
      if (!stat.isFile()) throw StorageError.unavailable(`not a file: ${path}`);
      if (stat.size > RecordPaths.maximumBytes) throw StorageError.limitExceeded();
      return new Uint8Array(fs.readFileSync(full));
    } catch (error) {
      throw error instanceof StorageError ? error : StorageError.unavailable(`Unreadable record: ${path}`, error);
    }
  }

  async write(writes: readonly MediumWrite[]): Promise<void> {
    const wrote = this.locked(() => {
      this.recover();
      const plan = planBatch(writes, path => this.held(path));
      if (plan.length === 0) return false;
      const id = randomUUID();
      const stage = join(this.journal, `stage-${id}`);
      try {
        fs.mkdirSync(stage);
        const items: BatchItem[] = plan.map((write, n) => {
          const file = `${n}.bin`;
          writeDurably(join(stage, file), write.bytes);
          return { path: write.path, file, sha256: sha256(write.bytes), size: write.bytes.length };
        });
        writeDurably(join(stage, 'batch.json'), new TextEncoder().encode(JSON.stringify({ version: 1, items })));
        syncDirectory(stage);
        this.onStep('staged');
      } catch (error) {
        // Before the commit point: nothing is published, the staging folder goes.
        fs.rmSync(stage, { recursive: true, force: true });
        throw error instanceof StorageError ? error : StorageError.unavailable('the batch could not be staged', error);
      }
      const commit = join(this.journal, `commit-${id}`);
      try {
        // A holder that was displaced commits nothing.
        if (!this.holding()) throw new Error('the store\'s lock was lost');
        fs.renameSync(stage, commit);
      } catch (error) {
        fs.rmSync(stage, { recursive: true, force: true });
        throw StorageError.unavailable('the batch could not be committed', error);
      }
      syncDirectory(this.journal);
      // From here the batch is committed: a failure leaves the journal, and the next operation completes it.
      this.onStep('committed');
      this.apply(commit);
      return true;
    });
    if (wrote) this.hints.emit();
  }

  /**
   * A read never sees a batch half applied. While a batch is between its commit point and its last rename, its
   * `commit-…` folder exists: a reader that finds one takes the lock (so it waits for a writer that is still working, in
   * this process or another) and completes the batch before it reads. A reader that cannot get the lock fails as
   * `unavailable`; it is never handed part of a batch. Inside this medium's own locked section nothing is done.
   */
  private settle(): void {
    if (this.token !== undefined) return;
    let committed: boolean;
    try { committed = fs.readdirSync(this.journal, { withFileTypes: true }).some(entry => entry.name.startsWith('commit-')); }
    catch (error) { throw StorageError.unavailable('the record store\'s journal could not be read', error); }
    if (committed) this.locked(() => this.recover());
  }

  /** Completes every committed batch and discards every uncommitted one. */
  private recover(): void {
    for (const entry of fs.readdirSync(this.journal, { withFileTypes: true })) {
      if (entry.name.startsWith('commit-')) this.apply(join(this.journal, entry.name));
      else if (entry.name.startsWith('stage-') || entry.name.startsWith('dead-')) fs.rmSync(join(this.journal, entry.name), { recursive: true, force: true });
    }
  }

  /** Moves a committed batch's files into place. Never deletes the journal of a batch it could not complete. */
  private apply(commit: string): void {
    let items: BatchItem[];
    try {
      const parsed = JSON.parse(new TextDecoder().decode(fs.readFileSync(join(commit, 'batch.json')))) as { items: BatchItem[] };
      items = parsed.items;
      if (!Array.isArray(items)) throw new Error('no items');
    } catch (error) {
      throw StorageError.unavailable('a committed batch has an unreadable record; the store is not partly written, and needs repair', error);
    }
    const parents = new Set<string>();
    items.forEach((item, index) => {
      RecordPaths.validate(item.path);
      const staged = join(commit, item.file); const target = join(this.root, item.path);
      if (fs.existsSync(staged)) {
        fs.mkdirSync(dirname(target), { recursive: true });
        fs.renameSync(staged, target);
        parents.add(dirname(target));
      } else if (!fs.existsSync(target) || sha256(new Uint8Array(fs.readFileSync(target))) !== item.sha256) {
        // All writers recover first. Older bytes at a replaceable path do not prove this move succeeded.
        throw StorageError.unavailable(`a committed batch cannot be completed at ${item.path}; its journal is kept`);
      }
      this.onStep('applied', index);
    });
    for (const parent of parents) syncDirectory(parent);
    fs.rmSync(commit, { recursive: true, force: true });
    syncDirectory(this.journal);
    this.onStep('cleaned');
  }

  /**
   * Runs `body` holding the store's lock: the file `.colophon.nosync/lock`, created exclusively, holding this
   * holder's token (its process ID and a random part), linked into place with its token already written. A lock whose
   * process is dead, or an empty or garbled one older than five seconds, is taken over by renaming it away
   * and checking that what was moved is the dead holder's token; anything else is put back. There is no kernel lock
   * here (Node and Bun have none that is portable), so a live holder can still be displaced in the instant between
   * another process's check and its rename. That is why `holding()` is asked again just before a batch's commit point:
   * a displaced holder commits nothing.
   */
  private locked<T>(body: () => T): T {
    const lock = join(this.journal, 'lock');
    const token = `${process.pid}:${randomUUID()}`;
    const read = (path: string): string | undefined => { try { return new TextDecoder().decode(fs.readFileSync(path)); } catch { return undefined; } };
    for (let attempt = 0; ; attempt++) {
      // The lock appears with its token already in it: written to a private file, then linked into place, which
      // fails if a lock exists. A holder that dies at any point leaves either no lock or a lock that names it.
      const staged = join(this.journal, `lock-${randomUUID()}`);
      let taken = false;
      try { writeDurably(staged, new TextEncoder().encode(token)); fs.linkSync(staged, lock); taken = true; }
      catch { /* held, or being taken */ }
      finally { fs.rmSync(staged, { force: true }); }
      if (taken) break;
      const holder = read(lock);
      const pid = holder === undefined ? 0 : lockHolderPid(holder);
      let alive = pid === process.pid;
      if (!alive && pid > 0) { try { process.kill(pid, 0); alive = true; } catch { alive = false; } }
      // A lock that names no process (empty or garbled, as an older build that died mid-write left it) is stale once
      // it is older than any holder would take to write its token.
      const nameless = holder !== undefined && pid === 0 && lockAgeMs(lock) > STALE_NAMELESS_LOCK_MS;
      if (holder !== undefined && ((pid > 0 && !alive) || nameless)) {
        const grave = join(this.journal, `dead-${randomUUID()}`);
        try { fs.renameSync(lock, grave); } catch { continue; }
        if (read(grave) !== holder) {
          // Not the dead holder's: another process took the lock in between. Give it back unless a third already holds it.
          try { fs.linkSync(grave, lock); } catch { /* someone holds it; the displaced holder finds out in holding() */ }
        }
        fs.rmSync(grave, { force: true });
        continue;
      }
      if (attempt > 400) throw StorageError.unavailable('the record store is in use by another process');
      sleep(5);
    }
    this.token = token;
    try { return body(); } finally {
      this.token = undefined;
      if (read(lock) === token) fs.rmSync(lock, { force: true });
    }
  }
  private token: string | undefined;
  /** Whether this medium still holds the lock it took. */
  private holding(): boolean {
    try { return this.token !== undefined && new TextDecoder().decode(fs.readFileSync(join(this.journal, 'lock'))) === this.token; } catch { return false; }
  }

  changes(listener: () => void): () => void { return this.hints.add(listener); }
}

/** How old an unfinished write must be before it is taken for one whose process was stopped. */
const LEFTOVER_MS = 24 * 60 * 60 * 1000;
/** The name `FilePrivateStore.write` gives a file until it is complete (`SecretDirectory.insert` uses the same shape). */
const UNFINISHED = /^\.[A-Za-z0-9][A-Za-z0-9._-]*\.[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.tmp$/;

/**
 * The private files of one device in a folder; each write is a synchronised sibling renamed into place. A process stopped
 * during a write leaves that sibling, which nothing reads: opening the store removes those that are a day old.
 */
export class FilePrivateStore implements PrivateStore {
  constructor(readonly directory: string) {
    fs.mkdirSync(directory, { recursive: true });
    this.clearUnfinished();
  }
  /** Only tidies: whatever stops it, the store opens. */
  private clearUnfinished(): void {
    let files: ReturnType<typeof fs.readdirSync>;
    try { files = fs.readdirSync(this.directory, { withFileTypes: true }); } catch { return; }
    for (const file of files) {
      if (!file.isFile() || !UNFINISHED.test(file.name)) continue;
      const path = join(this.directory, file.name);
      try { if (Date.now() - fs.lstatSync(path).mtimeMs > LEFTOVER_MS) fs.rmSync(path, { force: true }); } catch { /* another process removed it */ }
    }
  }
  private path(name: string): string {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$/.test(name)) throw StorageError.invalidPath(name);
    return join(this.directory, name);
  }
  async read(name: string): Promise<Uint8Array | undefined> {
    const path = this.path(name);
    if (!fs.existsSync(path)) return undefined;
    return new Uint8Array(fs.readFileSync(path));
  }
  async write(name: string, bytes: Uint8Array): Promise<void> {
    const path = this.path(name);
    const temporary = join(this.directory, `.${name}.${randomUUID()}.tmp`);
    try { writeDurably(temporary, bytes); fs.renameSync(temporary, path); }
    catch (error) { fs.rmSync(temporary, { force: true }); throw StorageError.unavailable(`could not store ${name}`, error); }
    syncDirectory(this.directory);
  }
  async remove(name: string): Promise<void> { fs.rmSync(this.path(name), { force: true }); }
  async list(prefix: string): Promise<string[]> { return fs.readdirSync(this.directory, { withFileTypes: true }).map(file => file.name).filter(name => !name.startsWith('.') && name.startsWith(prefix)).sort(); }
}

function hasCode(error: unknown, code: string): boolean {
  return error instanceof Error && 'code' in error && error.code === code;
}

/** Separate from the session's private cache: only this process's user may access these files. */
/** @internal */
export class SecretDirectory {
  readonly path: string;
  constructor(directory: string) {
    this.path = resolve(directory);
    try { fs.mkdirSync(this.path, { recursive: true, mode: 0o700 }); }
    catch { throw StorageError.unavailable('Could not create the secret directory.'); }
    this.check();
  }

  private check(): void {
    try {
      const stat = fs.lstatSync(this.path);
      if (stat.isDirectory() && (stat.mode & 0o7777) === 0o700) return;
    } catch { /* report a storage error without a platform-specific cause */ }
    throw StorageError.unavailable('Expected a secret directory with mode 0700 and no symbolic link.');
  }

  private checkFile(stat: ReturnType<typeof fs.lstatSync>): void {
    if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600) {
      throw StorageError.unavailable('Expected a regular secret file with mode 0600 and no symbolic link.');
    }
  }

  read(name: string, maximum: number): Uint8Array<ArrayBuffer> | undefined {
    this.check();
    let fd: number;
    try { fd = fs.openSync(join(this.path, name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
    catch (error) {
      if (hasCode(error, 'ENOENT')) return undefined;
      throw StorageError.unavailable('Could not open the secret file without following symbolic links.');
    }
    try {
      const stat = fs.fstatSync(fd);
      this.checkFile(stat);
      if (stat.size > maximum) throw StorageError.unavailable('The secret file has an invalid size.');
      return fs.readFileSync(fd);
    } catch (error) {
      throw error instanceof StorageError ? error : StorageError.unavailable('Could not read the secret file.');
    } finally { fs.closeSync(fd); }
  }

  insert(name: string, bytes: Uint8Array): void {
    this.check();
    const temporary = join(this.path, `.${name}.${randomUUID()}.tmp`);
    try {
      writeDurably(temporary, bytes);
      this.checkFile(fs.lstatSync(temporary));
      // A plain rename can replace the first process's key. Link a fully synced file only if the name is free.
      try { fs.linkSync(temporary, join(this.path, name)); }
      catch (error) { if (!hasCode(error, 'EEXIST')) throw error; }
    } catch (error) {
      throw error instanceof StorageError ? error : StorageError.unavailable('Could not store the secret file.');
    }
    finally {
      fs.rmSync(temporary, { force: true });
      syncDirectory(this.path);
    }
  }

  remove(name: string): void {
    this.check();
    const path = join(this.path, name);
    try { this.checkFile(fs.lstatSync(path)); fs.rmSync(path, { force: true }); }
    catch (error) {
      if (hasCode(error, 'ENOENT')) return;
      throw error instanceof StorageError ? error : StorageError.unavailable('Could not remove the secret file.');
    }
    syncDirectory(this.path);
  }
}

const signingAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const agreementAlgorithm = { name: 'ECDH', namedCurve: 'P-256' } as const;
const memberFile = 'member-keys.bin';

/** One member identity per directory. The live WebCrypto private handles are non-extractable. */
export class FileKeyProvider implements AsyncKeyProvider {
  #keys: WebCryptoKeyProvider;
  private constructor(keys: WebCryptoKeyProvider) { this.#keys = keys; }

  static async openOrCreate(directory: string): Promise<FileKeyProvider> {
    const store = new SecretDirectory(directory);
    let bytes = store.read(memberFile, 1024);
    if (!bytes) {
      const fresh = await FileKeyProvider.generate();
      try { store.insert(memberFile, fresh); } finally { fresh.fill(0); }
      bytes = store.read(memberFile, 1024);
    }
    if (!bytes) throw StorageError.unavailable('The stored member keys are missing.');
    try {
      // Version, big-endian signing length, signing PKCS#8, agreement PKCS#8.
      if (bytes.length < 4 || bytes[0] !== 1) throw StorageError.unavailable('Invalid member key file.');
      const agreementAt = 3 + new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(1);
      if (agreementAt <= 3 || agreementAt >= bytes.length) throw StorageError.unavailable('Invalid member key file.');
      const signing = await FileKeyProvider.importPair(bytes.subarray(3, agreementAt), signingAlgorithm, ['sign'], ['verify']);
      const agreement = await FileKeyProvider.importPair(bytes.subarray(agreementAt), agreementAlgorithm, ['deriveBits'], []);
      return new FileKeyProvider(await WebCryptoKeyProvider.from({ signing, agreement }));
    } catch { throw StorageError.unavailable('Invalid member key file.'); }
    finally { bytes.fill(0); }
  }

  private static async generate(): Promise<Uint8Array> {
    let signing: Uint8Array | undefined;
    let agreement: Uint8Array | undefined;
    try {
      const s = await crypto.subtle.generateKey(signingAlgorithm, true, ['sign', 'verify']);
      signing = new Uint8Array(await crypto.subtle.exportKey('pkcs8', s.privateKey));
      const a = await crypto.subtle.generateKey(agreementAlgorithm, true, ['deriveBits']);
      agreement = new Uint8Array(await crypto.subtle.exportKey('pkcs8', a.privateKey));
      const bytes = new Uint8Array(3 + signing.length + agreement.length);
      bytes[0] = 1;
      new DataView(bytes.buffer).setUint16(1, signing.length);
      bytes.set(signing, 3);
      bytes.set(agreement, 3 + signing.length);
      return bytes;
    } catch { throw StorageError.unavailable('Could not generate member keys.'); }
    finally { signing?.fill(0); agreement?.fill(0); }
  }

  private static async importPair(pkcs8: Uint8Array<ArrayBuffer>, algorithm: EcKeyImportParams,
                                  privateUsages: KeyUsage[], publicUsages: KeyUsage[]): Promise<CryptoKeyPair> {
    const spki = createPublicKey(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });
    return {
      privateKey: await crypto.subtle.importKey('pkcs8', pkcs8, algorithm, false, privateUsages),
      publicKey: await crypto.subtle.importKey('spki', spki, algorithm, true, publicUsages),
    };
  }

  publicKeys(): ReturnType<AsyncKeyProvider['publicKeys']> { return this.#keys.publicKeys(); }
  sign(body: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> { return this.#keys.sign(body, signal); }
  sharedSecret(peer: Uint8Array, signal?: AbortSignal): Promise<SecretBytes> { return this.#keys.sharedSecret(peer, signal); }
  toString(): string { return 'FileKeyProvider'; }
}

/** One 32-byte saved-state key per account, in a process-private directory. */
export class FileDeviceSecrets implements DeviceSecretStore {
  #store: SecretDirectory;
  constructor(directory: string) { this.#store = new SecretDirectory(directory); }

  private name(account: string): string {
    // Hash the account name so arbitrary account strings cannot become paths.
    return `device-secret-${sha256(new TextEncoder().encode(account))}`;
  }

  async key(account: string): Promise<SecretBytes> {
    const name = this.name(account);
    let bytes = this.#store.read(name, 32);
    if (!bytes) {
      withEntropy(32, fresh => this.#store.insert(name, fresh));
      bytes = this.#store.read(name, 32);
    }
    if (bytes?.length === 32) return SecretBytes.adopt(bytes);
    bytes?.fill(0);
    throw StorageError.unavailable('The device secret is missing or has an invalid size.');
  }

  async remove(account: string): Promise<void> { this.#store.remove(this.name(account)); }
}
