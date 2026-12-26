import { SecretBytes } from './secrets.js';
import { StorageError } from './errors.js';

/**
 * Small private files of one device: the session journal and the engine's sealed saved state. Never synchronised,
 * never shared. `write` replaces a file atomically.
 */
export interface PrivateStore {
  read(name: string): Promise<Uint8Array | undefined>;
  write(name: string, bytes: Uint8Array): Promise<void>;
  remove(name: string): Promise<void>;
  /** The names that start with `prefix`, in order. */
  list(prefix: string): Promise<string[]>;
}

/**
 * A `PrivateStore` that can also replace one file by compare-and-set, linearizable across every client of the same
 * underlying storage (other instances, tabs and processes included; `MemoryPrivateStore` and `IndexedDBPrivateStore`): `update` reads the file, hands it to `decide`, and
 * writes what `decide` returns (nothing when it returns undefined) as one atomic step. `decide` must be synchronous.
 * Resolves with whether it wrote.
 */
export interface AtomicPrivateStore extends PrivateStore {
  update(name: string, decide: (current: Uint8Array | undefined) => Uint8Array | undefined): Promise<boolean>;
}

export class MemoryPrivateStore implements AtomicPrivateStore {
  private readonly files = new Map<string, Uint8Array>();
  async read(name: string): Promise<Uint8Array | undefined> { return this.files.get(name)?.slice(); }
  async write(name: string, bytes: Uint8Array): Promise<void> { this.files.set(name, bytes.slice()); }
  async remove(name: string): Promise<void> { this.files.delete(name); }
  async list(prefix: string): Promise<string[]> { return [...this.files.keys()].filter(name => name.startsWith(prefix)).sort(); }
  async update(name: string, decide: (current: Uint8Array | undefined) => Uint8Array | undefined): Promise<boolean> {
    const next = decide(this.files.get(name)?.slice());
    if (next === undefined) return false;
    this.files.set(name, next.slice());
    return true;
  }
}

/**
 * Where the 32-byte device-held key that seals saved state lives (spec §17.2). A cache key, not an identity: losing it
 * makes the engine replay the history. It must never leave this device. In a browser: `WebCryptoDeviceSecrets`.
 */
export interface DeviceSecretStore {
  /** The key for `account`, created on first use. The caller closes the returned copy. */
  key(account: string): Promise<SecretBytes>;
  remove(account: string): Promise<void>;
}

/** A process-lifetime store for tests and previews. */
export class MemoryDeviceSecrets implements DeviceSecretStore {
  private readonly keys = new Map<string, Uint8Array>();
  async key(account: string): Promise<SecretBytes> {
    let key = this.keys.get(account);
    if (!key) { key = crypto.getRandomValues(new Uint8Array(32)); this.keys.set(account, key); }
    return SecretBytes.adopt(key.slice());
  }
  async remove(account: string): Promise<void> { this.keys.get(account)?.fill(0); this.keys.delete(account); }
}

const text = new TextEncoder();
const untext = new TextDecoder('utf-8', { fatal: true });

/** Small durable state: which account, whether the person left, what was shown. u64 values are decimal strings. */
export class SessionJournal {
  account: string | undefined;
  left = false;
  /** The account was created here and its first setup (homes appointed, this device approved) has not finished. */
  setupPending = false;
  shownSeq = 0n;
  shownTransitions: string[] = [];
  /** Activations above `shownSeq` the person marked seen one by one. */
  seenActivations = new Set<bigint>();
  /** Homes that hold this host's delivery routes (true), or said they offer no registration (false). */
  routes = new Map<string, boolean>();
  /** The person turned on notifications of changes that wait (`turnOnPush`). */
  push = false;
  /** Removal follow-ups the person answered, by activation seq. */
  answeredRemovals = new Set<bigint>();
  /** Changes signed here that no home took, the newest: a note for telling the person when one stands after all. */
  refused: { seq: bigint; digest: string }[] = [];
  /** What this device does by itself and the homes refused (`upkeep`, or a due change's ID): not done again on that head before then. */
  heldOff: { what: string; head: string; until: number; code: string }[] = [];

  encode(): Uint8Array {
    return text.encode(JSON.stringify({
      account: this.account ?? null, left: this.left, setupPending: this.setupPending, shownSeq: this.shownSeq.toString(), shownTransitions: this.shownTransitions,
      seenActivations: [...this.seenActivations].map(String), routes: Object.fromEntries(this.routes), push: this.push,
      answeredRemovals: [...this.answeredRemovals].map(String),
      refused: this.refused.map(r => ({ seq: r.seq.toString(), digest: r.digest })),
      heldOff: this.heldOff,
    }));
  }

  static decode(bytes: Uint8Array): SessionJournal {
    let m: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(untext.decode(bytes));
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
      m = parsed as Record<string, unknown>;
    } catch (error) {
      throw StorageError.unavailable('the session journal is not readable', error);
    }
    const strings = (v: unknown): string[] => Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    const seqs = (v: unknown): bigint[] => strings(v).filter(s => /^[0-9]{1,20}$/.test(s)).map(BigInt);
    const entries = (v: unknown): [string, unknown][] => typeof v === 'object' && v !== null && !Array.isArray(v) ? Object.entries(v) : [];
    const j = new SessionJournal();
    j.account = typeof m.account === 'string' ? m.account : undefined;
    j.left = m.left === true;
    j.setupPending = m.setupPending === true;
    j.shownSeq = typeof m.shownSeq === 'string' && /^[0-9]{1,20}$/.test(m.shownSeq) ? BigInt(m.shownSeq) : 0n;
    j.shownTransitions = strings(m.shownTransitions);
    j.seenActivations = new Set(seqs(m.seenActivations));
    j.routes = new Map(entries(m.routes).filter((e): e is [string, boolean] => typeof e[1] === 'boolean'));
    j.push = m.push === true;
    j.answeredRemovals = new Set(seqs(m.answeredRemovals));
    j.refused = (Array.isArray(m.refused) ? m.refused as unknown[] : []).flatMap(r => {
      const { seq, digest } = Object.fromEntries(entries(r));
      return typeof digest === 'string' && typeof seq === 'string' && /^[0-9]{1,20}$/.test(seq) ? [{ seq: BigInt(seq), digest }] : [];
    });
    j.heldOff = (Array.isArray(m.heldOff) ? m.heldOff as unknown[] : []).flatMap(r => {
      const { what, head, until, code } = Object.fromEntries(entries(r));
      return typeof what === 'string' && typeof head === 'string' && typeof until === 'number' && typeof code === 'string' ? [{ what, head, until, code }] : [];
    });
    return j;
  }
}

/** The sealed state an engine saves between sessions, as plain values. */
export interface SavedStateData { verifier: Uint8Array; checkpoint: Uint8Array; parts: { namespace: string; bytes: Uint8Array }[] }

export interface SavedUpdate extends SavedStateData { kept: string[] }

/** The layout of the files below. Files of another layout are a cache of nothing and are removed. */
const SAVED_FORMAT = 2;

/**
 * The engine's sealed saved state per account, in the private store: one header (`saved-<account>.bin`: the verifier,
 * the checkpoint and which file holds each part) and one file per part, so a save writes the parts that changed and
 * leaves the rest alone. It is sealed under the device key by the core. It is a cache: a part that is gone or fails
 * its seal is ignored by the engine (that part of the history replays), and files this code cannot read are removed.
 */
export class SavedStateCache {
  /** Which file holds each part of the state this engine saved or opened from. */
  private readonly files = new Map<string, Map<string, string>>();
  constructor(private readonly store: PrivateStore) {}
  private stem(account: string): string {
    if (!/^[0-9a-f]{64}$/.test(account)) throw new Error('an account ID is 64 hex');
    return `saved-${account}`;
  }
  async load(account: string): Promise<SavedStateData | undefined> {
    const stem = this.stem(account);
    try {
      const bytes = await this.store.read(`${stem}.bin`);
      let header: SavedHeader | undefined;
      try { header = bytes && decodeSavedHeader(bytes); } catch { /* not a header: removed below */ }
      // The header itself is not sealed. One that names any file but this account's parts is damaged: reading what it
      // names, and removing it at the next save, would reach another file of the store.
      if (header?.parts.some(p => !p.file.startsWith(`${stem}-`) || !p.file.endsWith('.part'))) header = undefined;
      // What no header names is left from a save that did not finish, or from another layout.
      const named = new Set(header ? [`${stem}.bin`, ...header.parts.map(p => p.file)] : []);
      for (const name of await this.store.list(stem)) if (!named.has(name)) await this.store.remove(name);
      if (!header) return undefined;
      const read = await Promise.all(header.parts.map(async p => ({ namespace: p.namespace, bytes: await this.store.read(p.file) })));
      this.files.set(account, new Map(header.parts.map(p => [p.namespace, p.file])));
      return { verifier: header.verifier, checkpoint: header.checkpoint, parts: read.filter((p): p is { namespace: string; bytes: Uint8Array } => p.bytes !== undefined) };
    } catch { return undefined; }
  }
  /** The changed parts are written first, then the header that names them; only then is what it no longer names removed. */
  async save(account: string, state: SavedUpdate): Promise<void> {
    const stem = this.stem(account);
    const before = this.files.get(account) ?? new Map<string, string>();
    const next = new Map<string, string>();
    for (const namespace of state.kept) { const file = before.get(namespace); if (file !== undefined) next.set(namespace, file); }
    for (const part of state.parts) {
      const file = `${stem}-${crypto.randomUUID()}.part`;
      await this.store.write(file, part.bytes);
      next.set(part.namespace, file);
    }
    await this.store.write(`${stem}.bin`, encodeSavedHeader({ verifier: state.verifier, checkpoint: state.checkpoint, parts: [...next].map(([namespace, file]) => ({ namespace, file })) }));
    this.files.set(account, next);
    const named = new Set(next.values());
    for (const file of before.values()) if (!named.has(file)) await this.store.remove(file);
  }
}

export interface SavedHeader { verifier: Uint8Array; checkpoint: Uint8Array; parts: { namespace: string; file: string }[] }

export function encodeSavedHeader(s: SavedHeader): Uint8Array {
  const fields = [s.verifier, s.checkpoint, text.encode(JSON.stringify(s.parts))];
  const out = new Uint8Array(4 + fields.reduce((size, f) => size + 4 + f.length, 0));
  const view = new DataView(out.buffer);
  view.setUint32(0, SAVED_FORMAT);
  let at = 4;
  for (const f of fields) { view.setUint32(at, f.length); out.set(f, at + 4); at += 4 + f.length; }
  return out;
}

/** Undefined: another layout. Throws on bytes that are not a header. */
export function decodeSavedHeader(bytes: Uint8Array): SavedHeader | undefined {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  const int = (): number => { if (at + 4 > bytes.length) throw new Error('short'); const n = view.getUint32(at); at += 4; return n; };
  const field = (): Uint8Array => { const n = int(); if (at + n > bytes.length) throw new Error('short'); const b = bytes.slice(at, at + n); at += n; return b; };
  if (int() !== SAVED_FORMAT) return undefined;
  const verifier = field(), checkpoint = field();
  const parts: unknown = JSON.parse(untext.decode(field()));
  if (!Array.isArray(parts) || !parts.every(p => typeof p?.namespace === 'string' && typeof p.file === 'string')) throw new Error('not a saved header');
  return { verifier, checkpoint, parts: parts as SavedHeader['parts'] };
}
