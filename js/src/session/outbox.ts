import { SessionError } from './errors.js';
import { tryExclusiveLock, withExclusiveLock } from './locks.js';
import type { DeviceSecretStore, PrivateStore } from './private.js';
import { closedReason, reasonFor, type LibraryReason } from './reasons.js';
import type { ColophonSession } from './session.js';
import type { DomainCommand, ObservedRevision } from './types.js';
import { isAccountFault } from './wasm.js';

/** What became of one change written through the outbox. */
export type OutboxFate =
  /** Kept on this device; it goes into the library as soon as the library can take it. */
  | { kind: 'waiting' }
  /** In the library on this device (a signed operation). Homes receive it on the next exchange. */
  | { kind: 'applied'; operationId: string }
  /** A home has it: an exchange that began after it was applied finished with nothing refused. */
  | { kind: 'sent'; operationId: string }
  /** Never made, for this reason. It stays in `waiting()` until `dismiss`: nothing is dropped silently. */
  | { kind: 'refused'; reason: LibraryReason }
  /** A newer change with the same coalescing key took its place before it was applied (positions). */
  | { kind: 'replaced'; by: string };

export interface OutboxTicket { id: string; fate: OutboxFate }
export interface OutboxChange { id: string; fate: OutboxFate }
/** A change that is not at a home yet, and why. `namespace` and `kind` are empty for a kept change that can't be read. */
export interface OutboxItem {
  id: string; library?: string; namespace: string; kind: string; madeMs: number; fate: OutboxFate;
  /** Why it waits, once something is known to hold it; absent while the library is opening or the exchange is under way. */
  why?: LibraryReason;
}
export interface OutboxOptions {
  /** The library the change is for, when the caller knows it. Absent: the first library it is applied to. */
  library?: string;
  /** Only for a change that reflects what the person saw: refused rather than made over a change since. */
  observed?: ObservedRevision;
  /** Names what the change replaces (an episode's position): a waiting change with the same key gives way to this one. */
  coalescing?: string;
}

interface Entry {
  id: string; seq: number; library?: string; command: DomainCommand; fence?: ObservedRevision; coalesce?: string; madeMs: number;
  state: 'waiting' | 'applied' | 'refused';
  /** The signed operation, written before the store holds it: whether the store does is what says it was applied. */
  operation?: { id: string; path: string };
  appliedMs?: number; reason?: LibraryReason;
}
type Outcome = { result: 'progressed' | 'retry' | 'blocked' | 'skipped'; why?: LibraryReason };
/** An exchange under way: the changes it can carry. */
export interface OutboxExchange { readonly ids: readonly string[] }

const PREFIX = 'outbox-';
const KEY = 'colophon.outbox';
const KEPT_REFUSALS = 256;
const text = new TextEncoder();
const untext = new TextDecoder();
const final = (fate: OutboxFate): boolean => fate.kind !== 'waiting' && fate.kind !== 'applied';

/**
 * The device's outbox (foundation entry `foundation.outbox`), the twin of the Swift and Kotlin `LibraryOutbox`. A write
 * is accepted whenever it is made: before the library is open, offline, while another tab is using it, or while a home
 * refuses. It is kept in the private store before `add` returns, sealed with a key the device keeps
 * (`DeviceSecretStore`), and applied in order once the library can take it. Everyday changes carry no fence: they apply
 * over whatever the library holds then.
 *
 * Every tab of the app shares one outbox. Each change is one file, so adding never waits for another tab; one tab at a
 * time applies them. A change is signed once: its operation is noted before the record store takes it, so a page that
 * closes between the two finds out from the store whether it was applied, and never applies it again.
 *
 * It holds changes for one library: a change made before the library is known is bound to the first one it is applied
 * to, and one made for a library this device no longer has open is refused (`forAnotherLibrary`).
 */
export class LibraryOutbox {
  readonly capacity: number;
  private readonly name: string;
  private key: Promise<CryptoKey> | undefined;
  private readonly files = new Map<string, { file: string; entry: Entry }>();
  private loading: Promise<void> | undefined;
  private stale = true;
  private lastSeq = 0;
  /** Per read of the store under way, the changes this tab wrote or removed since it began: its answer for them is old. */
  private readonly touched = new Set<Set<string>>();
  private readonly fates = new Map<string, OutboxFate>();
  private readonly watchers = new Set<(change: OutboxChange) => void>();
  private readonly channel: BroadcastChannel | undefined;
  private draining: Promise<void> | undefined;
  private again = false;
  private held: LibraryReason | undefined;
  private unsent: LibraryReason | undefined;
  private readonly contexts = new Map<string, () => void>();
  /** Told when another tab added a change, so whoever has the library open applies it. */
  onAdded: (() => void) | undefined;

  /** `name` is the outbox's name across tabs: the private store's own name when it has one. */
  constructor(private readonly store: PrivateStore, private readonly secrets: DeviceSecretStore, options: { name?: string; capacity?: number } = {}) {
    this.name = options.name ?? (store as { name?: string }).name ?? `process-${crypto.randomUUID()}`;
    this.capacity = Math.max(16, options.capacity ?? 4096);
    if (typeof BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel(`colophon-outbox:${this.name}`);
      this.channel.onmessage = event => {
        const message = event.data as { change?: OutboxChange; added?: boolean };
        this.stale = true;
        if (message.change) this.setFate(message.change.id, message.change.fate, false);
        if (message.added) this.onAdded?.();
      };
      (this.channel as { unref?: () => void }).unref?.();
    }
  }

  // Taking changes

  /** Takes `command`, kept on this device before this resolves. A change that can't be kept is `refused`, saying why. */
  async add(command: DomainCommand, options: OutboxOptions = {}): Promise<OutboxTicket> {
    const id = crypto.randomUUID();
    try {
      await this.load();
      if (this.count('waiting') >= this.capacity && !(await this.makeRoom(options))) return this.refuseNew(id, { code: 'tooManyWaiting' });
      const madeMs = Date.now();
      this.lastSeq = Math.max(this.lastSeq + 1, madeMs * 1000);
      const { namespace, kind, payloadJson } = command;
      const entry: Entry = { id, seq: this.lastSeq, library: options.library, command: { namespace, kind, payloadJson }, fence: options.observed, coalesce: options.coalescing, madeMs, state: 'waiting' };
      if (entry.fence) this.keepContext(entry.fence.context);
      await this.write(`${PREFIX}${String(entry.seq).padStart(17, '0')}-${id}`, entry);
    } catch (error) { return this.refuseNew(id, reasonFor(error)); }
    this.setFate(id, { kind: 'waiting' });
    this.channel?.postMessage({ added: true });
    // Only while nobody applies: a change being applied is never replaced. A pass settles the rest itself.
    if (options.coalescing !== undefined) await tryExclusiveLock(this.lock, async () => { await this.reload(); await this.coalesce(); }).catch(() => {});
    return { id, fate: this.fates.get(id) ?? { kind: 'waiting' } };
  }
  private refuseNew(id: string, reason: LibraryReason): OutboxTicket {
    const fate: OutboxFate = { kind: 'refused', reason };
    this.setFate(id, fate);
    return { id, fate };
  }
  /** At capacity only a change that replaces one may come in. */
  private async makeRoom(options: OutboxOptions): Promise<boolean> {
    await this.reload();
    if (this.count('waiting') < this.capacity) return true;
    return options.coalescing !== undefined && this.sorted().some(({ entry }) => entry.state === 'waiting' && !entry.operation && entry.coalesce === options.coalescing && entry.library === options.library);
  }

  /** The last fate known for `id`. */
  fate(id: string): OutboxFate | undefined { return this.fates.get(id); }
  /** How many changes wait to go into the library. */
  async waitingCount(): Promise<number> { await this.fresh(); return this.count('waiting'); }
  /** Every change that is not at a home yet, oldest first, and every refused one until it is dismissed. */
  async waiting(): Promise<OutboxItem[]> {
    await this.fresh();
    return this.sorted().map(({ entry }) => {
      const fate = fateOf(entry);
      const why = fate.kind === 'refused' ? fate.reason : fate.kind === 'waiting' ? this.held : this.unsent;
      return { id: entry.id, ...(entry.library === undefined ? {} : { library: entry.library }), namespace: entry.command.namespace, kind: entry.command.kind, madeMs: entry.madeMs, fate, ...(why ? { why } : {}) };
    });
  }
  /** The person has seen that a change was refused. */
  async dismiss(id: string): Promise<void> {
    await this.fresh();
    const held = this.files.get(id);
    if (held?.entry.state !== 'refused') return;
    await this.remove(held);
    this.announce({ id, fate: fateOf(held.entry) });
  }
  /** Calls `listener` for every change of fate, in this tab or another. Returns the function that stops it. */
  subscribe(listener: (change: OutboxChange) => void): () => void { this.watchers.add(listener); return () => { this.watchers.delete(listener); }; }
  /** Waits until `id` leaves `waiting` (or, with `untilApplied` false, until its fate is final). Undefined for an unknown id. */
  async settled(id: string, options: { untilApplied?: boolean; signal?: AbortSignal } = {}): Promise<OutboxFate | undefined> {
    const done = (fate: OutboxFate): boolean => final(fate) || ((options.untilApplied ?? true) && fate.kind !== 'waiting');
    await this.fresh();
    const known = this.fates.get(id);
    if (!known || done(known) || options.signal?.aborted) return known;
    return new Promise(resolve => {
      const finish = (): void => { stop(); options.signal?.removeEventListener('abort', finish); resolve(this.fates.get(id)); };
      const stop = this.subscribe(change => { if (change.id === id && done(change.fate)) finish(); });
      options.signal?.addEventListener('abort', finish, { once: true });
    });
  }

  // Applying

  /**
   * Applies what waits, in order, into `session`, as far as it can take them now. Resolves when this pass stops: all
   * applied, or the library can't take the next one yet (it is kept, and the next pass starts from it). A call while a
   * pass runs makes that pass look again before it ends.
   */
  drain(session: ColophonSession): Promise<void> {
    this.again = true;
    return this.draining ??= withExclusiveLock(this.lock, () => this.runDrain(session)).finally(() => {
      this.draining = undefined;
      // Asked for again as the pass was ending.
      if (this.again) return this.drain(session);
    });
  }
  private get lock(): string { return `colophon:outbox:${this.name}`; }

  private async runDrain(session: ColophonSession): Promise<void> {
    while (this.again) {
      this.again = false;
      const blocked = await this.pass(session).catch((error: unknown): Outcome => ({ result: 'blocked', why: reasonFor(error) }));
      this.holdFor(blocked?.why);
    }
  }
  /** One look at everything kept. Answers what stopped it, or undefined when all that can be applied is. */
  private async pass(session: ColophonSession): Promise<Outcome | undefined> {
    // Another tab may have applied some meanwhile: what is kept decides, never this tab's memory of it.
    await this.reload();
    for (const { entry } of this.sorted()) {
      if (entry.state !== 'waiting' || !entry.operation) continue;
      const stopped = await this.recover(entry.id, session);
      if (stopped) return stopped;
    }
    await this.coalesce();
    for (const { entry } of this.sorted()) {
      if (entry.state !== 'waiting') continue;
      let outcome: Outcome = { result: 'retry' };
      for (let attempts = 0; attempts < 3 && outcome.result === 'retry'; attempts++) outcome = await this.apply(entry.id, session);
      if (outcome.result === 'blocked' || outcome.result === 'retry') return outcome;
    }
    return undefined;
  }
  private holdFor(why: LibraryReason | undefined): void {
    if (JSON.stringify(why) === JSON.stringify(this.held)) return;
    this.held = why;
    const first = this.sorted().find(({ entry }) => entry.state === 'waiting');
    if (first) this.tell({ id: first.entry.id, fate: { kind: 'waiting' } });
  }

  /** A change signed before a page closed or an attempt failed: applied if the store holds the operation, otherwise waiting as before. */
  private async recover(id: string, session: ColophonSession): Promise<Outcome | undefined> {
    const held = this.files.get(id);
    if (!held?.entry.operation) return undefined;
    if (!session.hasUsableContent || session.libraryId === undefined) return { result: 'blocked', why: closedReason(session.state) };
    if (held.entry.library === session.libraryId && await session.worker.holdsNow(held.entry.operation.path)) await this.applied(id, held.entry.operation.id, session);
    else await this.update(id, { operation: undefined });
    return undefined;
  }

  private async coalesce(): Promise<void> {
    const newest = new Map<string, string>();
    for (const held of this.sorted().reverse()) {
      const { entry } = held;
      if (entry.state !== 'waiting' || entry.coalesce === undefined || entry.operation) continue;
      const key = JSON.stringify([entry.library ?? null, entry.coalesce]);
      const by = newest.get(key);
      if (by === undefined) { newest.set(key, entry.id); continue; }
      await this.remove(held);
      this.announce({ id: entry.id, fate: { kind: 'replaced', by } });
    }
  }

  private async apply(id: string, session: ColophonSession): Promise<Outcome> {
    const stopped = await this.recover(id, session);
    if (stopped) return stopped;
    const entry = this.files.get(id)?.entry;
    if (!entry || entry.state !== 'waiting') return { result: 'progressed' };
    const library = session.libraryId;
    if (!session.hasUsableContent || library === undefined) return { result: 'blocked', why: closedReason(session.state) };
    if (entry.library !== undefined && entry.library !== library) return this.refuse(id, { code: 'forAnotherLibrary' });
    if (entry.fence && entry.fence.context !== session.context) {
      // The tab whose person saw it applies it, while that tab is open.
      if (!this.contexts.has(entry.fence.context) && await this.isOpenElsewhere(entry.fence.context)) return { result: 'skipped' };
      return this.refuse(id, { code: 'changedSinceSeen' });
    }
    try {
      const receipt = await session.performKeeping(entry.command, entry.fence ?? session.observedRevision,
        operation => this.update(id, { library, operation }));
      if (receipt.kind !== 'saved') return { result: 'blocked' };
      await this.applied(id, receipt.operationId, session);
      return { result: 'progressed' };
    } catch (error) {
      const stale = error instanceof SessionError && (error.code === 'staleRevision' || error.code === 'destinationChanged');
      const reason: LibraryReason | undefined = stale ? (entry.fence && { code: 'changedSinceSeen' }) : finalReason(error);
      if (!stale && !reason) return { result: 'blocked', why: closedReason(session.state) ?? reasonFor(error) };
      // The store may have taken the change before this error: refuse it, or make it again, only if it did not.
      const stopped = await this.recover(id, session);
      if (stopped) return stopped;
      if (this.files.get(id)?.entry.state !== 'waiting') return { result: 'progressed' };
      return reason ? this.refuse(id, reason) : { result: 'retry', why: reasonFor(error) };
    }
  }

  private async applied(id: string, operationId: string, session: ColophonSession): Promise<void> {
    const held = this.files.get(id);
    if (!held) return;
    if (session.homesConfigured) await this.update(id, { state: 'applied', appliedMs: Date.now(), operation: { id: operationId, path: held.entry.operation?.path ?? '' }, command: { ...held.entry.command, payloadJson: '' } });
    else await this.remove(held);
    this.announce({ id, fate: { kind: 'applied', operationId } });
  }
  private async refuse(id: string, reason: LibraryReason): Promise<Outcome> {
    await this.update(id, { state: 'refused', reason, operation: undefined });
    this.announce({ id, fate: { kind: 'refused', reason } });
    const refused = this.sorted().filter(({ entry }) => entry.state === 'refused');
    for (const old of refused.slice(0, Math.max(0, refused.length - KEPT_REFUSALS))) await this.remove(old);
    return { result: 'progressed' };
  }

  // Sending

  /** An exchange starts: what it can carry is what this tab's record store holds now. */
  exchangeStarted(session: ColophonSession): OutboxExchange {
    const ids: string[] = [];
    for (const { entry } of this.files.values()) {
      if (entry.state === 'applied' && entry.library === session.libraryId && entry.operation && session.worker.holds(entry.operation.path)) ids.push(entry.id);
    }
    return { ids };
  }
  /** The exchange ended. `why` is what kept a home from taking everything; absent, every change it carried is sent. */
  async exchangeFinished(exchange: OutboxExchange, why?: LibraryReason): Promise<void> {
    this.unsent = why;
    if (why) { for (const id of exchange.ids) { const fate = this.fates.get(id); if (fate) this.tell({ id, fate }); } return; }
    for (const id of exchange.ids) {
      const held = this.files.get(id);
      if (held?.entry.state !== 'applied') continue;
      await this.remove(held);
      this.announce({ id, fate: { kind: 'sent', operationId: held.entry.operation?.id ?? '' } });
    }
  }

  /** Leaving the library on this device: what waits for it goes. */
  removeAll(): Promise<void> {
    return withExclusiveLock(this.lock, async () => {
      await this.reload();
      for (const held of this.sorted()) {
        await this.remove(held);
        if (held.entry.state === 'waiting') this.announce({ id: held.entry.id, fate: { kind: 'refused', reason: { code: 'forAnotherLibrary' } } });
      }
    });
  }
  close(): void {
    this.channel?.close();
    this.onAdded = undefined;
    for (const release of this.contexts.values()) release();
    this.contexts.clear();
  }

  // Whose screen a fenced change belongs to

  private keepContext(context: string): void {
    if (this.contexts.has(context)) return;
    let release = (): void => {};
    const until = new Promise<void>(resolve => { release = resolve; });
    this.contexts.set(context, release);
    void tryExclusiveLock(`colophon:outbox-screen:${context}`, () => until).catch(() => {});
  }
  private async isOpenElsewhere(context: string): Promise<boolean> {
    return !(await tryExclusiveLock(`colophon:outbox-screen:${context}`, async () => {}));
  }

  // Fates

  private setFate(id: string, fate: OutboxFate, prune = true): void {
    this.fates.delete(id); this.fates.set(id, fate);
    if (prune && this.fates.size > 512 + this.files.size) {
      for (const [old, was] of this.fates) { if (final(was) && !this.files.has(old)) { this.fates.delete(old); break; } }
    }
    this.tell({ id, fate });
  }
  private tell(change: OutboxChange): void {
    for (const watcher of [...this.watchers]) { try { watcher(change); } catch { /* a listener's failure is its own */ } }
  }
  private announce(change: OutboxChange): void { this.setFate(change.id, change.fate); this.channel?.postMessage({ change }); }

  // Keeping

  private count(state: Entry['state']): number { let n = 0; for (const { entry } of this.files.values()) if (entry.state === state) n++; return n; }
  private sorted(): { file: string; entry: Entry }[] { return [...this.files.values()].sort((a, b) => a.file < b.file ? -1 : a.file > b.file ? 1 : 0); }

  private sealingKey(): Promise<CryptoKey> {
    const key = this.key ??= (async () => {
      const secret = await this.secrets.key(KEY);
      try { return await secret.lend(bytes => crypto.subtle.importKey('raw', bytes.slice(), 'AES-GCM', false, ['encrypt', 'decrypt'])); } finally { secret.close(); }
    })();
    key.catch(() => { this.key = undefined; });
    return key;
  }
  private async write(file: string, entry: Entry): Promise<void> {
    const key = await this.sealingKey();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: text.encode(file) }, key, text.encode(JSON.stringify(entry))));
    const bytes = new Uint8Array(iv.length + sealed.length);
    bytes.set(iv); bytes.set(sealed, iv.length);
    this.touch(entry.id);
    await this.store.write(file, bytes);
    this.touch(entry.id);
    this.files.set(entry.id, { file, entry });
  }
  private async update(id: string, change: Partial<Entry>): Promise<void> {
    const held = this.files.get(id);
    if (held) await this.write(held.file, { ...held.entry, ...change });
  }
  private async remove(held: { file: string; entry: Entry }): Promise<void> {
    this.touch(held.entry.id);
    await this.store.remove(held.file);
    this.touch(held.entry.id);
    this.files.delete(held.entry.id);
  }
  private touch(id: string): void { for (const ids of this.touched) ids.add(id); }

  private load(): Promise<void> {
    const loading = this.loading ??= this.reload();
    loading.catch(() => { this.loading = undefined; });
    return loading;
  }
  private async fresh(): Promise<void> { if (this.stale) await this.reload(); else await this.load(); }
  private async reload(): Promise<void> {
    this.stale = false;
    const before = [...this.files.keys()], seen = new Set<string>(), touched = new Set<string>();
    this.touched.add(touched);
    try {
      const key = await this.sealingKey();
      for (const file of await this.store.list(PREFIX)) {
        const sealed = await this.store.read(file);
        if (!sealed) continue;
        let entry: Entry;
        try {
          const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sealed.slice(0, 12), additionalData: text.encode(file) }, key, sealed.slice(12));
          entry = JSON.parse(untext.decode(plain)) as Entry;
        } catch {
          entry = unreadable(file);
        }
        seen.add(entry.id);
        this.lastSeq = Math.max(this.lastSeq, entry.seq);
        if (touched.has(entry.id)) continue;
        this.files.set(entry.id, { file, entry });
        const fate = fateOf(entry);
        if (this.fates.get(entry.id)?.kind !== fate.kind) this.setFate(entry.id, fate);
      }
      for (const id of before) if (!seen.has(id) && !touched.has(id)) this.files.delete(id);
    } catch (error) { this.stale = true; throw error; } finally { this.touched.delete(touched); }
  }
}

/**
 * A kept change that can't be opened, such as one sealed with a key this device no longer has: refused, so the person is
 * told, and its file stays until `dismiss`. Only its name says anything: when it was made and its ID.
 */
function unreadable(file: string): Entry {
  const [, seq, id] = /^(\d+)-(.+)$/.exec(file.slice(PREFIX.length)) ?? [];
  return { id: id ?? file, seq: Number(seq ?? 0), command: { namespace: '', kind: '', payloadJson: '' }, madeMs: Math.floor(Number(seq ?? 0) / 1000), state: 'refused', reason: { code: 'storageUnavailable' } };
}

function fateOf(entry: Entry): OutboxFate {
  switch (entry.state) {
    case 'waiting': return { kind: 'waiting' };
    case 'applied': return { kind: 'applied', operationId: entry.operation?.id ?? '' };
    case 'refused': return { kind: 'refused', reason: entry.reason ?? { code: 'invalidChange' } };
  }
}

/** The reason a change will never be made, or undefined when the library may take it later. */
function finalReason(error: unknown): LibraryReason | undefined {
  if (error instanceof SessionError && error.code === 'invalidCommand') return { code: 'invalidChange' };
  if (!isAccountFault(error)) return undefined;
  switch (error.kind) {
    // The key for this part of the library has not arrived yet: the change waits for it.
    case 'Denied': return error.reason === 'unavailable' || error.reason === 'notReadable' ? undefined : { code: 'writeRefused' };
    case 'Refused': return { code: 'writeRefused' };
    case 'Malformed': case 'WrongObject': case 'Bound': return { code: 'invalidChange' };
    default: return undefined;
  }
}
