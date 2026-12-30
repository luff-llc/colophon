import { BatchInterruption, ChangeRefused, HomeNeedsUpdateError, HomeTransportError, LeavesBehindError, ProvisionRefusal, raceAbort, SessionError, StorageError, throwIfAborted, UPDATE_TO_WRITE, WouldTakeBack, withHomeStatus, type LeftBehind } from './errors.js';
import { ColophonEngine, listed, type Identity } from './engine.js';
import type { ExchangeFault } from './records.js';
import { base64url, descriptorView, KeyCustody, keyDescriptorOf, keyIdOf, toPrfAnswers, toSignatures, type AsyncKeyProvider } from './keys.js';
import { withoutCatalog, type CatalogNamespace } from './library-catalog.js';
import { withExclusiveLock } from './locks.js';
import type { MediumEntry, RecordMedium } from './medium.js';
import { AskedOnce } from './passkey.js';
import { SavedStateCache, SessionJournal, type SavedUpdate } from './private.js';
import type {
  AccountDenial, AccountMember, AccountStop, CallNeed, Controller, Created, EpochAgreement, ExchangeStep, HistoryReport, Home, KeyDescriptor, LostChange, Notices, Policy,
  PrfRequest, RemovalFollowUp, Report, RequestInfo, SealedSeed, SigningStep, SlotInfo, Standing, Status, Store, UnlockInput, Written, NamespaceRevision, HttpRequest,
} from './records.js';
import type { PushHome } from './web-push.js';
import { closeAll, withEntropy } from './secrets.js';
import { FetchHomeTransport, homeRefusal, HomeLimits, type HomeAnswer, type HomeIssue, type HomeProblem, type HomeRequest, type HomeTransport } from './transport.js';
import {
  ConfiguredHome, emptyNotices, noDuties, noticesFrom, phaseUsable, samePhase, SessionRefusal,
  type AccessRequest, type AddedRecord, type ApprovalStart, type DomainCommand, type HomeFault, type HomeSend, type HostDuties, type LibraryRenewal, type RecordSend, type RemovalCard, type RouteState, type Suggestion,
  type LinkedPerson, type SessionConfiguration, type SessionNotices, type RelayedRequest, type ScannedRequest, type SessionPhase, type SessionSnapshot, type WriteReceipt,
  type ServiceGrant, type ServiceTerms, waitingChange, type WaitingChange, type WaitingRow, type ChangeOptions, type LibraryReader,
} from './types.js';
import { glue, isAccountFault, makeFault, plain } from './wasm.js';

const NOTHING = new Uint8Array(0);
/** What a library keeps for its owner's own devices, and a session here writes. */
const OWNERS: ReadonlySet<string> = new Set(['library', 'library.translations']);
const methodName = (m: glue.HttpMethod): 'GET' | 'POST' | 'PUT' => m === glue.HttpMethod.Get ? 'GET' : m === glue.HttpMethod.Post ? 'POST' : 'PUT';
const base = (text: string): string => text.endsWith('/') ? text.slice(0, -1) : text;
const trimSlashes = (text: string): string => text.replace(/^\/+|\/+$/g, '');

/** Receipt envelopes count toward the download budget, never the page cursor. */
class HistoryPages {
  private after = 0;
  private bytes = 0;
  private readonly objects: Uint8Array[] = [];

  path(): string { return glue.account_history_page_path(BigInt(this.after)); }

  append(body: Uint8Array): boolean {
    type Envelope = { bytes: Uint8Array };
    const page = plain<{ entries: Envelope[]; receipts: Envelope[]; more: boolean }>(glue.account_history_page(body));
    if (page.more && !page.entries.length) throw makeFault('Malformed', 'malformed', 'The history page made no progress.');
    for (const entry of [...page.entries, ...page.receipts]) {
      this.bytes += entry.bytes.length;
      if (this.objects.length >= 2 ** 18 || this.bytes > 256 * 1024 * 1024) throw makeFault('Unavailable', 'unavailable', 'The history exceeds the download bounds.');
      this.objects.push(entry.bytes);
    }
    this.after += page.entries.length;
    return !page.more;
  }

  envelopes(): glue.ByteString[] { return this.objects.map(bytes => new glue.ByteString(bytes)); }
}

/**
 * Asks the core for something it refuses while nothing is signed yet: `Malformed` is then what the caller asked for, not a
 * fault of the library, so the session stays as it was.
 */
function refusable<T>(ask: () => T): T {
  try { return ask(); } catch (error) {
    if (isAccountFault(error) && error.kind === 'Malformed') throw new SessionError('invalidCommand', { message: error.detail, cause: error });
    throw error;
  }
}

/** Starts putting a waiting change in force. A refusal that taking it as signed would not meet is about what it would take back. */
function beginEnact(e: glue.AccountEngine, id: string, asSigned: boolean): glue.AccountAction {
  if (!asSigned) {
    try { return e.begin_law_enact(id, NOTHING); } catch (error) {
      if (!(isAccountFault(error) && error.kind === 'Malformed')) throw error;
      refusable(() => e.begin_law_enact_as_signed(id, NOTHING)).free();
      throw new WouldTakeBack(error);
    }
  }
  return refusable(() => e.begin_law_enact_as_signed(id, NOTHING));
}

/** One operation at a time, in arrival order, across awaits. */
class Gate {
  private tail: Promise<void> = Promise.resolve();
  run<T>(body: () => Promise<T>): Promise<T> {
    const result = this.tail.then(body);
    this.tail = result.then(() => {}, () => {});
    return result;
  }
}

class HomeProblemError extends Error {
  constructor(readonly problem: HomeProblem) { super(problem.kind); this.name = 'HomeProblemError'; }
}

/** A change of the library, by its place in the history and its entry's digest. */
type NotedChange = { seq: bigint; digest: string };
type OfferResult = { refused?: string; stores: Store[]; dropped: NotedChange[] };
/** The library before someone's writing ends: the engine, its head and the homes that keep it. */
interface FinalReview { device: ColophonEngine; head: string; homes: Set<string> }
/** An exchange that sends only these records (operation IDs), and what it says of them, also when it throws. */
export interface OnlyThese { records: readonly string[]; homes: HomeSend[]; begun: boolean }
interface OwnerSweep { engine: ColophonEngine; custody: KeyCustody; id: string; settled: Set<string> }

/** The home's history has more, and the engine could take none of it. It sends that home nothing until it can. */
const stopsAtHistory = (fault: ExchangeFault): boolean => fault.kind === glue.ExchangeFaultKind.NoProgress && fault.feed === 'authority';
/** It stops there because this version can't read an entry that the library's own keys signed: an update may. */
export const cannotReadHistory = (fault: ExchangeFault): boolean => stopsAtHistory(fault) && fault.code === 'newerFormat';

export interface ExchangeResult {
  passes: number; faults: HomeFault[]; issues: HomeIssue[]; changed: boolean; unauthorized: boolean;
  /** A pass could not finish because of a bound, routing failure or outstanding request. */
  failed: boolean;
  /** The account is stopped (a final layout raise this device verified, spec §1 "A stop"): no pass runs, and a pass that
   *  brought the stop in ended there. Not a failure. */
  stopped?: boolean;
  /** A transport was offline, a home was unavailable or it asked us to retry later. */
  homeUnavailable?: boolean;
  /** Set while a home that asked for time is waited for. */
  wait?: HomeWait;
}

/** The homes that asked for time (`Retry-After`), as an exchange left them. */
export interface HomeWait {
  /** How long until the soonest of them may be asked again. */
  inMs: number;
  /** No other home can be asked before then. */
  everyHome: boolean;
  /** A home that was asked something failed. False when the only thing amiss is one still waited for since an earlier exchange. */
  failed: boolean;
}

/**
 * The wait before the exchange that follows a failed one: a backoff, twice as long each time up to a minute, and never before
 * the time a home asked for. The backoff still grows under it, so a home that says "in two seconds" for an hour is not asked
 * every two seconds. While another home can be asked, its next poll comes no later for the busy one, however often that failed.
 */
export function retrySync(failures: number, jitter: number, wait: HomeWait | undefined, pollMs: number): number {
  const backoff = Math.min(60, 2 ** Math.max(0, failures - 1)) * jitter * 1000;
  if (!wait) return backoff;
  const next = Math.max(backoff, wait.inMs);
  return wait.everyHome ? next : Math.min(next, pollMs);
}

/** Each lock a key that changes the library opens, as the keys it takes together. */
const ownerSlots = (engine: ColophonEngine): string[][] => {
  const active = plain<Controller[]>(engine.run(e => e.controllers())).filter(c => !c.suspended && !c.provisional);
  const owners = active.filter(c => c.roles.includes(glue.ControllerRole.Control));
  return plain<SlotInfo[]>(engine.run(e => e.slots())).map(s => s.controllers.map(c => c.id))
    .filter(ids => ids.every(id => active.some(c => c.id === id)) && ids.some(id => owners.some(c => c.id === id)));
};
/** The place in the library's history of the last change in what is sent to a home's `/authority`; undefined where it can't be read. */
function lastSent(sent: Uint8Array): bigint | undefined {
  try {
    const { entries } = JSON.parse(new TextDecoder().decode(sent)) as { entries: { body: string }[] };
    return BigInt((JSON.parse(atob(entries.at(-1)!.body)) as { seq: number }).seq);
  } catch { return undefined; }
}
/** A change that adds the key `id` and does nothing else that can be told from here. */
const addsOnly = (c: WaitingChange, id: string): boolean => c.addsKeys.length === 1 && c.addsKeys[0]!.id === id && !c.recovery && !c.endsWriting && !c.homes
  && [c.admits, c.removes, c.widens, c.dropsKeys, c.homeEndpoints].every(list => list.length === 0);
const waitingChanges = (engine: ColophonEngine): WaitingChange[] =>
  (JSON.parse(engine.run(e => e.law_waiting_json())) as WaitingRow[]).map(waitingChange);

/**
 * Every engine call, key ceremony, store operation and HTTP request of a session. The gate serialises complete
 * operations across awaits, including a passkey prompt and the persistence of the stores a finish returned: the
 * engine is never ahead of the store when another operation reads it. A port of the Swift and Kotlin `SessionWorker`,
 * with the same names.
 *
 * Cancellation is by `AbortSignal` and is checked only between steps. What must not be cut in half has no check inside
 * it: a finish and the persistence of its stores, an exchange answer and its stores, `record_due` and its stores, and
 * the abort of a pass.
 */
export class SessionWorker {
  readonly homes: ConfiguredHome[];
  readonly libraryNamespaces: string[];
  readonly access: ('read' | 'write')[];
  private readonly gate = new Gate();
  private memberKeys: AsyncKeyProvider;
  private chosenOwner: AsyncKeyProvider | undefined;
  private engine: ColophonEngine | undefined;
  private memberCustody: KeyCustody | undefined;
  accountId: string | undefined;
  memberId: string | undefined;
  private journal = new SessionJournal();
  private journalLoaded = false;
  private lockedFlag = false;
  /** Up to where each home took the changes offered to it since it last synced: `homes_hold` learns that only with a sync. */
  private readonly took = new Map<string, bigint>();
  private revision = 0;
  private lastRevisions: Record<string, bigint> = {};
  private lastPhase: SessionPhase = { kind: 'opening' };
  private readonly cache: SavedStateCache;
  /** Aborted by `lock`: every key ceremony in flight ends, so a prompt nobody answers never holds the session. */
  private ceremonies = new AbortController();
  /** Owner engines open right now (each lives for one owner operation), so `lock` locks them too. */
  private readonly openOwners = new Set<ColophonEngine>();
  /** Blob writers in use (each holds an epoch key), so `lock` frees them too. */
  private readonly openWriters = new Set<{ free(): void }>();
  /** The longest one exchange with one home may take (tests shorten it). */
  exchangeTimeMs: number;

  constructor(readonly configuration: SessionConfiguration) {
    this.homes = (configuration.homes ?? []).map(h => new ConfiguredHome(h));
    this.libraryNamespaces = configuration.libraryNamespaces ?? configuration.namespaces;
    this.access = configuration.access ?? ['read', 'write'];
    this.memberKeys = configuration.keys;
    this.cache = new SavedStateCache(configuration.privateStore);
    this.exchangeTimeMs = configuration.exchangeTimeMs ?? HomeLimits.exchangeTimeMs;
  }

  private get nowMs(): number { return (this.configuration.now ?? Date.now)(); }
  get storage(): RecordMedium { return this.configuration.medium; }
  private gated<T>(body: () => Promise<T>): Promise<T> { return this.gate.run(body); }
  /** The signal of an operation that may wait on a person: the caller's, and the session's lock. */
  private waiting(signal?: AbortSignal): AbortSignal { return signal ? AbortSignal.any([signal, this.ceremonies.signal]) : this.ceremonies.signal; }

  // Storage

  private async loadJournal(): Promise<void> {
    if (this.journalLoaded) return;
    const bytes = await this.configuration.privateStore.read('session.json');
    this.journal = bytes ? SessionJournal.decode(bytes) : new SessionJournal();
    this.journalLoaded = true;
  }
  private saveJournal(): Promise<void> { return this.configuration.privateStore.write('session.json', this.journal.encode()); }

  /** Persists the stores of one finished step, all or none. If the store refuses, the engine is ahead of it: discard it. */
  private async persist(stores: readonly Store[], on?: ColophonEngine, before?: (stores: readonly Store[]) => Promise<void>): Promise<void> {
    if (stores.length === 0) return;
    try {
      await before?.(stores);
      await this.storage.write(stores.map(s => ({ path: s.path, bytes: s.bytes })));
    } catch (error) {
      if (on && on !== this.engine) on.discard(); else { this.engine?.discard(); this.engine = undefined; }
      throw error;
    }
  }
  /** Persists a finish's stores in the same step as the finish (`ColophonEngine.execute`). */
  private persistOn(owner?: ColophonEngine): (written: Written) => Promise<void> {
    return written => owner ? this.keep(written.stores, owner) : this.persist(written.stores);
  }
  /**
   * Persists what the owner's key signed, once the homes were offered the changes of the library in it (spec §17.5
   * "Homes first"): every later change goes on from the one before, so one that is kept and that no home takes would stop
   * them all. Where they refuse it, nothing they refused is kept and the owner's engine, which holds it, ends.
   * `automatic`: nobody asked for it, so nobody is told that it was made after all.
   */
  private async keep(stores: readonly Store[], owner: ColophonEngine, automatic = false): Promise<void> {
    try {
      const homes = plain<Home[]>(owner.run(e => e.homes()));
      // The further of the two for each home: either one can be behind.
      const synced = new Map((this.engine?.run(e => e.homes_hold()) ?? []).map(h => [h.home, h.seq]));
      const known = homes.flatMap(({ id }) => {
        const [a, b] = [synced.get(id) ?? 0n, this.took.get(`${owner.account} ${id}`) ?? 0n];
        const seq = a > b ? a : b;
        return seq > 0n ? [new glue.HomeHolds(id, seq)] : [];
      });
      const offer = owner.run(e => e.offer_change(stores.map(s => new glue.Store(s.path, s.bytes)), known));
      let result: OfferResult;
      try {
        await this.note(automatic ? [] : plain<NotedChange[]>(offer.changes()));
        const ask = this.asksHomes(owner, homes);
        for (let request = offer.next(); request; request = offer.next()) offer.answered((await ask(request)).answer);
        result = plain(offer.end());
      } finally { offer.free(); }
      await this.settle(result, owner);
    } catch (error) { owner.discard(); throw error; } // It holds what is not stored.
  }
  /**
   * Sends the library's home the change `owner` just signed where it counts only once the home has recorded it, and stores it
   * with the home's receipt. The owner's engine never syncs, so nothing else would send it. `stores` is what else it made:
   * copies the change relies on, stored first, whatever the home says.
   */
  private async recordAtHome(owner: ColophonEngine, stores: readonly Store[]): Promise<void> {
    try {
      const waiting = plain<NotedChange[]>(owner.run(e => e.recording_changes()));
      if (waiting.length === 0) return;
      await this.persist([...stores], owner);
      await this.note(waiting);
      const ask = this.asksHomes(owner, plain<Home[]>(owner.run(e => e.homes())));
      let kept = false;
      for (let request = owner.run(e => e.recording_request()); request; request = owner.run(e => e.recording_request())) {
        const { sent, answer } = await ask(request);
        if (!sent) {
          await this.forget(this.noted); // No home can have it.
          throw new ChangeRefused(kept ? 'partly' : 'notSent');
        }
        const result = plain<OfferResult>(owner.run(e => e.recorded(answer)));
        if (kept && result.refused !== undefined) result.refused = 'partly';
        await this.settle(result, owner, plain<NotedChange[]>(owner.run(e => e.recording_changes())));
        kept = true;
      }
    } catch (error) { owner.discard(); throw error; }
  }
  /** Sends one request after another, each unless its home can't be asked now (`sent`), all within `HomeLimits.offerTimeMs`, and heeds a home that asks to wait, whatever becomes of the change. */
  private asksHomes(owner: ColophonEngine, homes: readonly Home[]): (request: glue.HttpRequest) => Promise<{ sent: boolean; answer: glue.HttpAnswer | undefined }> {
    const ends = AbortSignal.timeout(HomeLimits.offerTimeMs);
    return async asked => {
      const { home, method, url, headers, body } = plain<HttpRequest>(asked);
      const named = homes.find(h => h.id === home);
      const target = named && this.transportFor(named);
      let answer: HomeAnswer | undefined;
      let sent = false;
      if (target?.isAllowed && !this.retryFor(home) && !ends.aborted) {
        sent = true;
        // However it fails, the home may have it.
        answer = await raceAbort(target.transport.send({ method: methodName(method), url, headers, body }, ends), ends).catch(() => undefined);
      }
      const { code, retryAfterSeconds } = (answer && homeRefusal(answer)) ?? {};
      // A home that can't read the change yet defers that one upload, and the sync says so: the rest goes on.
      if (retryAfterSeconds !== undefined && code !== 'newerFormat') {
        this.retry.set(home, { until: this.nowMs + retryAfterSeconds * 1000, denied: false,
          problem: code?.startsWith('refused:') ? { kind: 'remoteCallRefused', code, retryAfterSeconds } : { kind: 'homeUnavailable', retryAfterSeconds } });
      }
      const last = answer?.status === 200 ? lastSent(body) : undefined;
      if (last !== undefined) this.took.set(`${owner.account} ${home}`, last);
      return { sent, answer: answer && new glue.HttpAnswer(answer.status, answer.headers.map(h => new glue.Header(h.name, h.value)), answer.body) };
    };
  }
  /** Stores what became of a change the homes were asked to take. One they refused stays noted, as they may have it, and so do those that wait. */
  private async settle(result: OfferResult, owner: ColophonEngine, waiting: readonly NotedChange[] = []): Promise<void> {
    const { refused, stores, dropped } = result;
    await this.persist(stores, owner);
    await this.forget(this.noted.filter(n => ![...dropped, ...waiting].some(c => c.digest === n.digest)));
    if (refused !== undefined) throw new ChangeRefused(refused);
  }
  /**
   * Remembers these changes before a home is asked to take them: if this device stops before the answer is stored, or a home
   * that refused one has it after all, only this tells the person that it was made (`refused_stands`).
   */
  private async note(changes: readonly NotedChange[]): Promise<void> {
    this.noted = changes;
    if (changes.length === 0) return;
    await this.loadJournal();
    this.journal.refused = [...this.journal.refused, ...changes].slice(-64);
    await this.saveJournal();
  }
  /** These are stored, so the library itself tells of them. */
  private async forget(changes: readonly NotedChange[]): Promise<void> {
    if (changes.length === 0) return;
    this.noted = this.noted.filter(n => !changes.includes(n));
    this.journal.refused = this.journal.refused.filter(r => !changes.some(c => c.digest === r.digest));
    await this.saveJournal();
  }
  private noted: readonly NotedChange[] = [];
  /** What this device does by itself that the homes refused on this head. They would refuse it again with every sync. */
  private heldOff(engine: ColophonEngine): { what: string; until: number; code: string }[] {
    if (this.journal.heldOff.length === 0) return [];
    const head = engine.run(e => e.head_digest()), now = this.nowMs;
    return this.journal.heldOff.filter(h => h.head === head && h.until > now && h.until <= now + HomeLimits.holdOffMs);
  }
  /** The code to tell the person. Another device's change that came first (`fork`) is settled by the next sync, unless it stays. */
  private toldHeldOff(engine: ColophonEngine): string | undefined { return this.heldOffToTell(engine)[0]?.code; }
  private heldOffToTell(engine: ColophonEngine): { what: string; code: string }[] {
    const settling = this.nowMs + HomeLimits.holdOffMs - HomeLimits.forkSettlesMs;
    return this.heldOff(engine).filter(h => h.code !== 'fork' || h.until <= settling);
  }
  private async holdOff(what: string, engine: ColophonEngine, { refusal: code }: ChangeRefused): Promise<void> {
    const head = engine.run(e => e.head_digest());
    this.journal.heldOff = [...this.journal.heldOff.filter(h => h.head === head && h.what !== what), { what, head, until: this.nowMs + HomeLimits.holdOffMs, code }];
    await this.saveJournal();
  }

  // Opening

  restore(): Promise<SessionSnapshot> { return this.gated(() => this.reconcile()); }
  refresh(): Promise<SessionSnapshot> { return this.gated(() => this.reconcile()); }

  /**
   * Locks at once, whatever holds the gate: the member engine and every open owner engine are locked (their keys and
   * opened plaintext overwritten) and every key ceremony in flight is aborted, without waiting for the operation in
   * flight, which then fails as `Locked` or `cancelled`. Synchronous: nothing can delay it.
   */
  lock(): SessionSnapshot {
    this.lockedFlag = true;
    const engine = this.engine;
    this.engine = undefined;
    engine?.lock();
    for (const owner of [...this.openOwners]) owner.lock();
    this.openOwners.clear();
    // A blob writer holds an epoch key: freed now, so it encrypts nothing more (`blobWriter` refuses a freed one).
    for (const writer of [...this.openWriters]) { try { writer.free(); } catch { /* already finished */ } }
    this.openWriters.clear();
    this.ceremonies.abort(new SessionError('cancelled'));
    this.ceremonies = new AbortController();
    return this.snapshot({ kind: 'locked' });
  }
  unlock(): Promise<SessionSnapshot> { return this.gated(() => { this.lockedFlag = false; return this.reconcile(); }); }
  /**
   * A blob writer the session can end. `use` runs one call on it and refuses (`Locked`) once the session was locked or
   * the writer released; `release` frees it.
   */
  blobWriter(writer: glue.AccountBlobWriter): { use<T>(body: (writer: glue.AccountBlobWriter) => T): T; release(): void } {
    if (this.lockedFlag) { try { writer.free(); } catch { /* freed */ } throw makeFault('Locked', 'locked', 'the session was locked'); }
    this.openWriters.add(writer);
    return {
      use: body => {
        if (!this.openWriters.has(writer)) throw makeFault('Locked', 'locked', 'the session was locked while a blob was being stored');
        return body(writer);
      },
      release: () => { if (this.openWriters.delete(writer)) { try { writer.free(); } catch { /* finished */ } } },
    };
  }
  private tracked(owner: ColophonEngine): ColophonEngine {
    if (this.lockedFlag) { owner.lock(); throw makeFault('Locked', 'locked', 'the session was locked'); }
    this.openOwners.add(owner);
    return owner;
  }
  private release(owner: ColophonEngine): void { owner.lock(); this.openOwners.delete(owner); }

  private async reconcile(signal?: AbortSignal): Promise<SessionSnapshot> {
    await this.loadJournal();
    if (this.journal.left) return this.snapshot({ kind: 'noLibrary' });
    if (this.lockedFlag) return this.snapshot({ kind: 'locked' });
    const entries = this.storage.listing();
    if (!entries.some(e => e.path.startsWith('authority/'))) {
      // Stopped before the library itself was written: there is none, and the next create starts afresh.
      if (this.journal.account !== undefined && !this.journal.setupPending) throw StorageError.unavailable('Selected library is unavailable');
      return this.snapshot({ kind: 'noLibrary' });
    }
    try {
      if (!this.engine) await this.openEngine(entries, signal); else await this.refreshEngine(entries, signal);
    } catch (error) {
      if (isAccountFault(error) && error.kind === 'NewerFormat') { this.engine?.discard(); this.engine = undefined; return this.snapshot({ kind: 'updateRequired' }); }
      if (isAccountFault(error) && error.kind === 'Integrity') { this.engine?.discard(); this.engine = undefined; }
      throw error;
    }
    return this.build();
  }

  private discoverAccount(entries: readonly MediumEntry[]): string {
    const medium = this.storage;
    const objects = (prefix: string): glue.ByteString[] => entries.filter(e => e.path.startsWith(prefix)).map(e => new glue.ByteString(medium.read(e.path)));
    const pending = [...objects('transitions/'), ...objects('vetoes/'), ...objects('receipts/')];
    const report = plain<HistoryReport>(glue.account_verify_history(new glue.AuthorityObjects(objects('authority/'), pending, objects('heads/')), BigInt(this.nowMs)));
    // A history that stops at a final layout raise still names its account: the engine opens it, stopped (spec §1).
    if (report.kind === glue.StatusKind.NewerFormat && report.account === undefined) throw makeFault('NewerFormat', report.code, report.detail ?? '');
    if (report.account === undefined) throw makeFault('Malformed', report.code, report.detail ?? "the library's history does not verify");
    return report.account;
  }

  private async openEngine(entries: readonly MediumEntry[], signal?: AbortSignal): Promise<void> {
    const account = this.journal.account ?? this.discoverAccount(entries);
    const keyId = await keyIdOf(this.memberKeys);
    this.memberId = keyId;
    this.memberCustody = await KeyCustody.of([this.memberKeys]);
    const saved = await this.cache.load(account);
    const key = await this.configuration.deviceSecrets.key(account);
    let opened: ColophonEngine;
    try {
      opened = this.named(ColophonEngine.open({ medium: this.storage, listing: this.storage.listing(), identity: { kind: 'member', id: keyId }, account,
        namespaces: this.libraryNamespaces, saved, deviceKey: key, nowMs: this.nowMs }));
    } finally { key.close(); }
    if (this.lockedFlag) { opened.lock(); throw makeFault('Locked', 'locked', 'the session was locked while it opened'); }
    this.engine = opened; this.accountId = account;
    // A member that is not approved yet holds no keys; the records can still be read and the exchange can still bring
    // the approval in. A member opens its epoch shares in `unlockIfPossible`.
    if (plain<Standing>(opened.run(e => e.me())).kind !== glue.StandingKind.Member) plain(opened.run(e => e.load()));
    if (this.journal.account === undefined) { this.journal.account = account; await this.saveJournal(); }
    await this.unlockIfPossible(signal, saved !== undefined);
  }

  private async refreshEngine(entries: readonly MediumEntry[], signal?: AbortSignal): Promise<void> {
    const engine = this.engine;
    if (!engine) return;
    // A stopped account reads nothing new (spec §1 "A stop"): what it held when the stop was verified stays readable.
    if (this.isStopped(engine)) return;
    plain(engine.run(e => e.advance(BigInt(this.nowMs))));
    plain(engine.run(e => e.refresh(listed(entries))));
    for (const written of plain<Written[]>(engine.run(e => e.record_due()))) await this.persist(written.stores);
    await this.unlockIfPossible(signal);
  }

  /** The member engines whose records are loaded (by a finished unlock, or by `load` when there was nothing to unlock). */
  private readonly memberOpened = new WeakSet<ColophonEngine>();
  /**
   * A member opens its epoch shares with its own agreement key: at first, and whenever new epochs were sealed to it.
   * Opened from a saved state (`fromSaved`) it opens the keys only: the first rows come from the saved folds, and the
   * records load after (`finishDeferredLoad`).
   */
  private async unlockIfPossible(signal?: AbortSignal, fromSaved = false): Promise<void> {
    const engine = this.engine; const custody = this.memberCustody;
    if (!engine || !custody) return;
    if (plain<Standing>(engine.run(e => e.me())).kind !== glue.StandingKind.Member) return;
    const agreements = plain<EpochAgreement[]>(engine.run(e => e.begin_unlock_epochs()));
    if (agreements.length === 0) {
      // A revoked member (or a member with no readable namespaces) has no shares. The core still requires load before
      // notices and the exchange; no finish-unlock will do it (as in the Swift and Kotlin sessions).
      if (!this.memberOpened.has(engine)) { plain(engine.run(e => e.load())); this.memberOpened.add(engine); }
      return;
    }
    const answers = await custody.answerEpochs(agreements, this.waiting(signal));
    if (fromSaved && !this.memberOpened.has(engine)) engine.unlockEpochsBeforeLoad(answers); else engine.finishUnlockEpochs(answers);
    this.memberOpened.add(engine);
  }

  /** The library opened from this device's saved copy and its records are still to load. */
  get hasDeferredLoad(): boolean { return this.engine?.loadIsDeferred ?? false; }
  /** Loads the records an early unlock left for later. Undefined: nothing was left. */
  finishDeferredLoad(): Promise<SessionSnapshot | undefined> {
    return this.gated(async () => {
      const engine = this.engine;
      if (!engine?.loadIsDeferred) return undefined;
      plain(engine.run(e => e.load()));
      return this.build();
    });
  }

  /** Seals and stores the engine's saved state (inside the gate). A stopped account's saved state carries the stop as a floor. */
  private async persistSaved(engine: ColophonEngine, account: string, forNextOpen = false): Promise<void> {
    plain(engine.run(e => e.verify_batch(128n)));
    const state = plain<SavedUpdate>(engine.run(e => withEntropy(32, seed => forNextOpen ? e.save_for_next_open(seed) : e.save(seed))));
    await this.cache.save(account, state);
  }
  /**
   * Saves what the next open resumes from. `forNextOpen` also reseals every fold that is behind, so that open answers
   * its first rows without loading. While the load is deferred there is nothing to save: nothing changed since.
   */
  saveCheckpoint(forNextOpen = false): Promise<void> {
    return this.gated(async () => {
      const engine = this.engine; const account = this.accountId;
      if (!engine || account === undefined || (this.lastPhase.kind !== 'ready' && this.lastPhase.kind !== 'stopped') || engine.loadIsDeferred) return;
      await this.persistSaved(engine, account, forNextOpen);
    });
  }

  // Snapshot

  private snapshot(phase: SessionPhase, more: Partial<Omit<SessionSnapshot, 'phase' | 'revision'>> = {}): SessionSnapshot {
    const revisions = more.namespaceRevisions ?? {};
    const sameRevisions = Object.keys(revisions).length === Object.keys(this.lastRevisions).length
      && Object.entries(revisions).every(([k, v]) => this.lastRevisions[k] === v);
    if (!samePhase(phase, this.lastPhase) || !sameRevisions) this.revision++;
    this.lastPhase = phase; this.lastRevisions = revisions;
    return { phase, revision: this.revision, namespaceRevisions: revisions, libraryId: this.accountId, memberId: this.memberId,
      members: more.members ?? [], libraryKeys: more.libraryKeys ?? [], libraryOwnerSlots: more.libraryOwnerSlots ?? [], requests: more.requests ?? [], notices: more.notices ?? emptyNotices, homes: more.homes ?? [], duties: more.duties ?? noDuties,
      setupPending: this.journal.setupPending && phase.kind !== 'noLibrary', testLibraryEndsMs: more.testLibraryEndsMs, cannotFollowSinceMs: more.cannotFollowSinceMs };
  }

  private cannotFollowSince(engine: ColophonEngine): number | undefined {
    const ms = engine.run(e => e.cannot_follow_since());
    return ms === undefined ? undefined : Number(ms);
  }
  /** Who follows the library, as its homes last heard. */
  readers(): LibraryReader[] { return JSON.parse(this.requireEngine().run(e => e.readers_json())) as LibraryReader[]; }
  /** Tells the engine which app it runs in, for the homes' notes of who follows the library. */
  private named(engine: ColophonEngine): ColophonEngine {
    engine.run(e => {
      e.set_app(this.configuration.appName ?? '', this.configuration.appVersion ?? '');
      // A browser notes no earlier keys, and has no list to pick from.
      e.keep_unsent_of([]);
    });
    return engine;
  }

  /** The signed end of a test library in the history `engine` verified (core `test_copy_expiry`), if it has one. */
  private testLibraryEnd(engine: ColophonEngine): number | undefined {
    const ms = engine.run(e => e.test_copy_expiry_ms());
    return ms === undefined ? undefined : Number(ms);
  }

  /**
   * The stopped phase (spec §1 "A stop"): only from the verified status. What the device holds stays readable as of the
   * stop (revisions are published for the namespaces this member may read); no notices or duties are computed: a
   * stopped reader answers no question of currency, and the host builds nothing.
   */
  private async stoppedSnapshot(engine: ColophonEngine, stop: AccountStop, standing: Standing): Promise<SessionSnapshot> {
    // The moment the stop is verified it is persisted (the sealed saved state carries it as a floor).
    if (this.lastPhase.kind !== 'stopped' && this.accountId !== undefined) await this.persistSaved(engine, this.accountId);
    const members = plain<AccountMember[]>(engine.run(e => e.members()));
    const homes = plain<Home[]>(engine.run(e => e.homes()));
    const revisions: Record<string, bigint> = {};
    if (standing.kind === glue.StandingKind.Member && standing.member?.revokedAt === undefined) {
      for (const r of plain<NamespaceRevision[]>(engine.run(e => e.revisions()))) {
        if (this.libraryNamespaces.includes(r.namespace) && plain<AccountDenial | undefined>(engine.run(e => e.access(r.namespace))) === undefined) revisions[r.namespace] = r.revision;
      }
      if (Object.keys(revisions).length > 0) revisions['colophon.authority'] = engine.run(e => e.head_seq());
    }
    const phase: SessionPhase = stop.layout === undefined ? { kind: 'stopped', seq: Number(stop.seq) } : { kind: 'stopped', seq: Number(stop.seq), layout: Number(stop.layout) };
    return this.snapshot(phase, { members, namespaceRevisions: revisions, homes, testLibraryEndsMs: this.testLibraryEnd(engine) });
  }

  private async build(): Promise<SessionSnapshot> {
    const engine = this.engine;
    if (!engine) return this.snapshot(this.lockedFlag ? { kind: 'locked' } : { kind: 'noLibrary' });
    const standing = plain<Standing>(engine.run(e => e.me()));
    const status = plain<Status>(engine.run(e => e.status()));
    if (status.stopped) return await this.stoppedSnapshot(engine, status.stopped, standing);
    if (status.kind === glue.StatusKind.NewerFormat) return this.snapshot({ kind: 'updateRequired' });
    const members = plain<AccountMember[]>(engine.run(e => e.members()));
    const requests = this.pendingRequests(members);
    const homes = plain<Home[]>(engine.run(e => e.homes()));
    let phase: SessionPhase;
    const readable: string[] = [];
    if (this.journal.setupPending) {
      // This device made the account and its first setup did not finish: nothing waits for an approval nobody can give.
      return this.snapshot({ kind: 'failed', failure: { kind: 'other', detail: 'Setting up this library was interrupted. Retry to finish it.' } }, { members, requests, homes });
    }
    if (standing.kind === glue.StandingKind.Unknown) {
      await this.ensureOwnRequest();
      return this.snapshot({ kind: 'waitingForApproval' }, { members, requests, homes });
    } else if (standing.kind === glue.StandingKind.Controller) {
      phase = { kind: 'failed', failure: { kind: 'other', detail: 'this identity is a controller, not a member' } };
    } else {
      const readiness = memberReadiness(standing.member, BigInt(this.nowMs), this.libraryNamespaces,
        namespace => plain<AccountDenial | undefined>(engine.run(e => e.access(namespace))));
      phase = readiness.phase;
      readable.push(...readiness.readable);
    }
    const ready = phase.kind === 'ready';
    const revisions: Record<string, bigint> = {};
    if (ready) {
      for (const r of plain<NamespaceRevision[]>(engine.run(e => e.revisions()))) if (readable.includes(r.namespace)) revisions[r.namespace] = r.revision;
      revisions['colophon.authority'] = engine.run(e => e.head_seq());
    }
    const notices = await this.currentNotices();
    const duties = await this.hostDuties(notices, homes);
    return this.snapshot(phase, { members, libraryKeys: plain<Controller[]>(engine.run(e => e.controllers())), libraryOwnerSlots: ownerSlots(engine), requests, notices, namespaceRevisions: revisions, homes, duties, testLibraryEndsMs: this.testLibraryEnd(engine),
      cannotFollowSinceMs: this.cannotFollowSince(engine) });
  }

  private async ownerId(): Promise<string | undefined> {
    const controller = this.ownerController;
    try { return controller && await keyIdOf(controller); } catch { return undefined; }
  }
  private async localKeyIds(): Promise<string[]> {
    const ids: string[] = [];
    if (this.memberId !== undefined) ids.push(this.memberId);
    const owner = await this.ownerId();
    if (owner !== undefined) ids.push(owner);
    if (this.configuration.recoveryKeys) { try { ids.push(await keyIdOf(this.configuration.recoveryKeys)); } catch { /* not held now */ } }
    return ids;
  }
  private rawNotices(engine: ColophonEngine, keys: string[]): Notices {
    engine.run(e => e.answer_came_second([...this.journal.shownTransitions]));
    return plain<Notices>(engine.run(e => e.notices(this.journal.shownSeq, [...this.journal.shownTransitions], keys)));
  }

  private async currentNotices(): Promise<SessionNotices> {
    const engine = this.engine;
    if (!engine) return emptyNotices;
    const keys = await this.localKeyIds();
    const owner = await this.ownerId();
    const raw = this.rawNotices(engine, keys);
    // The member engine that reads the account is not a controller, so the engine reports nothing as vetoable to it.
    // The one-tap veto is the owner controller's: offered when the owner key is a controller with `control` or
    // `recover` and the deadline the engine computed has not passed.
    const controllers = plain<Controller[]>(engine.run(e => e.controllers()));
    const mine = controllers.find(c => c.id === owner);
    const ownerMayVeto = mine !== undefined && (mine.roles.includes(glue.ControllerRole.Control) || mine.roles.includes(glue.ControllerRole.Recover));
    const now = BigInt(this.nowMs);
    const pending = raw.pending.map(p => ({ ...p, vetoable: ownerMayVeto && p.fullSet !== true && p.vetoDeadlineMs !== undefined && now <= p.vetoDeadlineMs }));
    const activations = raw.activations.filter(a => !this.journal.seenActivations.has(a.seq));
    const waiting = waitingChanges(engine);
    const made = this.journal.refused.flatMap(r => plain<LostChange | undefined>(engine.run(e => e.refused_stands(new glue.RefusedChange(r.seq, r.digest)))) ?? []);
    return noticesFrom({ ...raw, pending, activations }, waiting, made, this.toldHeldOff(engine));
  }

  /** Marks one activation seen, and nothing else (a pending transition is never dismissed by it). */
  acknowledgeActivation(seq: bigint): Promise<SessionSnapshot> {
    return this.gated(async () => {
      const engine = this.engine;
      if (!engine) return this.snapshot(this.lastPhase);
      await this.loadJournal();
      this.journal.seenActivations.add(seq);
      let floor = this.journal.shownSeq;
      const activations = this.rawNotices(engine, await this.localKeyIds()).activations.sort((a, b) => (a.seq < b.seq ? -1 : a.seq > b.seq ? 1 : 0));
      for (const activation of activations) {
        if (!this.journal.seenActivations.has(activation.seq)) break;
        if (activation.seq > floor) floor = activation.seq;
      }
      this.journal.shownSeq = floor;
      this.journal.seenActivations = new Set([...this.journal.seenActivations].filter(s => s > floor));
      await this.saveJournal();
      return this.build();
    });
  }

  /** The person was told of these changes that came second, and lets who they would have ended stay. */
  answerCameSecond(changes: string[]): Promise<SessionSnapshot> {
    return this.gated(async () => {
      if (!this.engine) return this.snapshot(this.lastPhase);
      await this.loadJournal();
      this.journal.shownTransitions = [...new Set([...this.journal.shownTransitions, ...changes])];
      this.journal.refused = this.journal.refused.filter(r => !changes.includes(r.digest));
      await this.saveJournal();
      return this.build();
    });
  }

  /**
   * The person asks for what the homes refused (`notices.heldOff`) to be tried now: the next sync does it. What the
   * person isn't told of stays, such as a `fork` that the next sync settles. `undefined` where there is nothing to try.
   */
  retryHeldOff(): Promise<SessionSnapshot | undefined> {
    return this.gated(async () => {
      if (!this.engine) return undefined;
      await this.loadJournal();
      const told = new Set(this.heldOffToTell(this.engine).map(h => h.what));
      if (told.size === 0) return undefined;
      this.journal.heldOff = this.journal.heldOff.filter(h => !told.has(h.what));
      await this.saveJournal();
      return this.build();
    });
  }

  /** Writes again what this device wrote after a change that came second, and the library can't take. Whether anything was. */
  writeAgain(signal?: AbortSignal): Promise<{ made: boolean; snapshot: SessionSnapshot }> {
    return this.gated(async () => {
      await this.unlockIfPossible(signal);
      const engine = this.engine, custody = this.memberCustody;
      if (!engine || !custody || this.lockedFlag) throw new SessionError('notReady');
      let made = false;
      // Each round leaves fewer waiting. One that doesn't is the last.
      for (let before: bigint | number = Infinity; ;) {
        const told = plain<Notices>(engine.run(e => e.notices(0n, [], []))).cameSecond;
        if (!told || told.again === 0n || told.waiting >= before) break;
        before = told.waiting;
        if (!await engine.execute(custody, e => withEntropy(32, entropy => e.begin_write_again(entropy)), this.persistOn(), this.waiting(signal))) break;
        made = true;
      }
      return { made, snapshot: await this.build() };
    });
  }

  // Host duties (§17.5)

  private async hostDuties(notices: SessionNotices, homes: Home[]): Promise<HostDuties> {
    const engine = this.engine;
    if (!engine) return noDuties;
    const controllers = plain<Controller[]>(engine.run(e => e.controllers()));
    const policy = plain<Policy>(engine.run(e => e.policy()));
    const routes: RouteState[] = homes.map(home => {
      const configured = this.transportFor(home);
      const reaches = new Set((configured?.deliveryRoutes ?? []).map(r => r.reaches));
      const label = home.label;
      if (reaches.size < 2) return { home: home.id, label, registered: false,
        detail: 'This app has fewer than two ways to reach you about changes to your account (on different devices or services). Add a second one.' };
      if (this.journal.routes.get(home.id) === true) return { home: home.id, label, registered: true, detail: '' };
      return { home: home.id, label, registered: false,
        detail: this.journal.routes.get(home.id) === false || !configured?.configuration.registerRoutes
          ? `${label} does not offer notices yet, so it cannot tell you about a pending change. This app checks for them itself.`
          : `Your ways to be reached are not registered with ${label} yet.` };
    });
    const follow = plain<RemovalFollowUp[]>(engine.run(e => e.removal_follow_up())).filter(r => !this.journal.answeredRemovals.has(r.seq));
    let removals: RemovalCard[] = [];
    if (follow.length > 0) {
      const memberLabels = new Map(plain<AccountMember[]>(engine.run(e => e.members())).map(m => [m.id, m.label]));
      const labels = new Map(controllers.map(c => [c.id, c.label]));
      removals = follow.map(r => ({ seq: r.seq, removed: r.removed,
        members: r.members.map(id => ({ id, label: memberLabels.get(id) ?? id.slice(0, 8) })),
        controllers: r.controllers.map(id => ({ id, label: labels.get(id) ?? id.slice(0, 8) })) }));
    }
    const delay = Number(policy.recoveryDelay / 6n);
    return {
      soleDevice: controllers.filter(c => c.roles.includes(glue.ControllerRole.Control) && !c.suspended).length <= 1,
      routes, submissions: [], removals,
      homeLabels: Object.fromEntries(homes.map(h => [h.id, h.label])),
      pollIntervalMs: notices.pending.length === 0 && notices.waiting.length === 0 ? Math.max(60, delay) * 1000 : 15_000,
    };
  }

  /** Registers this host's delivery routes with every home that offers it and has not got them (§17.5). */
  registerRoutes(): Promise<SessionSnapshot> {
    return this.gated(async () => {
      const engine = this.engine; const account = this.accountId;
      if (!engine || account === undefined) return this.snapshot(this.lastPhase);
      await this.loadJournal();
      for (const home of plain<Home[]>(engine.run(e => e.homes()))) {
        if (this.journal.routes.get(home.id) === true) continue;
        const configured = this.transportFor(home);
        if (!configured || new Set(configured.deliveryRoutes.map(r => r.reaches)).size < 2) continue;
        const register = configured.configuration.registerRoutes;
        this.journal.routes.set(home.id, register ? await register(account, configured.deliveryRoutes) : false);
      }
      await this.saveJournal();
      return this.build();
    });
  }

  // Requests

  private requestPath(id: string): string { return `requests/${id}.json`; }
  private async ownRequestBytes(account: string, signal?: AbortSignal, records?: { namespace: string; access: 'read' | 'write' }[]): Promise<Uint8Array> {
    const keys = await this.memberKeys.publicKeys();
    const requested = terms(this.configuration.namespaces, this.access, undefined, undefined, this.configuration.services);
    const termsJson = records === undefined ? requested : canonicalJson({
      ...JSON.parse(requested), records: records.length ? [...records].sort((a, b) => a.namespace < b.namespace ? -1 : a.namespace > b.namespace ? 1 : 0) : undefined,
    });
    const spec = new glue.RequestSpec(account, keys.signing, keys.agreement, this.configuration.memberLabel, this.configuration.memberKind ?? glue.AccountMemberKind.App,
      termsJson, glue.account_format_date(BigInt(this.nowMs - 1000)), undefined, undefined, []);
    const request = glue.AccountRequest.prepare(spec);
    try {
      const step = plain<SigningStep>(request.step());
      const signature = await raceAbort(this.memberKeys.sign(step.body, this.waiting(signal)), this.waiting(signal));
      return plain<RequestInfo>(request.finish(new glue.Signature(signature, undefined, undefined))).raw;
    } finally { try { request.free(); } catch { /* consumed */ } }
  }
  private held(path: string): Uint8Array | undefined {
    try { return this.storage.read(path); } catch (error) { if (error instanceof StorageError) return undefined; throw error; }
  }
  private async ensureOwnRequest(): Promise<void> {
    const id = this.memberId; const account = this.accountId;
    if (id === undefined || account === undefined || this.held(this.requestPath(id))) return;
    await this.storage.write([{ path: this.requestPath(id), bytes: await this.ownRequestBytes(account) }]);
  }
  exportRequest(): Promise<Uint8Array> {
    return this.gated(async () => {
      await this.loadJournal();
      if (!this.engine) await this.reconcile();
      const id = this.memberId;
      if (id === undefined) throw new SessionError('notReady');
      await this.ensureOwnRequest();
      return this.storage.read(this.requestPath(id));
    });
  }

  requestJoin(account: string, records: { namespace: string; access: 'read' | 'write' }[] | undefined, signal: AbortSignal): Promise<Uint8Array> {
    return this.gated(async () => {
      if (!/^[0-9a-f]{64}$/.test(account)) throw new SessionError('invalidCommand');
      if (this.lockedFlag) throw new SessionError('notReady');
      if (this.accountId !== undefined && this.accountId !== account) throw new SessionError('destinationChanged');
      const path = `join-${account}.request`;
      const held = await this.configuration.privateStore.read(path);
      if (held) return held;
      const raw = await this.ownRequestBytes(account, signal, records);
      await this.configuration.privateStore.write(path, raw);
      return raw;
    });
  }

  /** The request `requestJoin` keeps for `account`, as it is: nothing is signed, and no turn of the gate is waited for. */
  keptRequest(account: string): Promise<Uint8Array | undefined> { return this.configuration.privateStore.read(`join-${account}.request`); }

  /** The same signed history read and genesis pin as the native join flow. */
  join(account: string, signal: AbortSignal): Promise<SessionSnapshot> {
    return this.gated(async () => {
      if (!/^[0-9a-f]{64}$/.test(account)) throw new SessionError('invalidCommand');
      if (this.accountId !== undefined) {
        if (this.accountId !== account) throw new SessionError('destinationChanged');
        return this.build();
      }
      const { member, stores } = await this.admission(account, signal);
      if (!stores) {
        this.memberId = member;
        return this.snapshot({ kind: 'waitingForApproval' });
      }
      await this.persist(stores);
      return this.reconcile(signal);
    });
  }
  /** `join`'s question alone: its home is read and checked the same way, and nothing of the library is stored or opened. */
  wasLetIn(account: string, signal: AbortSignal): Promise<boolean> {
    return this.gated(async () => {
      if (!/^[0-9a-f]{64}$/.test(account)) throw new SessionError('invalidCommand');
      if (this.accountId !== undefined) throw new SessionError('destinationChanged');
      return (await this.admission(account, signal)).stores !== undefined;
    });
  }
  /** What the library's first home holds of it, checked, once it let this member in; no `stores` until then. */
  private async admission(account: string, signal: AbortSignal): Promise<{ member: string; stores?: Store[] }> {
    const request = await this.configuration.privateStore.read(`join-${account}.request`);
    if (!request || this.lockedFlag || !['noLibrary', 'waitingForApproval'].includes(this.lastPhase.kind)) throw new SessionError('notReady');
    const [home] = this.homes;
    if (!home) throw new SessionError('noHome');
    if (!home.isAllowed) throw new SessionError('insecureHome');
    const endpoint = base(home.endpoint);
    const waiting = AbortSignal.any([this.waiting(signal), AbortSignal.timeout(this.exchangeTimeMs)]);
    const { signing } = await this.memberKeys.publicKeys();
    const member = glue.account_key_id(signing);
    const get = async (path: string, authorization?: string): Promise<HomeAnswer> => {
      throwIfAborted(waiting);
      return raceAbort(home.transport.send({ method: 'GET', url: endpoint + path, body: NOTHING,
        headers: authorization ? [{ name: 'Authorization', value: authorization }] : [] }, waiting), waiting);
    };
    const read = async (path: string): Promise<HomeAnswer> => {
      const prepared = withEntropy(32, id => glue.AccountHistoryRead.prepare(new glue.HistoryReadSpec(account, 1n, account, signing,
        endpoint, path, id, glue.account_format_date(BigInt(this.nowMs)))));
      try {
        const step = plain<SigningStep>(prepared.step());
        const signature = await raceAbort(this.memberKeys.sign(step.body, waiting), waiting);
        const { authorization } = plain<{ authorization: string }>(prepared.finish(new glue.Signature(signature, undefined, undefined)));
        return get(path, authorization);
      } finally { prepared.free(); }
    };
    const check = (answer: HomeAnswer): Uint8Array => {
      if (answer.status !== 200) {
        const { code = 'unavailable', retryAfterSeconds } = homeRefusal(answer) ?? {};
        throw withHomeStatus(makeFault('Refused', code, `Home history returned HTTP ${answer.status}.`), { status: answer.status, retryAfterSeconds });
      }
      return answer.body;
    };
    retry: for (let attempt = 1; ; attempt++) {
      const history = new HistoryPages();
      for (;;) {
        const answer = await read(history.path());
        if (answer.status === 403 && homeRefusal(answer)?.code === 'refused:revoked') return { member };
        if (!history.append(check(answer))) continue;
        let result: { admitted: boolean; stores: Store[] };
        try {
          const head = check(await get('/head'));
          result = plain(glue.account_verify_at_head(account, 1n, account, member, request, endpoint, head,
            history.envelopes(), BigInt(this.nowMs)));
        } catch (error) {
          if (attempt < 3 && isAccountFault(error) && ['unavailable', 'refused:rollback'].includes(error.code)) continue retry;
          throw error;
        }
        if (result.admitted) {
          throwIfAborted(waiting);
          return { member, stores: result.stores };
        }
        return { member };
      }
    }
  }
  private pendingRequests(members: readonly AccountMember[]): AccessRequest[] {
    const known = new Set(members.map(m => m.id));
    const out: AccessRequest[] = [];
    for (const entry of this.storage.listing()) {
      if (!entry.path.startsWith('requests/')) continue;
      let info: RequestInfo;
      try { info = plain<RequestInfo>(glue.account_request_info(this.storage.read(entry.path))); } catch { continue; }
      if (known.has(info.member) || info.member === this.memberId) continue;
      out.push(accessRequest(info));
    }
    return out;
  }

  // Pairing before approval (§7.3, §9.1)

  /**
   * The pairing ledger of this device for its library (§7.3): five failed sessions an hour and one ceremony at a time, enforced by the
   * core. Kept sealed under the device key in the private store (`pairing-ledger-<library>.bin`), its generation recorded beside it
   * (`.generation`). Each library has its own, so the count of one this device left never closes the next. A missing, edited or
   * older ledger opens as a spent budget, for one hour from the first look at it. It records sessions only, never a request.
   *
   * Every change happens under `withLedger`: an exclusive Web Lock (`navigator.locks`, shared by every tab and worker of
   * the origin) named for the account, or, where the platform has none (Node, Bun), a lock shared by every session in this
   * process. Under the lock the ledger is reloaded whenever the stored generation is not the one this worker loaded or
   * persisted, so a ceremony another instance started is seen live (`pairing:busy`), and a change is written before the
   * lock goes. Separate processes over one file store without Web Locks are not coordinated (docs/js-session.md).
   */
  private pairingLedgerHeld: { account: string; limiter: glue.PairingFailureLimiter; base: bigint } | undefined;
  private async storedGeneration(account: string): Promise<bigint> {
    const bytes = await this.configuration.privateStore.read(`pairing-ledger-${account}.generation`);
    return bytes ? BigInt(new TextDecoder().decode(bytes).trim() || '0') : 0n;
  }
  private async loadLedger(account: string): Promise<glue.PairingFailureLimiter> {
    const sealed = (await this.configuration.privateStore.read(`pairing-ledger-${account}.bin`)) ?? new Uint8Array(0);
    const floor = await this.storedGeneration(account);
    const key = await this.configuration.deviceSecrets.key(account);
    let opened: glue.PairingFailureLimiter;
    try { opened = key.lend(k => glue.PairingFailureLimiter.open(sealed, k, account, floor, BigInt(this.nowMs))); } finally { key.close(); }
    this.pairingLedgerHeld = { account, limiter: opened, base: opened.generation() };
    return opened;
  }
  /** Persists the sealed ledger, then its generation (the lock is held). Throws when either cannot be written: a start is then never answered with a nonce (fail closed). */
  private async keepLedger(account: string, limiter: glue.PairingFailureLimiter): Promise<void> {
    const key = await this.configuration.deviceSecrets.key(account);
    let sealed: Uint8Array;
    try { sealed = key.lend(k => withEntropy(32, entropy => limiter.seal(k, account, entropy))); } finally { key.close(); }
    await this.configuration.privateStore.write(`pairing-ledger-${account}.bin`, sealed);
    const generation = limiter.generation();
    await this.configuration.privateStore.write(`pairing-ledger-${account}.generation`, new TextEncoder().encode(generation.toString()));
    this.pairingLedgerHeld = { account, limiter, base: generation };
  }
  /** Runs `body` on the ledger under the cross-instance lock; a change it made is persisted before the lock is released, also when it throws. */
  private withLedger<T>(account: string, body: (limiter: glue.PairingFailureLimiter) => T): Promise<T> {
    return withExclusiveLock(`colophon:pairing-ledger:${account}`, async () => {
      // The held ledger is current when the store still has the generation it was loaded or persisted at; its own later
      // changes (a confirmed pairing's release) are then kept. Otherwise another instance wrote: reload.
      const held = this.pairingLedgerHeld;
      const before = await this.storedGeneration(account);
      const limiter = held?.account === account && held.base === before ? held.limiter : await this.loadLedger(account);
      // Compared with what is stored: a ledger that opened as spent is kept too, so its hour runs from now, not from every later look.
      let out: T;
      try { out = body(limiter); } catch (error) {
        try { if (limiter.generation() !== before) await this.keepLedger(account, limiter); } catch { /* counted already */ }
        throw error;
      }
      if (limiter.generation() !== before) await this.keepLedger(account, limiter);
      return out;
    });
  }
  /** Keeps a change the app made to the ledger directly (a confirmed pairing gives its reservation back); a lost write only leaves it counted. */
  private async keepLedgerChange(account: string): Promise<void> {
    if (this.pairingLedgerHeld?.account !== account) return;
    try { await this.withLedger(account, () => undefined); } catch { /* stays counted */ }
  }
  /** The joining device: a code-path pairing for its own member key. Send `commitment()` with the request. */
  beginJoinPairing(): Promise<glue.AccountPairing> {
    return this.gated(async () => {
      await this.loadJournal();
      if (!this.engine) await this.reconcile();
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      const e = (await this.memberKeys.publicKeys()).signing;
      return withEntropy(32, nb => glue.AccountPairing.join(account, e, nb));
    });
  }
  /**
   * The approving device's person started a ceremony for one incoming commitment: a session that reserves one of the five an
   * hour, and the nonce to send back. While another is live (in this session or any other instance sharing the lock and
   * the store) this is refused (`pairing:busy`); the reservation is persisted before the nonce exists, and if it cannot
   * be, no nonce is produced.
   */
  beginApproval(commitment: Uint8Array): Promise<ApprovalStart> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile();
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      const at = BigInt(this.nowMs);
      const pairing = await this.withLedger(account, limiter => glue.AccountPairing.existing_receive_commitment(account, commitment, limiter, at));
      return { pairing, nonce: withEntropy(32, na => pairing.send_nonce(na)) };
    });
  }
  /** The approving device received the reveal: the six digits both screens show. A mismatch or a reveal after the ten-minute timeout aborts (it stays counted). */
  approvalCode(pairing: glue.AccountPairing, e: Uint8Array, nb: Uint8Array): Promise<string> {
    return this.gated(async () => {
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      const at = BigInt(this.nowMs);
      return this.withLedger(account, limiter => pairing.receive_reveal(e, nb, limiter, at));
    });
  }
  /** The codes did not match (or the person stopped): the session ends on this device, counted. */
  rejectPairing(pairing: glue.AccountPairing): Promise<void> {
    return this.gated(async () => {
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      const at = BigInt(this.nowMs);
      await this.withLedger(account, limiter => {
        const stage = pairing.stage();
        if (stage === glue.PairingStage.Code || stage === glue.PairingStage.Revealed) pairing.reject(limiter, at);
        else pairing.abandon(at);
      });
    });
  }
  /**
   * The person says both screens show the same: `approve` takes `pairing` now, and the ledger is kept at once, so an
   * approval that fails or never comes doesn't hold up the next request, also after the page closes.
   */
  confirmPairing(pairing: glue.AccountPairing): Promise<void> {
    return this.gated(async () => {
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      await this.withLedger(account, () => pairing.confirm());
    });
  }
  /** Ends a ceremony this device started, in any stage before it is confirmed. It stays counted. */
  abandonApproval(pairing: glue.AccountPairing): Promise<void> {
    return this.gated(async () => {
      const at = BigInt(this.nowMs);
      const account = this.accountId;
      if (account === undefined) { pairing.abandon(at); return; }
      await this.withLedger(account, () => pairing.abandon(at));
    });
  }
  /** The approving device scanned a request from the joining device's screen: its canonical envelope, the scan path's one payload (§9.1). Nothing is stored about the request. */
  scanRequest(data: Uint8Array): Promise<ScannedRequest> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile();
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      const request = accessRequest(plain<RequestInfo>(glue.account_request_info(data))); // before the ceremony: one that can't be read holds up no other
      const at = BigInt(this.nowMs);
      const pairing = await this.withLedger(account, limiter => glue.AccountPairing.scan_request(account, data, limiter, at));
      return { request, pairing };
    });
  }
  /** What a home about to hold the library, or a device about to be let in, has to read. */
  libraryNeeds(): Promise<number> {
    return this.gated(async () => { if (!this.engine) await this.reconcile(); return this.requireEngine().run(e => e.library_needs()); });
  }
  /** The approving device got a request that someone else carried: a ceremony at its check, which the person compares. Nothing is stored about the request. */
  relayedRequest(data: Uint8Array): Promise<RelayedRequest> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile();
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      const request = accessRequest(plain<RequestInfo>(glue.account_request_info(data))); // before the ceremony: one that can't be read holds up no other
      const at = BigInt(this.nowMs);
      const pairing = await this.withLedger(account, limiter => glue.AccountPairing.relayed_request(account, data, limiter, at));
      return { request, pairing, check: pairing.digits() };
    });
  }


  // Owner operations

  /** The key that signs the library's changes here: the one the session was made with, or one of the library that the person chose since. */
  get ownerController(): AsyncKeyProvider | undefined { return this.chosenOwner ?? this.configuration.ownerController; }
  /** From now on this key signs, without opening the library again (Swift's `useLibraryOwner`). Undefined: the session's own again. */
  useLibraryOwner(key: AsyncKeyProvider | undefined): void { this.chosenOwner = key; }

  requireOwnerController(): AsyncKeyProvider {
    const controller = this.ownerController;
    if (!controller) throw new SessionError('noOwnerController');
    return controller;
  }

  private openOwnerEngine(account: string, ownerId: string, deviceKey: import('./secrets.js').SecretBytes, leaveBehind: readonly LeftBehind[] = []): ColophonEngine {
    const owner = this.named(ColophonEngine.open({ medium: this.storage, listing: this.storage.listing(), identity: { kind: 'controller', id: ownerId }, account,
      namespaces: [], deviceKey, nowMs: this.nowMs }));
    owner.follower = this.engine; owner.chosen = leaveBehind;
    owner.record = stores => this.recordAtHome(owner, stores);
    return owner;
  }

  /** Opens a controller engine for the owner, unlocks it by the owner's slot, runs `body`, locks it. */
  private async withOwner<T>(signal: AbortSignal | undefined, body: (owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal) => Promise<T>,
    options: ChangeOptions = {}): Promise<T> {
    const controller = this.requireOwnerController();
    const account = this.accountId;
    if (account === undefined) throw new SessionError('notReady');
    const waiting = this.waiting(signal);
    const custody = await this.ownerCustody(controller, options.keeping);
    const ownerId = await keyIdOf(controller);
    const key = await this.configuration.deviceSecrets.key(account);
    let owner: ColophonEngine;
    try { owner = this.tracked(this.openOwnerEngine(account, ownerId, key, options.leaveBehind)); } finally { key.close(); }
    try {
      if (!plain<Controller[]>(owner.run(e => e.controllers())).some(c => c.id === ownerId)) throw new SessionError('ownerRequired');
      owner.run(e => e.answer_came_second([...this.journal.shownTransitions]));
      await this.unlockOwner(owner, custody, ownerId, waiting);
      return await body(owner, custody, ownerId, waiting);
    } finally {
      this.release(owner);
    }
  }
  /** The owner's key, the library's other keys this session was given, and `keeping`, those given for this one operation. */
  private async ownerCustody(controller: AsyncKeyProvider, keeping: readonly AsyncKeyProvider[] = []): Promise<KeyCustody> {
    const { recoveryKeys, additionalControllers = [] } = this.configuration;
    return KeyCustody.of([...keeping, ...additionalControllers.map(c => c.provider), ...(recoveryKeys ? [recoveryKeys] : []), controller]);
  }
  /** Opens the controller's own slot with the owner's key (a PRF ceremony for a passkey, a silent ECDH for a device key). */
  private async unlockOwner(owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal): Promise<void> {
    const slots = plain<SlotInfo[]>(owner.run(e => e.slots()));
    const slot = slots.find(s => s.controllers.length === 1 && s.controllers[0]!.id === ownerId) ?? slots.find(s => s.controllers.some(c => c.id === ownerId));
    if (!slot) throw new SessionError('ownerRequired');
    const inputs = plain<UnlockInput[]>(owner.run(e => e.begin_unlock_slot(slot.index)));
    owner.finishUnlockSlot(slot.index, await custody.answerUnlock(inputs, waiting));
  }
  private signers(owner: ColophonEngine, ownerId: string, need: glue.SignerNeed): string[] {
    const chosen = owner.run(e => e.suggest_signers([ownerId], need));
    return chosen.length > 0 ? chosen : [ownerId];
  }
  /** One gated owner operation, followed by a fresh snapshot. */
  private ownerOperation(signal: AbortSignal | undefined, body: (owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal) => Promise<void>,
    options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      await this.withOwner(signal, body, options);
      return this.reconcile(signal);
    });
  }

  /** Approves `request`, spending `pairing`: confirmed on this device for exactly the request's key (§9.1). Any other pairing is refused. Signing the approval spends it. */
  approve(request: AccessRequest, pairing: glue.AccountPairing, termsJson?: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      // The confirmed pairing gave its reservation back; keep the ledger whatever comes of the approval (a lost write only
      // leaves it counted).
      if (this.accountId !== undefined) await this.keepLedgerChange(this.accountId);
      const granted = termsJson ?? narrowedTerms(request.termsJson);
      await this.approveByLaw(owner, custody, ownerId, request.record, granted, pairing, waiting);
    }, options);
  }
  /** What a key gives a change it agrees to, or proves it is held with: its signature over `statement`, a passkey's as an assertion. */
  private async vote(custody: KeyCustody, signer: string, form: glue.SignForm, statement: Uint8Array, waiting: AbortSignal): Promise<glue.Signature> {
    const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', statement.slice())));
    return toSignatures(await custody.sign([{ signer, form, body: statement, challenge }], waiting))[0]!;
  }
  private formOf(owner: ColophonEngine, id: string): glue.SignForm {
    return plain<Controller[]>(owner.run(e => e.controllers())).find(c => c.id === id)?.form ?? glue.SignForm.Raw;
  }
  /**
   * One change of law (`law_statement`'s JSON) by the owner key: it signs the statement, then the entry. What the change leaves owed is stored with it.
   * `homes`: the address each home it lets in was asked at, in the order of its acts.
   */
  private async byLaw(owner: ColophonEngine, custody: KeyCustody, ownerId: string, change: string, waiting: AbortSignal, check: () => void = () => {}, homes: string[] = []): Promise<void> {
    const vote = await this.vote(custody, ownerId, this.formOf(owner, ownerId), owner.run(e => e.law_statement(change, [], [ownerId])), waiting);
    check();
    await this.settled(owner, custody, ownerId, waiting, e => withEntropy(32, entropy => homes.length === 0
      ? e.begin_law(change, [], [ownerId], [vote], entropy)
      : e.begin_law_with_homes(change, homes, [], [ownerId], [vote], entropy)), check);
  }
  /**
   * Makes one change on the unlocked owner engine and stores it in one write with what it leaves owed: a new vault for
   * every surviving slot where it removed a key, new epochs, and the keys of whoever may now read. A key that can't be
   * asked here, or a prompt that is dismissed, refuses all of it.
   */
  private async settled(owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal,
    change: (engine: glue.AccountEngine) => glue.AccountAction, check: () => void = () => {}, automatic = false): Promise<void> {
    const stores: Store[] = [];
    const run = async (begin: (engine: glue.AccountEngine) => glue.AccountAction | undefined): Promise<boolean> => {
      const written = await owner.execute(custody, begin, undefined, waiting);
      if (written) stores.push(...written.stores);
      return written !== undefined;
    };
    const notices = (): Notices => plain<Notices>(owner.run(e => e.notices(0n, [], [])));
    // What a member is owed that this device can't give.
    const beyond = (): string[] => notices().owed.filter(o => !o.provisional && !o.held).map(o => JSON.stringify([o.member, o.namespace, String(o.epoch)]));
    const keys = (): Controller[] => plain<Controller[]>(owner.run(e => e.controllers()));
    const before = notices();
    const beyondBefore = new Set(beyond());
    const keysBefore = new Set(keys().map(c => c.id));
    await run(change);
    if (this.vaultRetiring(owner)) {
      const slots = plain<SlotInfo[]>(owner.run(e => e.slots()));
      const asked = slots.filter(s => s.kind !== glue.SlotKind.Sealed).flatMap(s => s.controllers).filter(c => this.formOf(owner, c.id) === glue.SignForm.Webauthn);
      if (slots.length > 0 && asked.every(c => custody.holds(c.id))) {
        // The default plan keeps sealed slots only. Name every surviving slot.
        await run(e => withEntropy(64, entropy => e.begin_rotate_vault(ownerId, true, slots.map(s => new glue.SlotPlan(s.controllers.map(c => c.id), s.label)), entropy)));
      } else if (!before.vaultRetiring) throw new SessionError('invalidCommand', { message: 'Use a device that can confirm the library’s other passkeys to remove this key.' });
    }
    // A device key that may now change the library opens it alone from the start. A passkey needs its person for that, and
    // a key that only lets others in opens nothing.
    if (!this.vaultRetiring(owner)) for (const key of keys()) {
      if (keysBefore.has(key.id) || key.hasSlot || key.form !== glue.SignForm.Raw || !key.roles.includes(glue.ControllerRole.Control)) continue;
      const single = plain<Policy>(owner.run(e => e.policy())).addThreshold === 1n;
      const signer = custody.holds(key.id) && !(single && this.formOf(owner, ownerId) === glue.SignForm.Raw) ? key.id : single ? ownerId : undefined;
      if (signer !== undefined) await run(e => withEntropy(32, entropy => e.begin_add_slot(signer, new glue.SlotPlan([key.id], key.label), entropy)));
    }
    // What the library refuses for now, the first clean sync that can makes (`keepUp`): the change is kept.
    await this.upkeep(owner, custody, ownerId, waiting, async written => { stores.push(...written.stores); });
    // Only a key that can also hand out what a change gives makes it.
    if (beyond().some(o => !beyondBefore.has(o))) {
      throw new SessionError('invalidCommand', { message: 'This device can’t open everything the change gives. Finish it on a device that can.' });
    }
    throwIfAborted(waiting);
    check();
    await this.keep(stores, owner, automatic);
  }
  /**
   * The epochs and shares the library owes: a new epoch where someone who may no longer read holds the latest, and the
   * epochs a reader has not been given. Ends early where the library refuses one for now, as past the day's limit.
   */
  private async upkeep(owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal, then: (written: Written) => Promise<void>): Promise<void> {
    try { while (await owner.execute(custody, e => withEntropy(32, entropy => e.begin_upkeep([ownerId], entropy)), then, waiting)); } catch (error) {
      if (!refusedForNow(error)) throw error;
    }
  }
  /**
   * After a clean sync: makes the epochs and shares the library still owes, where this device's owner key asks nobody and
   * it is its turn (`upkeep_falls_to`), so two never record the same thing at once. What someone couldn't read is left
   * out, and the next sync looks again. Whether anything was made, which the next exchange publishes.
   */
  keepUp(signal?: AbortSignal): Promise<boolean> {
    return this.gated(async () => {
      const engine = this.engine;
      const ownerId = engine && await this.silentOwner(engine);
      if (!engine || ownerId === undefined) return false;
      // The device's own engine says whether anything is due, so the owner's is opened only then.
      try {
        const due = engine.run(e => withEntropy(32, entropy => e.begin_upkeep([ownerId], entropy)));
        if (!due) return false;
        try { if (engine.waits(due)) return false; } finally { due.free(); }
      } catch (error) { if (refusedForNow(error)) return false; throw error; }
      if (!engine.run(e => e.upkeep_falls_to(ownerId)) || this.heldOff(engine).some(h => h.what === 'upkeep')) return false;
      let made = false;
      try {
        await this.withOwner(signal, (owner, custody, id, waiting) => this.upkeep(owner, custody, id, waiting, async written => {
          await this.keep(written.stores, owner, true);
          made = true;
        }));
      } catch (error) {
        if (error instanceof ChangeRefused) await this.holdOff('upkeep', engine, error);
        else if (!waitsForReaders(error)) throw error;
      }
      return made;
    });
  }
  /** This device's owner key, if it opens the library alone and asks nobody. */
  private async silentOwner(engine: ColophonEngine): Promise<string | undefined> {
    const controller = this.ownerController;
    const ownerId = controller && await keyIdOf(controller).catch(() => undefined);
    if (ownerId === undefined || !plain<Controller[]>(engine.run(e => e.controllers())).some(c => c.id === ownerId && c.form === glue.SignForm.Raw)) return;
    return plain<SlotInfo[]>(engine.run(e => e.slots())).some(s => s.controllers.length === 1 && s.controllers[0]!.id === ownerId) ? ownerId : undefined;
  }
  private vaultRetiring(engine: ColophonEngine): boolean {
    return plain<Notices>(engine.run(e => e.notices(0n, [], []))).vaultRetiring;
  }
  private act(owner: ColophonEngine, custody: KeyCustody, ownerId: string, acts: { act: string; args: unknown }[], waiting: AbortSignal, homes: string[] = []): Promise<void> {
    return this.byLaw(owner, custody, ownerId, JSON.stringify({ operation: 'do', acts }), waiting, undefined, homes);
  }
  /** Lets in the key that signed the request `raw`, spending `pairing`. */
  private async approveByLaw(owner: ColophonEngine, custody: KeyCustody, ownerId: string, raw: Uint8Array, terms: string, pairing: glue.AccountPairing, waiting: AbortSignal): Promise<void> {
    const vote = await this.vote(custody, ownerId, this.formOf(owner, ownerId), owner.run(e => e.approve_statement(raw, terms, [ownerId])), waiting);
    await owner.execute(custody, e => withEntropy(32, entropy => e.begin_approve(raw, terms, [ownerId], [vote], pairing, entropy)), this.persistOn(owner), waiting);
  }
  /**
   * The next change this device's owner key signed whose delay has passed. One device does it, so two never race to
   * record the same change. One that would ask a person for a passkey, or that someone couldn't read, waits for `enactChange`.
   */
  private async nextOwnDue(tried: ReadonlySet<string>): Promise<string | undefined> {
    const engine = this.engine;
    if (!engine) return;
    const due = waitingChanges(engine).filter(c => c.recorded && c.dueMs <= this.nowMs && !tried.has(c.id));
    if (due.length === 0) return;
    const ownerId = await this.silentOwner(engine);
    if (ownerId === undefined) return;
    const held = this.heldNow(engine), off = this.heldOff(engine);
    return due.find(c => !off.some(h => h.what === c.id) && c.by === ownerId && this.asksNobody(engine, c, ownerId) && this.notHere.get(c.id) !== held && !this.leavesSomeone(engine, c.id))?.id;
  }
  /**
   * Whether a home or someone who reads the library couldn't read a due change: the device's own engine judges it, so the
   * owner's is opened and the homes are asked only for one that can go in. Asked anew each time, since they get updated.
   */
  private leavesSomeone(engine: ColophonEngine, id: string): boolean {
    try {
      const change = engine.run(e => e.begin_law_enact(id, NOTHING));
      try { return engine.waits(change); } finally { change.free(); }
    } catch (error) { if (isAccountFault(error)) return false; throw error; } // `enactChange` meets the refusal itself.
  }
  /**
   * What a refusal to put a change in force was judged by: the library's head, how much this device holds, and which changes
   * take something from someone, which can end by the clock alone.
   */
  private heldNow(engine: ColophonEngine): string {
    const taking = waitingChanges(engine).filter(c => c.endsWriting).map(c => c.id);
    return `${this.removalHead(engine)} ${this.storage.listing().length} ${taking.join()}`;
  }
  /** The due changes this key could not put in force, and `heldNow` when it tried. */
  private readonly notHere = new Map<string, string>();
  /** Whether a due change takes `silentOwner` alone. */
  private asksNobody(engine: ColophonEngine, change: WaitingChange, ownerId: string): boolean {
    const slots = plain<SlotInfo[]>(engine.run(e => e.slots()));
    if (change.dropsKeys.includes(ownerId)) return false;
    return change.dropsKeys.length === 0 || slots.every(s => s.kind === glue.SlotKind.Sealed || s.controllers.some(c => change.dropsKeys.includes(c.id)));
  }
  /**
   * Puts a waiting change of law in force once its delay has passed (`notices.waiting`), with what it leaves owed.
   * `keeping`: the library's other passkeys, where it removes a key. It takes in what every home holds first, whatever the
   * change looks like from here: it may take back what someone let in meanwhile, or whose access changes by itself, wrote.
   * Then it is refused. `asSigned` leaves that out instead, and is the way when a home is gone for good.
   */
  async enactChange(id: string, signal?: AbortSignal, options: ChangeOptions = {}, automatic = false): Promise<SessionSnapshot> {
    const { asSigned = false } = options;
    const review = await this.gated(async () => {
      await this.reconcile(signal);
      return asSigned ? undefined : this.finalReview();
    });
    return this.withFinalSync(signal, review, options, (owner, custody, ownerId, waiting, check) => this.settled(owner, custody, ownerId, waiting,
      e => beginEnact(e, id, asSigned), check, automatic));
  }
  /**
   * Removes one key of the library (`key.remove`), which makes the lock it opened again. `keeping`: the library's other
   * passkeys, asked for theirs. Refused when no other key could open and change the library. A removal that waits already
   * is not made twice: once its wait is over this finishes it, unless it does more, which `enactChange` finishes by name.
   */
  async removeLibraryKey(id: string, signal?: AbortSignal, { keeping, leaveBehind }: ChangeOptions = {}): Promise<SessionSnapshot> {
    const waiting = await this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      const engine = this.requireEngine();
      if (ownerSlots(engine).every(slot => slot.includes(id))) throw new SessionError('invalidCommand', { message: 'Removing this key would leave no key that changes keys.' });
      return waitingChanges(engine).find(c => c.dropsKeys.includes(id));
    });
    if (!waiting) return this.performAct('key.remove', { key: id }, signal, { keeping, leaveBehind });
    if (waiting.removesKeyOnly && waiting.recorded && Number(waiting.dueMs) <= this.nowMs) return this.enactChange(waiting.id, signal, { keeping, leaveBehind });
    return this.gated(() => this.reconcile(signal));
  }
  /** Calls off every waiting change of law, signed by the owner key. With `options.only`, just when those are the ones that wait. */
  cancelChanges(signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    const { only } = options;
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      const ids = waitingChanges(owner).map(c => c.id);
      if (only && (ids.length !== only.length || !ids.every(id => only.includes(id)))) throw new SessionError('staleRevision');
      await this.byLaw(owner, custody, ownerId, JSON.stringify({ operation: 'cancel' }), waiting);
    }, options);
  }
  /** What one named act of the library's law would change, as the core words it (`{changes, adoptionNeeds, warnings, text}`). */
  previewAct(act: string, args: unknown): string {
    return this.requireEngine().run(e => refusable(() => e.law_preview_json(JSON.stringify({ act, args }))));
  }
  /**
   * Does one named act (`device.add`, `app.add`, `agent.add`, `home.main` …): the owner key signs the statement, then the entry.
   * `approved`: the rows of the preview's `endsWriting` a person agreed to, with a last sync first.
   */
  async performAct(act: string, args: unknown, signal?: AbortSignal, options: ChangeOptions = {}, immediate = false, approved: readonly unknown[] = []): Promise<SessionSnapshot> {
    const change = JSON.stringify({ operation: 'do', act, args, approvedFinalSync: approved.length > 0 ? approved : undefined });
    const preview = (engine: ColophonEngine) => {
      const plan = JSON.parse(engine.run(e => refusable(() => e.law_preview_json(change)))) as {
        held: boolean; endsReading: string[]; endsMembership: boolean; endsWriting: unknown[];
      };
      if (typeof plan.endsMembership !== 'boolean' || typeof plan.held !== 'boolean' ||
          !Array.isArray(plan.endsWriting) || !Array.isArray(plan.endsReading)) throw new SessionError('invalidCommand');
      if (plan.endsWriting.length && !approved.length) throw new SessionError('invalidCommand', { message: 'Confirm a final sync before reducing write access.' });
      if (JSON.stringify(plan.endsWriting) !== JSON.stringify(approved)) throw new SessionError('staleRevision');
      if (immediate && (plan.held || !plan.endsMembership)) throw new SessionError('invalidCommand');
      return plan;
    };
    const review = await this.gated(async () => {
      // A sibling may have written new authority to the shared folder.
      await this.reconcile(signal);
      const device = this.requireEngine();
      const review = preview(device).endsMembership || approved.length > 0 ? this.finalReview() : undefined;
      if (approved.length > 0 && review?.homes.size !== 1) throw new SessionError('invalidCommand', { message: 'Reducing write access requires one home.' });
      return review;
    });
    return this.withFinalSync(signal, review, options, async (owner, custody, ownerId, waiting, check) => {
      if ((preview(owner).endsMembership || approved.length > 0) !== !!review) throw new SessionError('staleRevision');
      await this.byLaw(owner, custody, ownerId, change, waiting, check);
    }, change);
  }

  /** The library as it stands before a change that can end someone's writing. Every home must be reachable from here. */
  private finalReview(): FinalReview {
    const device = this.requireEngine();
    const homes = plain<Home[]>(device.run(e => e.exchange_homes()));
    if (homes.some(h => h.status !== glue.HomeStatus.Home || !this.transportFor(h)?.isAllowed || this.retryFor(h.id))) {
      throw new SessionError('notReady', { message: 'Sync with every home first.' });
    }
    return { device, head: this.removalHead(device), homes: new Set(homes.map(h => h.id)) };
  }
  /**
   * One owner operation. With a `review` it can end someone's writing, so the owner key takes in what every home holds first,
   * and gives every home the last live positions `change` keeps: this device alone may not send another's record later.
   */
  private async withFinalSync(signal: AbortSignal | undefined, review: FinalReview | undefined, options: ChangeOptions,
    body: (owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal, check: () => void) => Promise<void>, change?: string): Promise<SessionSnapshot> {
    let inputs = review?.homes.size === 0 ? this.signingInputs() : undefined;
    const sign = async (owner: ColophonEngine, custody: KeyCustody, ownerId: string, waiting: AbortSignal) => {
      const checkInputs = () => {
        throwIfAborted(waiting);
        if (inputs !== undefined && inputs !== this.signingInputs()) throw new SessionError('staleRevision');
      };
      if (review) {
        if (this.engine !== review.device || this.removalHead(review.device) !== review.head || this.removalHead(owner) !== review.head) {
          throw new SessionError('staleRevision');
        }
        const homes = plain<Home[]>(owner.run(e => e.exchange_homes()));
        if (homes.length !== review.homes.size || homes.some(h => h.status !== glue.HomeStatus.Home || !review.homes.has(h.id))) {
          throw new SessionError('staleRevision');
        }
        if (!this.readsAll(owner)) throw new SessionError('notReady');
        checkInputs();
      }
      await body(owner, custody, ownerId, waiting, checkInputs);
    };
    if (!review?.homes.size) return this.ownerOperation(signal, sign, options);

    // The owner can read namespaces this device's ordinary member grant cannot. Run the existing
    // exchange outside the gate, then keep the final check and the signature in one gated step.
    return this.withOwner(signal, async (owner, custody, ownerId, waiting) => {
      if (this.removalHead(owner) !== review.head) throw new SessionError('staleRevision');
      for (let pass = 0; pass < HomeLimits.finalPasses; pass++) {
        const before = this.signingInputs();
        const settled = new Set<string>();
        const sweep = await this.exchange(waiting, 1, undefined, { engine: owner, custody, id: ownerId, settled });
        // A long list of changes is read in parts, and a pass takes a bounded number of steps: the next goes on from there.
        const short = sweep.issues.length > 0 && sweep.issues.every(i => i.problem.kind === 'tooManySteps');
        if (sweep.stopped || sweep.unauthorized || sweep.homeUnavailable || (!short && (sweep.failed || sweep.issues.length)) ||
            sweep.faults.some(f => f.fault.kind !== glue.ExchangeFaultKind.More)) break;
        if (this.removalHead(owner) !== review.head) throw new SessionError('staleRevision');
        if (short || sweep.faults.length) continue;
        // A later home may have supplied work that the first home has not seen yet.
        if (settled.size === review.homes.size && [...settled].every(id => review.homes.has(id)) && before === this.signingInputs()) {
          const last = change === undefined ? [] : plain<Store[]>(owner.run(e => e.law_last_positions(change, [ownerId])));
          if (last.length > 0) {
            await this.gated(() => this.persist(last, owner));
            continue;
          }
          inputs = before;
          return this.gated(async () => {
            await sign(owner, custody, ownerId, waiting);
            return this.reconcile(waiting);
          });
        }
      }
      throw new SessionError('notReady', { message: 'Sync with every home first.' });
    }, options);
  }

  /** Nothing this device should hold is missing or couldn't be read. */
  private readsAll(engine: ColophonEngine): boolean {
    const stats = plain<{ unreadPaths: bigint; skippedReads: bigint }>(engine.run(e => e.stats()));
    return stats.unreadPaths === 0n && stats.skippedReads === 0n && engine.run(e => e.missing_covered()).length === 0
      && plain<unknown[]>(engine.run(e => e.source_faults())).length === 0;
  }

  private removalHead(engine: ColophonEngine): string {
    const status = plain<Status>(engine.run(e => e.status()));
    const digest = engine.run(e => e.head_digest());
    if (!digest || status.kind !== glue.StatusKind.Ok || status.rollback || status.stopped) throw new SessionError('staleRevision');
    return digest;
  }

  private signingInputs(): string {
    return JSON.stringify(this.storage.listing().filter(entry => {
      if (entry.path.startsWith('state/') && entry.version === undefined) throw new SessionError('notReady');
      return /^(state|ops|authority)\//.test(entry.path);
    }).map(e => [e.path, e.version]).sort());
  }
  /** What each device, app and agent may sign for, by member. One it can't be read for is left out. */
  memberServices(): Promise<Record<string, ServiceTerms[]>> {
    return this.gated(async () => {
      const engine = this.requireEngine(), services: Record<string, ServiceTerms[]> = {};
      for (const { id } of plain<AccountMember[]>(engine.run(e => e.members())).filter(m => m.revokedAt === undefined && !m.provisional)) {
        const scope = engine.run(e => refusable(() => e.renewal_scope_json(id)));
        if (scope) services[id] = (JSON.parse(scope) as LibraryRenewal).services.map(s => ({ audience: s.audience, purposes: [...s.purposes ?? ['*']] }));
      }
      return services;
    });
  }
  /** One member's grant under the law in force, read from the library as it is now. */
  renewalReview(member: string): Promise<LibraryRenewal> {
    return this.gated(async () => { await this.reconcile(); return this.grantOf(this.requireEngine(), member); });
  }
  private grantOf(engine: ColophonEngine, member: string): LibraryRenewal {
    const scope = engine.run(e => refusable(() => e.renewal_scope_json(member)));
    if (!scope) throw new SessionError('staleRevision');
    return JSON.parse(scope) as LibraryRenewal;
  }
  /**
   * Gives a member more parts, a later end, or both in one change of law (`member.access`), signed only while its grant is exactly the one that was `reviewed`: the
   * key that signs reads it again, whatever this device showed.
   */
  changeAccess(reviewed: LibraryRenewal, { records = [], expiresMs }: { records?: readonly AddedRecord[]; expiresMs?: number }, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      if (JSON.stringify(this.grantOf(owner, reviewed.member)) !== JSON.stringify(reviewed)) throw new SessionError('staleRevision');
      if (expiresMs !== undefined && (expiresMs <= this.nowMs || reviewed.expires === null || expiresMs <= reviewed.expires || reviewed.limit !== null && expiresMs > reviewed.limit)) throw new SessionError('staleRevision');
      const args = { member: reviewed.member, ...(records.length === 0 ? {} : { records }), ...(expiresMs === undefined ? {} : { expires: glue.account_format_date(BigInt(expiresMs)) }) };
      await this.byLaw(owner, custody, ownerId, JSON.stringify({ operation: 'do', act: 'member.access', args }), waiting);
    }, options);
  }
  /** How long the law in force makes a change wait before it takes effect. */
  lawDelayMs(): Promise<number> {
    return this.gated(async () => ((JSON.parse(this.requireEngine().run(e => e.law_show_json())) as { law?: { amendDelay?: number } }).law?.amendDelay ?? 0) * 1000);
  }
  /** Removes a member: a change of law (`device.remove`). The namespaces it read get a new key; what it wrote stays. */
  revoke(member: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.performAct('device.remove', { key: member }, signal, options, true);
  }
  /** The removal follow-up's one action (§17.5): removes the members and controllers a removed key admitted, one change of law each. */
  async removeFollowUp(seq: bigint, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    const follow = await this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      return plain<RemovalFollowUp[]>(this.requireEngine().run(e => e.removal_follow_up())).find(r => r.seq === seq);
    });
    for (const key of [...(follow?.members ?? []), ...(follow?.controllers ?? [])]) await this.performAct('device.remove', { key }, signal, options);
    return this.keepFollowUp(seq);
  }
  keepFollowUp(seq: bigint): Promise<SessionSnapshot> {
    return this.gated(async () => {
      await this.loadJournal();
      this.journal.answeredRemovals.add(seq); await this.saveJournal();
      return this.reconcile();
    });
  }
  /** Signs a veto of the pending transition with the keys this device holds and stores it; the next exchange submits it. */
  veto(transition: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<{ digest: string; snapshot: SessionSnapshot }> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      // The veto is its own object (`vetoes/<digest>.json`): its digest, not the transition's, is what homes receipt.
      const digest = await this.withOwner(signal, async (owner, custody, ownerId, waiting) => {
        const signers = this.signers(owner, ownerId, glue.SignerNeed.Veto);
        const written = await owner.execute(custody, e => e.begin_veto(transition, signers, NOTHING), this.persistOn(owner), waiting);
        return objectDigest(written.stores, 'vetoes/') ?? '';
      }, options);
      return { digest, snapshot: await this.reconcile(signal) };
    });
  }
  /** Adds one of the library's own keys (a second device, a passkey): the new key proves it is held, then the owner key signs the change of law. */
  addController(key: KeyDescriptor, label: string, roles: glue.ControllerRole[], possession: AsyncKeyProvider, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, ownerCustody, ownerId, waiting) => {
      const custody = ownerCustody.merging(glue.account_key_id(key.signing), possession);
      await this.act(owner, custody, ownerId, [await this.keyAct(key, label, roles, custody, waiting)], waiting);
    }, options);
  }
  /** The act that adds `key`, with its proof that it is held here (`custody` holds it). */
  private async keyAct(key: KeyDescriptor, label: string, roles: glue.ControllerRole[], custody: KeyCustody, waiting: AbortSignal): Promise<{ act: string; args: unknown }> {
    const account = this.accountId!, passkey = key.form === glue.SignForm.Webauthn, owns = roles.includes(glue.ControllerRole.Control);
    const offered = glue.account_controller_json(new glue.ControllerSpec(descriptorView(key), label, [...roles], passkey, undefined, []));
    const proof = await this.vote(custody, glue.account_key_id(key.signing), key.form, glue.account_new_key_statement(account, offered), waiting);
    const proven: unknown = JSON.parse(glue.account_proven_key_json(account, offered, proof));
    return passkey && owns ? { act: 'passkey.add', args: { key: proven } } : { act: 'device.add', args: { key: proven, standing: owns ? 'owner' : 'approve' } };
  }
  /**
   * Adds a passkey that opens and changes the library by itself, or goes on with one whose addition waited: `done` once it
   * has a lock of its own. `change` is the change that adds it and waits, when this call signed it: keep it, and give it back
   * as `made` to finish it here once it is due. Any other change that adds the key stays waiting, for a person to read whole
   * and finish (`enactChange`): the core doesn't prove that one does nothing else.
   */
  async appointKey(key: KeyDescriptor, label: string, possession: AsyncKeyProvider, made?: string, signal?: AbortSignal, { leaveBehind }: ChangeOptions = {}): Promise<{ done: boolean; change?: string; snapshot: SessionSnapshot }> {
    const id = glue.account_key_id(key.signing);
    const due = await this.gated(async () => {
      await this.reconcile(signal);
      const ownerId = await this.ownerId();
      return waitingChanges(this.requireEngine()).find(c => c.id === made && c.by === ownerId && addsOnly(c, id) && c.recorded && Number(c.dueMs) <= this.nowMs);
    });
    if (due) await this.enactChange(due.id, signal, { leaveBehind });
    let done = false, change: string | undefined;
    const once = new AskedOnce(possession);
    try {
      const snapshot = await this.ownerOperation(signal, async (owner, ownerCustody, ownerId, waiting) => {
        const custody = ownerCustody.merging(id, once);
        const isKey = (): boolean => plain<Controller[]>(owner.run(e => e.controllers())).some(c => c.id === id && !c.provisional);
        if (!isKey()) {
          if (waitingChanges(owner).some(c => c.addsKeys.some(k => k.id === id))) return;
          const roles = [glue.ControllerRole.Approve, glue.ControllerRole.Control, glue.ControllerRole.Recover];
          await this.act(owner, custody, ownerId, [await this.keyAct(key, label, roles, custody, waiting)], waiting);
          if (!isKey()) { change = waitingChanges(owner).find(c => c.by === ownerId && addsOnly(c, id))?.id; return; }
        }
        if (!plain<SlotInfo[]>(owner.run(e => e.slots())).some(s => s.controllers.length === 1 && s.controllers[0]!.id === id)) {
          const single = plain<Policy>(owner.run(e => e.policy())).addThreshold === 1n && this.formOf(owner, ownerId) === glue.SignForm.Raw;
          await owner.execute(custody, e => withEntropy(32, entropy => e.begin_add_slot_with_signers([single ? ownerId : id], new glue.SlotPlan([id], label),
            once.input?.salt, once.input?.challenge, entropy)), this.persistOn(owner), waiting);
        }
        done = true;
      }, { leaveBehind });
      return { done, ...(change === undefined ? {} : { change }), snapshot };
    } finally { once.close(); }
  }
  /** The existing device's half of seed transfer: seals the vault seed to the device that confirmed `pairing`. */
  transferSeed(pairing: glue.AccountPairing, signal?: AbortSignal): Promise<SealedSeed> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      return this.withOwner(signal, async owner => plain<SealedSeed>(owner.run(e => withEntropy(32, entropy => e.transfer_seed(pairing, entropy)))));
    });
  }
  /** The new device's half: takes the seed and builds this controller's own slot so it unlocks alone from now on. */
  acceptSeedTransfer(key: glue.PairingTransferKey, pairing: glue.AccountPairing, sealed: SealedSeed, label: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.gated(async () => {
      const controller = this.requireOwnerController();
      await this.loadJournal();
      let account = this.accountId ?? this.journal.account;
      if (account === undefined) { try { account = this.discoverAccount(this.storage.listing()); } catch { throw new SessionError('notReady'); } }
      this.accountId = account;
      const waiting = this.waiting(signal);
      const custody = await this.ownerCustody(controller);
      const ownerId = await keyIdOf(controller);
      const deviceKey = await this.configuration.deviceSecrets.key(account);
      let owner: ColophonEngine;
      try { owner = this.tracked(this.openOwnerEngine(account, ownerId, deviceKey, options.leaveBehind)); } finally { deviceKey.close(); }
      try {
        plain(owner.run(e => e.accept_seed_transfer(key, pairing, new glue.SealedSeed(sealed.enc.slice(), sealed.ciphertext.slice()))));
        plain(owner.run(e => e.load()));
        // The device that let this key in has usually given it its slot already.
        const own = plain<SlotInfo[]>(owner.run(e => e.slots())).some(s => s.controllers.length === 1 && s.controllers[0]!.id === ownerId);
        if (!own) await owner.execute(custody, e => withEntropy(32, entropy => e.begin_add_slot(ownerId, new glue.SlotPlan([ownerId], label), entropy)), this.persistOn(owner), waiting);
      } finally {
        this.release(owner);
      }
      return this.reconcile(signal);
    });
  }

  // Create

/**
   * Creates the account. The genesis is stored first and the journal marks the setup as pending; appointing the homes
   * and approving this device follow. If one of those fails (a home that does not answer, a cancelled prompt, a closed
   * tab), the next `create` finishes the setup from where it stopped instead of leaving an account nobody can enter.
   */
  /** Throws unless this configuration's one home may keep a library that ends at `expiresMs`. Contacts nothing. */
  checkTestLibrary(expiresMs: number): void {
    const [home, more] = this.homes;
    if (!home?.configuration.request || more) throw new SessionError('invalidCommand', { message: 'A test library needs one home, on loopback or the staging home.' });
    glue.account_check_library_expiry(this.testLibrarySpec(home, expiresMs), BigInt(this.nowMs));
  }
  private testLibrarySpec(home: ConfiguredHome, expiresMs: number): glue.LibraryExpirySpec {
    return new glue.LibraryExpirySpec(home.endpoint, this.configuration.stagingPrefix, BigInt(Math.floor(expiresMs)));
  }

  create(signal?: AbortSignal, expiresMs?: number): Promise<SessionSnapshot> {
    return this.gated(async () => {
      if (expiresMs !== undefined) this.checkTestLibrary(expiresMs);
      const controller = this.requireOwnerController();
      await this.loadJournal();
      if (this.lockedFlag) throw makeFault('Locked', 'locked', 'the session is locked');
      if (this.homes.length === 0 && !this.configuration.createWithoutHome) throw new SessionError('noHome');
      if (!this.homes.every(h => h.isAllowed)) throw new SessionError('insecureHome');
      const waiting = this.waiting(signal);
      const made = this.storage.listing().some(e => e.path.startsWith('authority/'));
      if (made && this.journal.setupPending && this.journal.account !== undefined) {
        // Resume: the owner unlocks its slot as for any owner operation, and the remaining steps run.
        this.accountId = this.journal.account;
        await this.withOwner(signal, (owner, custody, ownerId) => this.finishSetup(owner, this.journal.account!, ownerId, custody, waiting));
        return this.reconcile(signal);
      }
      if (this.engine || made || (this.journal.account !== undefined && !this.journal.setupPending)) throw new SessionError('destinationChanged');
      await this.homesRead(glue.account_new_library_reads(), waiting);
      this.journal.left = false;
      let custody = await this.ownerCustody(controller);
      const ownerKey = await keyDescriptorOf(controller);
      const ownerId = glue.account_key_id(ownerKey.signing);
      // This device's own key names it as its holder, so it goes with the device. A passkey is no one device's,
      // and an app let in by itself is no device.
      const holder = ownerKey.form === glue.SignForm.Webauthn || this.configuration.memberKind !== glue.AccountMemberKind.Device ? undefined : await keyIdOf(this.memberKeys);
      const controllers: { key: KeyDescriptor; label: string; roles: glue.ControllerRole[]; holder?: string }[] =
        [{ key: ownerKey, label: 'Owner', ...(holder === undefined ? {} : { holder }), roles: [glue.ControllerRole.Approve, glue.ControllerRole.Control, glue.ControllerRole.Recover] }];
      const slots: { id: string; label: string }[] = [{ id: ownerId, label: 'Owner' }];
      if (this.configuration.recoveryKeys) {
        const d = await keyDescriptorOf(this.configuration.recoveryKeys);
        controllers.push({ key: d, label: 'Recovery kit', roles: [glue.ControllerRole.Recover] });
        slots.push({ id: glue.account_key_id(d.signing), label: 'Recovery kit' });
      }
      for (const extra of this.configuration.additionalControllers ?? []) {
        const d = await keyDescriptorOf(extra.provider); const id = glue.account_key_id(d.signing);
        controllers.push({ key: d, label: extra.label, roles: extra.roles ?? [glue.ControllerRole.Approve, glue.ControllerRole.Control] });
        slots.push({ id, label: extra.label });
        custody = custody.merging(id, extra.provider);
      }
      const policy = JSON.parse(glue.account_default_policy()) as Record<string, unknown>;
      if (this.configuration.recoveryDelay !== undefined) policy.recoveryDelay = this.configuration.recoveryDelay;
      if (this.configuration.history !== undefined) policy.history = this.configuration.history;
      if (this.configuration.headQuorum !== undefined) policy.headQuorum = this.configuration.headQuorum;
      // The shared catalog is never declared bare at genesis: `ensureCatalog` declares it with its kind documents.
      const params = new glue.CreateParams(this.configuration.memberLabel, withoutCatalog(this.libraryNamespaces).sort(),
        controllers.map(c => new glue.ControllerSpec(descriptorView(c.key), c.label, [...c.roles], c.key.form === glue.SignForm.Webauthn, c.holder, [])),
        slots.map(s => new glue.SlotPlan([s.id], s.label)), undefined, undefined, JSON.stringify(policy), [ownerId], [ownerId],
        expiresMs === undefined ? undefined : this.testLibrarySpec(this.homes[0]!, expiresMs));
      const identity: Identity = { kind: 'controller', id: ownerId };
      const { creation, created } = await runCreation(params, identity, custody, this.nowMs, waiting);
      try {
        // Marked before the library is written, so a set-up that stops anywhere after this is found and finished.
        this.journal.account = created.account; this.journal.setupPending = true; this.accountId = created.account;
        await this.saveJournal();
        await this.storage.write(created.stores.map(s => ({ path: s.path, bytes: s.bytes })));
        // The creation's own engine: unlocked as the creation left it, so the owner is asked once at first run.
        const deviceKey = await this.configuration.deviceSecrets.key(created.account);
        let owner: ColophonEngine;
        try {
          owner = this.tracked(this.named(ColophonEngine.openCreated(creation, { medium: this.storage, listing: this.storage.listing(), identity, account: created.account,
            namespaces: this.libraryNamespaces, deviceKey, nowMs: this.nowMs })));
        } finally { deviceKey.close(); }
        try { await this.finishSetup(owner, created.account, ownerId, custody, waiting, true); } finally { this.release(owner); }
      } finally {
        try { creation.free(); } catch { /* consumed */ }
      }
      return this.reconcile(signal);
    });
  }

  /**
   * Asks each home that is about to hold the library what it reads, before anything is made there or signed: less than
   * `need` is `HomeNeedsUpdateError`. A home that says nothing is too old; one that doesn't answer is met as before.
   */
  private async homesRead(need: number, signal: AbortSignal): Promise<void> {
    for (const home of this.homes) {
      if (!home.configuration.request) continue;
      const sending = AbortSignal.any([signal, AbortSignal.timeout(HomeLimits.requestTimeMs)]);
      let answer: HomeAnswer;
      try {
        answer = await raceAbort(home.transport.send({ method: 'GET', url: base(home.endpoint) + '/head', headers: [], body: NOTHING }, sending), sending);
      } catch { throwIfAborted(signal); continue; }
      const says = answer.headers.find(h => h.name.toLowerCase() === 'colophon-reads')?.value ?? '';
      // Something in front of the home answered, not the home: what follows says it can't be reached.
      if (!says && (answer.status === 429 || answer.status >= 500)) continue;
      if (glue.account_reads_of(says) < need) throw new HomeNeedsUpdateError(home.configuration.label ?? homeName(home.endpoint));
    }
  }

  /**
   * The first setup of an account this device made: the homes let in by one change of law, and this
   * device's member approved. Every step looks at what the account already holds, so it can run again after a failure.
   * `asked`: the homes just said that they read the library (`homesRead`).
   */
  private async finishSetup(owner: ColophonEngine, account: string, ownerId: string, custody: KeyCustody, waiting: AbortSignal, asked = false): Promise<void> {
    if (plain<Home[]>(owner.run(e => e.homes())).length === 0) {
      if (waitingChanges(owner).length === 0) {
        if (!asked) await this.homesRead(owner.run(e => e.library_needs()), waiting);
        const appoint: { act: string; args: unknown }[] = [];
        const addresses: string[] = [];
        // The end a test library was made with holds however often its setup runs again.
        const ends = this.testLibraryEnd(owner);
        if (ends !== undefined) this.checkTestLibrary(ends);
        for (const home of this.homes) {
          const makeRequest = home.configuration.request;
          if (!makeRequest) continue;
          const raw = await raceAbort(makeRequest(account), waiting);
          const info = plain<RequestInfo>(glue.account_request_info(raw));
          const made = ends === undefined ? undefined : requestBody(raw);
          if (made && (made.account !== account || made.endpoints.length !== 1 || base(made.endpoints[0]!) !== base(home.endpoint))) {
            throw new SessionError('invalidCommand', { message: 'The home answered for another address than the one that may keep a test library.' });
          }
          const terms: unknown = JSON.parse(info.termsJson);
          if (JSON.stringify(terms) !== '{"serves":["home"]}') {
            throw new SessionError('invalidCommand', { message: 'A home appointment may grant only home service.' });
          }
          appoint.push({ act: 'home.add', args: { request: base64(raw), terms } });
          addresses.push(home.endpoint);
        }
        if (appoint.length > 0) await this.act(owner, custody, ownerId, appoint, waiting, addresses);
      }
    }
    await this.approveOwnMember(owner, account, ownerId, custody, waiting);
    this.journal.setupPending = false;
    await this.saveJournal();
  }

  /** Approves this device's own member key with the owner controller, for the session's namespaces, unless it is a member already. */
  private async approveOwnMember(owner: ColophonEngine, account: string, ownerId: string, custody: KeyCustody, waiting: AbortSignal): Promise<void> {
    this.memberId = await keyIdOf(this.memberKeys);
    this.accountId = account;
    if (!plain<AccountMember[]>(owner.run(e => e.members())).some(m => m.id === this.memberId)) {
      const memberRaw = await this.ownRequestBytes(account, waiting);
      // This device made the request itself, with its own member key: there is no second device to pair with, so it reads
      // its own canonical request as the scan path does (§9.1). A fresh ledger: nothing failed.
      // The creation's engine keeps the time it opened at; bring it to the scan's time, which the pairing may not precede (§9.1).
      const at = BigInt(this.nowMs);
      plain(owner.run(e => e.advance(at)));
      const fresh = glue.PairingFailureLimiter.fresh();
      const own = glue.AccountPairing.scan_request(account, memberRaw, fresh, at);
      fresh.free();
      // A catalog namespace is granted here only once it is declared; `ensureCatalog` declares the rest and widens this member to those it lists.
      const declared = new Set(declaredNames(owner));
      const asked = this.configuration.namespaces.filter(n => declared.has(n) || withoutCatalog([n]).length > 0);
      const memberTerms = terms(asked, this.access, undefined, undefined, this.configuration.services);
      await this.approveByLaw(owner, custody, ownerId, memberRaw, memberTerms, own, waiting);
    }
  }

  /**
   * Declares the catalog namespaces this library lacks and widens this device's member to write those of `write` its grant
   * does not cover, signed by the owner key this device holds. Only for an owner key that signs without asking: a passkey owner is
   * never prompted for this. Undefined when nothing was needed or possible.
   */
  async ensureCatalog(catalog: readonly CatalogNamespace[], write: readonly string[], signal?: AbortSignal): Promise<SessionSnapshot | undefined> {
    const controller = this.ownerController;
    if (!controller || (controller.form ?? glue.SignForm.Raw) !== glue.SignForm.Raw || catalog.length === 0) return undefined;
    const declare = (): Promise<SessionSnapshot | undefined> => this.gated(async () => {
      await this.reconcile(signal);
      const device = this.engine;
      const ownerId = await keyIdOf(controller);
      const plan = device && this.catalogPlan(device, catalog, write, ownerId);
      if (!device || !plan) return undefined;
      await this.withOwner(signal, async (owner, custody, _ownerId, waiting) => {
        // Another tab can change the library between the device's read and the owner's open.
        if (this.removalHead(device) !== this.removalHead(owner) || JSON.stringify(this.catalogPlan(owner, catalog, write, ownerId)) !== JSON.stringify(plan)) {
          throw new SessionError('staleRevision');
        }
        if (plan.missing.length > 0) {
          const declarations = JSON.stringify(plan.missing);
          const signers = this.signers(owner, ownerId, glue.SignerNeed.Control);
          await owner.execute(custody, e => withEntropy(32, entropy => e.begin_add_namespaces(declarations, signers, entropy)), this.persistOn(owner), waiting);
        }
        if (plan.unreachable.length > 0) {
          // More access for a member already in is a change of law that carries its new terms.
          const records = plan.unreachable.map(namespace => ({ namespace, access: 'write' }));
          await this.act(owner, custody, ownerId, [{ act: 'member.access', args: { member: plan.member, records } }], waiting);
        }
      });
      return this.reconcile(signal);
    });
    try { return await declare(); } catch (error) {
      throwIfAborted(signal);
      // Another tab or device declared it from the same head and theirs was taken. Catch up and check again, once.
      if (this.homes.length > 0) { try { await this.exchange(signal); } catch { /* checked again below */ } }
      return declare();
    }
  }
  /** What `ensureCatalog` would write; undefined when nothing. */
  private catalogPlan(engine: ColophonEngine, catalog: readonly CatalogNamespace[], write: readonly string[], ownerId: string): { member: string; missing: CatalogNamespace[]; unreachable: string[] } | undefined {
    if (this.isStopped(engine)) return undefined;
    const owns = plain<Controller[]>(engine.run(e => e.controllers())).some(c => c.id === ownerId && !c.suspended && c.roles.includes(glue.ControllerRole.Control));
    const current = plain<AccountMember[]>(engine.run(e => e.members())).find(m => m.id === this.memberId && m.revokedAt === undefined && !m.provisional);
    // What an owner limited stays limited, even where the limit happens to include every collection declared so far.
    const grant = current?.grant;
    if (!owns || !current || !grant || grant.limited || grant.import || grant.writeBudget !== undefined) return undefined;
    const declared = new Set(declaredNames(engine));
    const missing = catalog.filter(n => !declared.has(n.namespace));
    // A widening that waits out the library's delay is not proposed again at every open.
    const waits = waitingChanges(engine).some(change => change.widens.includes(current.id));
    const unreachable = waits ? [] : catalog.map(n => n.namespace).filter(n => write.includes(n) && !grant.namespaces.includes(n));
    return missing.length > 0 || unreachable.length > 0 ? { member: current.id, missing, unreachable } : undefined;
  }

  /** Declares namespaces with their kinds and optional member grants. */
  addNamespaces(declarationsJson: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      const signers = this.signers(owner, ownerId, glue.SignerNeed.Control);
      await owner.execute(custody, e => withEntropy(32, entropy => e.begin_add_namespaces(declarationsJson, signers, entropy)), this.persistOn(owner), waiting);
    }, options);
  }
  /** What a module's document brings; the modules installed; what a change to one would do (`modules.ts`). */
  readModule(args: string): string { return this.requireEngine().run(e => e.module_read_json(args)); }
  listModules(): string { return this.requireEngine().run(e => e.module_list_json()); }
  previewModule(act: string, args: unknown): string {
    return this.requireEngine().run(e => e.module_preview_json(JSON.stringify({ act, args })));
  }
  moduleTranslations(act: string, args: unknown): DomainCommand[] {
    const rows = JSON.parse(this.requireEngine().run(e => e.module_translations_json(JSON.stringify({ act, args })))) as unknown[];
    return rows.map(row => ({ namespace: 'library.translations', kind: 'translation', payloadJson: JSON.stringify(row) }));
  }
  /** Marks this device as the owner's before a change that ends in writing `namespace`, or refuses while that would have to wait. */
  beOwners(namespace: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.gated(async () => {
      if ((await this.reconcile(signal)).phase.kind !== 'ready' || !this.engine) throw new SessionError('notReady');
      await this.markOwnersDevice(namespace, this.engine, signal, options.leaveBehind);
      return this.build();
    });
  }
  /** Adds the kinds of record a module brings and the library lacks. */
  addModuleKinds(args: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      const signers = this.signers(owner, ownerId, glue.SignerNeed.Control);
      while (await owner.execute(custody, e => withEntropy(32, entropy => e.begin_module_kinds(args, signers, entropy)), this.persistOn(owner), waiting));
    }, options);
  }
  updateKind(namespace: string, document: string, signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      const signers = this.signers(owner, ownerId, glue.SignerNeed.Control);
      await owner.execute(custody, e => e.begin_update_kind(namespace, document, signers, NOTHING), this.persistOn(owner), waiting);
    }, options);
  }
  /**
   * Admits this device's member key by the owner controller it also holds, with the session's namespaces: how the
   * owner's own device reaches a namespace added after its first grant (a grant is never widened; a fresh member key
   * gets a new one).
   */
  admitOwnDevice(signal?: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      const account = this.accountId;
      if (account === undefined) throw new SessionError('notReady');
      await this.approveOwnMember(owner, account, ownerId, custody, waiting);
    }, options);
  }
  memberLinkProof(project: string, member: string, home: string, signal: AbortSignal): Promise<Uint8Array> {
    return this.gated(async () => {
      return this.withOwner(signal, async (owner, custody, _id, waiting) => {
        const result = await owner.execute(custody, e => e.begin_member_link_proof(project, member, base(home), NOTHING), undefined, waiting);
        if (!result.artifact) throw new SessionError('notReady');
        return result.artifact;
      });
    });
  }

  linkMember(proof: Uint8Array, transport: HomeTransport | undefined, signal: AbortSignal, options: ChangeOptions = {}): Promise<SessionSnapshot> {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(proof);
    return this.ownerOperation(signal, async (owner, custody, ownerId, waiting) => {
      const claim = this.memberLinkClaim(text);
      if (claim.project !== this.accountId) throw makeFault('Malformed', 'malformed', 'The proof names another project.');
      // The core verifies same-account links against the history it already holds.
      if (claim.account !== claim.project) await this.verifyMemberLink(text, claim, transport, waiting);
      await this.act(owner, custody, ownerId, [{ act: 'member.link', args: { proof: JSON.parse(text) as unknown } }], waiting);
    }, options);
  }

  linkedPerson(member: string, transport: HomeTransport | undefined, signal: AbortSignal): Promise<LinkedPerson | undefined> {
    return this.gated(async () => {
      const proof = this.requireEngine().run(e => e.member_link_proof_json(member));
      if (proof === undefined) return undefined;
      const claim = this.memberLinkClaim(proof);
      if (claim.project !== this.accountId || claim.member !== member) {
        throw makeFault('Malformed', 'malformed', 'The proof names another project member.');
      }
      await this.verifyMemberLink(proof, claim, transport, this.waiting(signal));
      return { account: claim.account, home: claim.home, controller: claim.controller };
    });
  }

  private memberLinkClaim(proof: string): LinkedPerson & { project: string; member: string } {
    return JSON.parse(glue.account_member_link_claim(proof));
  }

  private async verifyMemberLink(proof: string, claim: LinkedPerson, transport: HomeTransport | undefined, signal: AbortSignal): Promise<void> {
    const configured = this.homes.find(home => base(home.endpoint) === claim.home);
    const sender = transport ?? configured?.transport ?? new FetchHomeTransport();
    const waiting = AbortSignal.any([signal, AbortSignal.timeout(this.exchangeTimeMs)]);
    const get = async (path: string) => {
      throwIfAborted(waiting);
      const request: HomeRequest = { method: 'GET', url: claim.home + path, body: NOTHING, headers: [] };
      let answer = await raceAbort(sender.send(request, waiting), waiting);
      if ((answer.status === 401 || answer.status === 403) && path.startsWith('/authority?')
          && configured && claim.account === this.accountId) {
        const { signing } = await this.memberKeys.publicKeys();
        const prepared = withEntropy(32, id => glue.AccountHistoryRead.prepare(new glue.HistoryReadSpec(
          claim.account, 1n, claim.account, signing, claim.home, path, id, glue.account_format_date(BigInt(this.nowMs)),
        )));
        try {
          const step = plain<SigningStep>(prepared.step());
          const signature = await raceAbort(this.memberKeys.sign(step.body, waiting), waiting);
          const { authorization } = plain<{ authorization: string }>(prepared.finish(new glue.Signature(signature, undefined, undefined)));
          request.headers.push({ name: 'Authorization', value: authorization });
          answer = await raceAbort(sender.send(request, waiting), waiting);
        } finally { prepared.free(); }
      }
      if (answer.status !== 200) throw makeFault('Unavailable', homeRefusal(answer)?.code ?? 'unavailable', `Person's home returned HTTP ${answer.status}.`);
      return answer.body;
    };
    const history = new HistoryPages();
    for (;;) {
      if (history.append(await get(history.path()))) break;
    }
    const head = await get('/head');
    glue.account_verify_member_link(proof, head, history.envelopes(), BigInt(this.nowMs));
  }

  /** Every declared namespace with its kind documents, from the verified history (`namespaces_json`). */
  declaredNamespaces(): string { return this.requireEngine().run(e => e.namespaces_json()); }

  // Leave and rejoin

  leave(): Promise<void> {
    return this.gated(async () => {
      await this.loadJournal();
      this.engine?.lock(); this.engine = undefined;
      this.journal.left = true; this.journal.push = false; await this.saveJournal();
    });
  }
  rejoin(keys: AsyncKeyProvider): Promise<SessionSnapshot> {
    return this.gated(async () => {
      await this.loadJournal();
      this.engine?.lock(); this.engine = undefined;
      this.memberKeys = keys; this.memberCustody = undefined;
      this.journal.left = false; await this.saveJournal();
      return this.reconcile();
    });
  }

  // Writes and queries

  /** This device's engine and key, once the session is ready and `observed` is what the library still shows. In the gate. */
  private async writable(observed: number, signal: AbortSignal | undefined): Promise<{ engine: ColophonEngine; custody: KeyCustody }> {
    const fresh = await this.reconcile(signal);
    const engine = this.engine, custody = this.memberCustody;
    // A stopped account (an entry this version can't read) says so, rather than "not ready" (galley issue 178, gap 1).
    if (fresh.phase.kind === 'stopped') {
      const detail = engine && plain<Status>(engine.run(e => e.status())).detail;
      throw new SessionRefusal(fresh, new SessionError('notReady', { message: detail ?? UPDATE_TO_WRITE }));
    }
    if (fresh.phase.kind !== 'ready' || !engine || !custody) throw new SessionRefusal(fresh, new SessionError('notReady'));
    if (observed !== this.revision) throw new SessionRefusal(fresh, new SessionError('staleRevision'));
    return { engine, custody };
  }
  private checkCommand(command: DomainCommand): void {
    if (!this.configuration.namespaces.includes(command.namespace) || !this.access.includes('write')) throw new SessionError('invalidCommand');
    if (!isJsonObject(command.payloadJson)) throw new SessionError('invalidCommand');
    const ceiling = command.kind === 'colophon.blobPublish' ? 1024 * 1024 : 256 * 1024;
    if (new TextEncoder().encode(command.payloadJson).length > ceiling) throw new SessionError('invalidCommand');
  }
  /**
   * The commands signed and stored one by one, in order, in one turn of the gate. A failure after the first is a
   * `BatchInterruption`. `keeping` is told each signed operation before the record store takes it; if it fails, that one is not stored.
   */
  write(commands: readonly DomainCommand[], observed: number, signal?: AbortSignal, keeping?: (operation: { id: string; path: string }) => Promise<void>,
    leaveBehind: readonly LeftBehind[] = []): Promise<{ receipts: WriteReceipt[]; snapshot: SessionSnapshot }> {
    return this.gated(async () => {
      let { engine, custody } = await this.writable(observed, signal);
      const receipts: WriteReceipt[] = [];
      for (const [index, command] of commands.entries()) {
        try {
          this.checkCommand(command);
          if (OWNERS.has(command.namespace)) engine = await this.markOwnersDevice(command.namespace, engine, signal, leaveBehind);
          // The clock moves as it would between separate writes: a grant that expires partway refuses the rest.
          const writer = engine;
          if (index > 0) plain(writer.run(e => e.advance(BigInt(this.nowMs))));
          const written = await writer.execute(custody, e => withEntropy(32, entropy => e.begin_write(command.namespace, command.kind, command.payloadJson, entropy)),
            done => this.persist(done.stores, undefined, keeping && (async stores => {
              const id = operationId(stores), path = stores.find(s => s.path.startsWith('ops/'))?.path;
              if (id !== undefined && path !== undefined) await keeping({ id, path });
            })), this.waiting(signal));
          receipts.push({ kind: 'saved', operationId: operationId(written.stores) ?? '' });
        } catch (error) {
          if (index === 0) throw error;
          throw new BatchInterruption(receipts, index, error);
        }
      }
      return { receipts, snapshot: await this.build() };
    });
  }

  /** Signs `command` as a suggestion (spec §11.6): it waits until someone who may write there accepts or declines it. */
  propose(command: DomainCommand, observed: number, signal?: AbortSignal): Promise<{ receipts: WriteReceipt[]; snapshot: SessionSnapshot }> {
    return this.gated(async () => {
      const { engine, custody } = await this.writable(observed, signal);
      if (!this.configuration.namespaces.includes(command.namespace) || !isJsonObject(command.payloadJson) ||
          new TextEncoder().encode(command.payloadJson).length > 256 * 1024) throw new SessionError('invalidCommand');
      const written = await engine.execute(custody, e => withEntropy(32, entropy => e.begin_propose(command.namespace, command.kind, command.payloadJson, entropy)),
        done => this.persist(done.stores), this.waiting(signal));
      return { receipts: [{ kind: 'saved', operationId: operationId(written.stores) ?? '' }], snapshot: await this.build() };
    });
  }
  /** What is suggested in `namespace` and waits for a person, oldest first. */
  suggestions(namespace: string): Suggestion[] {
    const rows = JSON.parse(this.requireEngine().run(e => e.proposals_json(namespace))) as (Omit<Suggestion, 'payloadJson'> & { state: string; payload: unknown })[];
    return rows.filter(r => r.state === 'pending')
      .map(r => ({ id: r.id, namespace: r.namespace, kind: r.kind, proposer: r.proposer, payloadJson: JSON.stringify(r.payload), ...(r.chatApp ? { chatApp: r.chatApp } : {}) }));
  }
  /** A list of suggestions alone can't rule out records that are missing here. */
  suggestionReadComplete(): boolean {
    const { engine } = this;
    if (!engine || this.lockedFlag) return false;
    try { this.removalHead(engine); return this.readsAll(engine); } catch { return false; }
  }
  /**
   * What the library holds for an answer the person gave: a row can cover two suggestions, each with its own winning
   * decision (spec §11.6). Undefined while one of them has none, or something is missing here.
   */
  suggestionOutcome(namespace: string, id: string, registrationId: string | undefined, accept: boolean): { kind: 'settled' } | { kind: 'differs'; accepted: boolean } | { kind: 'split'; detailsAccepted: boolean } | undefined {
    const rows = JSON.parse(this.requireEngine().run(e => e.proposals_json(namespace))) as { id: string; state: string }[];
    if (!this.suggestionReadComplete()) return undefined;
    const states = [id, ...(registrationId === undefined ? [] : [registrationId])].map(wanted => rows.find(r => r.id === wanted)?.state);
    if (states.some(state => state !== 'accepted' && state !== 'declined')) return undefined;
    const accepted = states[0] === 'accepted';
    if (states.length > 1 && states[1] !== states[0]) return { kind: 'split', detailsAccepted: !accepted };
    return accepted === accept ? { kind: 'settled' } : { kind: 'differs', accepted };
  }
  /** Accepts or declines suggestions in one namespace, in one signed record. An accepted one then counts as its writer's. */
  resolve(namespace: string, proposals: string[], accept: boolean, observed: number, signal?: AbortSignal, leaveBehind: readonly LeftBehind[] = []): Promise<{ receipts: WriteReceipt[]; snapshot: SessionSnapshot }> {
    return this.gated(async () => {
      let { engine, custody } = await this.writable(observed, signal);
      // Any part this session opens: the core still asks for this device's own right to write there.
      if (![...this.configuration.namespaces, ...this.libraryNamespaces].includes(namespace) || !this.access.includes('write') || proposals.length < 1 || proposals.length > 64) throw new SessionError('invalidCommand');
      if (OWNERS.has(namespace)) engine = await this.markOwnersDevice(namespace, engine, signal, leaveBehind);
      engine.chosen = leaveBehind;
      let written: Written;
      try {
        written = await engine.execute(custody, e => withEntropy(32, entropy => e.begin_resolution(namespace, accept, proposals, entropy)),
          done => this.persist(done.stores), this.waiting(signal));
      } finally { engine.chosen = []; }
      return { receipts: [{ kind: 'saved', operationId: operationId(written.stores) ?? '' }], snapshot: await this.build() };
    });
  }

  /**
   * Which apps open a library, which is the default, and its translations are written only by the owner's own devices (`kinds/library.kinds.json`).
   * A device that holds the owner's key says so itself (`member.link`) when it is about to write that or to answer a
   * suggestion there, yes or no, once for each key: the
   * mark ends with the key that made it, and lasts otherwise. It also lets the device write what else is the owner's alone, such as
   * access tiers. The core refuses any other device. Returns the engine that has read the change.
   */
  private async markOwnersDevice(namespace: string, engine: ColophonEngine, signal: AbortSignal | undefined,
    leaveBehind: readonly LeftBehind[] = []): Promise<ColophonEngine> {
    const member = this.memberId, controller = this.ownerController;
    if (member === undefined || !controller) return engine;
    const own = await keyIdOf(controller).catch(() => undefined);
    if (own === undefined || this.writeDenial(namespace) !== undefined || engine.run(e => e.owners_mark(member, own, namespace)) !== 'needed') return engine;
    // A library from before 1.0 needs an address in the mark, and one with no home has none to give.
    const home = base(plain<Home[]>(engine.run(e => e.homes())).find(h => h.primary)?.endpoints[0] ?? '');
    await this.withOwner(signal, async (owner, custody, ownerId, waiting) => {
      const { artifact } = await owner.execute(custody, e => e.begin_member_link_proof(owner.account, member, home, NOTHING), undefined, waiting);
      if (!artifact) throw new SessionError('notReady');
      const link = { act: 'member.link', args: { proof: JSON.parse(new TextDecoder().decode(artifact)) as unknown } };
      const plan = JSON.parse(owner.run(e => e.law_preview_json(JSON.stringify({ operation: 'do', ...link })))) as { held?: unknown };
      // Under rules that wait it would be asked for again at every write.
      if (plan.held !== false) throw new SessionError('invalidCommand', { message: "This library's rules make the owner's devices wait to be marked as the owner's. Do that first." });
      await this.act(owner, custody, ownerId, [link], waiting);
    }, { leaveBehind });
    if ((await this.reconcile(signal)).phase.kind !== 'ready' || !this.engine) throw new SessionError('notReady');
    return this.engine;
  }

  /** Whether this page's view of the record store holds `path`. */
  holds(path: string): boolean { try { this.storage.read(path); return true; } catch { return false; } }
  /** Whether the record store itself holds `path`, another tab's writes included. Throws when it can't be read. */
  holdsNow(path: string): Promise<boolean> {
    return this.gated(async () => { await this.storage.reload?.(); return this.storage.listing().some(e => e.path === path); });
  }

  /** Whether this session asks for `namespace` at all. */
  lists(namespace: string): boolean { return this.configuration.namespaces.includes(namespace); }
  /** Whether this device asks to write `namespace` and may now. */
  writes(namespace: string): boolean {
    return this.configuration.namespaces.includes(namespace) && this.access.includes('write') && this.engine !== undefined && this.writeDenial(namespace) === undefined;
  }
  /** The bytes this page's record store holds at `path`, if any. */
  stored(path: string): Uint8Array | undefined { return this.held(path); }
  /** Signs with this device's member what `begin` makes, over what the store holds now, and stores it. */
  memberAction(begin: (engine: glue.AccountEngine) => glue.AccountAction): Promise<void> {
    return this.gated(async () => {
      if ((await this.reconcile()).phase.kind !== 'ready' || !this.memberCustody) throw new SessionError('notReady');
      await this.requireEngine().execute(this.memberCustody, begin, this.persistOn(), this.waiting());
    });
  }

  requireEngine(): ColophonEngine { if (!this.engine) throw new SessionError('notReady'); return this.engine; }
  /** Whether the member engine is open now: not locked, and not being opened or reopened. */
  hasOpenEngine(): boolean { return this.engine !== undefined && !this.lockedFlag && !this.engine.isLocked; }
  query(namespace: string, name: string, argumentsJson: string): string {
    const engine = this.requireEngine();
    if (engine.loadIsDeferred) {
      // Until the records are loaded a query answers from the fold this device saved. Where none fits, the core declines and the full query loads them.
      try { const early = engine.run(e => e.query_saved_json(namespace, name, argumentsJson)); if (early !== 'null') return queryResult(early); } catch { /* declined */ }
    }
    return queryResult(engine.run(e => e.query_json(namespace, name, argumentsJson)));
  }
  writeDenial(namespace: string): AccountDenial | undefined {
    return plain<AccountDenial | undefined>(this.requireEngine().run(e => e.write_denial(namespace)));
  }
  /** The namespace's whole fold as the engine reports it (`view_json`), unchanged. */
  view(namespace: string): string { return this.requireEngine().run(e => e.view_json(namespace)); }
  ledger(): string { return this.requireEngine().run(e => e.ledger_json()); }
  persistStores(stores: readonly Store[]): Promise<void> { return this.persist(stores); }
  inGate<T>(body: () => Promise<T>): Promise<T> { return this.gated(body); }
  currentSnapshot(): Promise<SessionSnapshot> { return this.gated(() => this.build()); }

  // Exchange

  private transportFor(home: Home): ConfiguredHome | undefined {
    return this.homes.find(configured => home.endpoints.some(e => trimSlashes(e) === trimSlashes(configured.endpoint)));
  }

  /**
   * One exchange with every home. The network calls run outside the gate; each engine step and the persistence of its
   * stores run inside it, so an unpersisted answer is never visible to a refresh. A home is held to `HomeLimits`.
   *
   * However a pass with a home ends that is not `Done` (a transport failure, an engine error, a bound, the deadline,
   * `signal` aborted, the session locked), the request in flight is abandoned with `exchange_abort` before this
   * returns or throws, so the next pass never finds the engine waiting for an answer nobody will give.
   */
  /** Tests only: answers `exchange_next` for a home instead of the engine when it returns a step. */
  nextStepOverride?: (home: string) => ExchangeStep | undefined;
  /** Keep the deadline and the reason for waiting together, including a declined signed call. */
  private readonly retry = new Map<string, { until: number; problem: HomeProblem; denied: boolean }>();
  /** The same for lists alone (`only`): a home that is full for this device's records stops the lists, and no ordinary exchange. */
  private readonly listRetry: typeof this.retry = new Map();
  private retryFor(home: string, from = this.retry) {
    const entry = from.get(home);
    if (!entry) return;
    // One further ahead than any home is waited for is from before a clock correction, and counts no more.
    const left = entry.until - this.nowMs;
    if (left <= 0 || left > HomeLimits.longestWaitMs(HomeLimits.retryAfterCapSeconds)) { from.delete(home); return; }
    return entry;
  }
  private isStopped(engine: ColophonEngine): boolean {
    try { return plain<Status>(engine.run(e => e.status())).stopped !== undefined; } catch { return false; }
  }

  async exchange(caller?: AbortSignal, maxPasses?: number, reportMore?: () => void, owner?: OwnerSweep, only?: OnlyThese): Promise<ExchangeResult> {
    // Locking the session ends the pass in flight, as a cancelled caller does.
    const signal = this.waiting(caller);
    await this.gated(async () => { if (!this.engine) await this.reconcile(signal); });
    const result: ExchangeResult = { passes: 0, faults: [], issues: [], changed: false, unauthorized: false, failed: false };
    const note = (home: string, problem: HomeProblem) => {
      if (!result.issues.some(i => i.home === home && JSON.stringify(i.problem) === JSON.stringify(problem))) result.issues.push({ home, problem });
    };
    const record = (home: string, problem: HomeProblem) => {
      switch (problem.kind) {
        case 'offline': case 'tooSlow': case 'homeUnavailable':
          result.homeUnavailable = true; break;
        case 'stillWaiting': case 'tooManySteps': case 'responseTooLarge':
        case 'redirected': case 'insecureEndpoint': case 'callNotBound':
          result.failed = true; break;
      }
      note(home, problem);
    };
    const pause = (home: string, seconds: number, problem: HomeProblem, denied = false, on = this.retry) => {
      result.homeUnavailable = true;
      on.set(home, { until: this.nowMs + seconds * 1000, problem, denied });
    };
    // Homes still waited for since an earlier exchange. They are kept apart from what this one finds until its end.
    let waitedFor = false;
    let waitedDenied = false;
    const deferred = (home: string) => {
      const entry = this.retryFor(home) ?? (only && this.retryFor(home, this.listRetry));
      if (!entry) return;
      waitedFor = true;
      if (entry.denied) waitedDenied = true;
      return entry.problem;
    };
    // No HTTP reply. Only an anonymous peer head can be skipped this way, never an owner's final read.
    const noPeerHead: HomeAnswer = { status: 0, headers: [], body: NOTHING };
    const engine = owner?.engine ?? this.engine;
    if (!engine) return result;
    const passLimit = Math.min(maxPasses ?? HomeLimits.passes, HomeLimits.passes);
    const homes = plain<Home[]>(engine.run(e => e.exchange_homes()));
    // This device asked to join and holds no grant for itself: a `refused:revoked` for its own call means "not approved yet".
    let awaitingApproval = false;
    try { awaitingApproval = plain<Standing>(engine.run(e => e.me())).kind === glue.StandingKind.Unknown; } catch { /* not known */ }
    only?.homes.push(...homes.map(h => ({ home: h.id, records: only.records.map(id => ({ id, state: 'waiting' as const, needs: [], names: [] })), problems: [], faults: [] })));
    for (const home of homes) {
      throwIfAborted(signal);
      const configured = this.transportFor(home);
      if (!configured) continue;
      const waiting = deferred(home.id);
      if (waiting) { note(home.id, waiting); continue; }
      if (!configured.isAllowed) { record(home.id, { kind: 'insecureEndpoint', url: configured.endpoint }); continue; }
      // The pass starts from fresh local state.
      const early = await this.gated(async () => {
        plain(engine.run(e => e.advance(BigInt(this.nowMs))));
        plain(engine.run(e => e.refresh(listed(this.storage.listing()))));
        if (owner) {
          for (const due of plain<Written[]>(engine.run(e => e.record_due()))) await this.persist(due.stores, engine);
        } else await this.unlockIfPossible(signal);
        return engine.run(e => e.exchange_retry_at(home.id));
      });
      // A stopped account runs no exchange pass (spec §1 "A stop": it accepts no head and asks no call).
      if (this.isStopped(engine)) { result.stopped = true; break; }
      if (early !== undefined) {
        // By the engine's clock it is too soon: a pass now would ask nothing and look like a sync.
        const until = Math.min(Number(early), this.nowMs + HomeLimits.longestWaitMs(HomeLimits.retryAfterCapSeconds));
        const problem: HomeProblem = { kind: 'homeUnavailable', retryAfterSeconds: Math.max(1, Math.ceil((until - this.nowMs) / 1000)) };
        this.retry.set(home.id, { until, problem, denied: false });
        waitedFor = true;
        note(home.id, problem);
        continue;
      }
      // A list that an earlier exchange should have taken off holds back nothing of this one.
      await this.gated(async () => {
        plain(engine.run(e => e.exchange_everything(home.id)));
        if (only) plain(engine.run(e => e.exchange_only(home.id, [...only.records])));
      });
      if (only) only.begun = true;
      const started = performance.now();
      const elapsed = (): number => performance.now() - started;
      const tooSlow = (): HomeProblem => ({ kind: 'tooSlow', seconds: Math.round(this.exchangeTimeMs / 1000) });
      let stopped: HomeProblem | undefined;
      let finished = false;
      let destination = home.id;
      try {
        let progress = true; let passIndex = 0; let recovered = false;
        let followUp = false;
        // A pass can end before everything moved (the engine plans the next stage from what the home just said): run
        // passes until one moves nothing or the pass limit is reached.
        homeLoop: while (progress && passIndex < passLimit) {
          progress = false; followUp = false; passIndex++;
          for (let steps = 1; ; steps++) {
            throwIfAborted(signal);
            destination = home.id;
            if (steps > HomeLimits.stepsPerPass) { stopped = { kind: 'tooManySteps', steps: HomeLimits.stepsPerPass }; break homeLoop; }
            if (elapsed() > this.exchangeTimeMs) { stopped = tooSlow(); break homeLoop; }
            const step = await this.gated(async () => this.nextStepOverride?.(home.id) ?? plain<ExchangeStep>(engine.run(e => e.exchange_next(home.id))));
            if (step.kind === glue.ExchangeStepKind.Done) {
              if (!progress && !followUp) owner?.settled.add(home.id);
              break;
            }
            if (step.kind === glue.ExchangeStepKind.Waiting) {
              // This loop answers every request it is given, so an outstanding one belongs to a pass that was
              // interrupted: abandon it and run the pass again, once. A second `Waiting` after that recovery means the pass
              // cannot finish: a failed exchange, never "done".
              await this.abortPass(engine, home.id);
              if (recovered) { stopped = { kind: 'stillWaiting' }; break homeLoop; }
              recovered = true; progress = true; followUp = true;
              break;
            }
            if (step.kind === glue.ExchangeStepKind.NeedCall) {
              if (!step.need) break;
              try { await this.provideCall(step.need, home, configured, signal, owner); } catch (error) {
                if (error instanceof HomeProblemError) { stopped = error.problem.kind === 'callRefused' && error.problem.code === 'refused:revoked' && awaitingApproval ? { kind: 'waitingForApproval' } : error.problem; break homeLoop; }
                throw error;
              }
              continue;
            }
            const request = step.request;
            if (!request) break;
            // A request is for this home, except another home's public head (headQuorum above 1), which goes to the
            // transport configured for the home its URL names, with no credential.
            let target = configured;
            if (!request.url.startsWith(base(configured.endpoint) + '/')) {
              const other = this.homes.find(h => request.url === base(h.endpoint) + '/head');
              const publicHead = request.method === glue.HttpMethod.Get && !request.headers.some(h => h.name.toLowerCase() === 'authorization');
              const peer = homes.find(h => h.endpoints.some(endpoint => request.url === base(endpoint) + '/head'));
              if (!peer || peer.id === home.id || request.home !== home.id || !other?.isAllowed || !publicHead) {
                stopped = { kind: 'callNotBound', why: 'a request for another host than the configured home' }; break homeLoop;
              }
              destination = peer.id;
              target = other;
            }
            const optionalPeer = !owner && destination !== home.id;
            const delayed = destination !== home.id ? deferred(destination) : undefined;
            if (delayed && !optionalPeer) { stopped = delayed; break homeLoop; }
            // The exchange deadline covers the transport, whatever the transport does with its signal.
            const deadline = new AbortController();
            const timer = setTimeout(() => deadline.abort(), Math.max(1, this.exchangeTimeMs - elapsed()));
            const sending = AbortSignal.any([signal, deadline.signal]);
            const outgoing: HomeRequest = { method: methodName(request.method), url: request.url, headers: request.headers, body: request.body };
            let answer: HomeAnswer;
            try {
              if (delayed) { note(destination, delayed); answer = noPeerHead; }
              else {
                // Until the engine says more. A lock takes the engine, and what it knew, before it can.
                if (request.method === glue.HttpMethod.Put) for (const r of only?.homes.find(h => h.home === home.id)?.records ?? []) if (request.url.endsWith(`-${r.id}.json`)) r.state = 'noAnswer';
                answer = await raceAbort(target.transport.send(outgoing, sending), sending);
              }
            } catch (error) {
              throwIfAborted(signal);
              if (deadline.signal.aborted) { stopped = tooSlow(); break homeLoop; }
              if (!(error instanceof HomeTransportError)) throw error;
              if (error.reason === 'responseTooLarge') { stopped = { kind: 'responseTooLarge', limit: error.limit ?? 0 }; break homeLoop; }
              if (error.reason === 'insecureEndpoint') { stopped = { kind: 'insecureEndpoint', url: request.url }; break homeLoop; }
              if (error.reason === 'redirected') { stopped = { kind: 'redirected' }; break homeLoop; }
              let missing: HomeProblem;
              if (error.reason === 'timeout') missing = tooSlow();
              else if (!owner && homes.length > 1 && error.reason === 'offline') missing = { kind: 'offline' };
              else throw error;
              if (!optionalPeer) { stopped = missing; break homeLoop; }
              record(destination, missing);
              answer = noPeerHead;
            } finally { clearTimeout(timer); }
            const limit = HomeLimits.responseBytes(request.url);
            if (answer.body.length > limit) { stopped = { kind: 'responseTooLarge', limit }; break homeLoop; }
            if (request.method !== glue.HttpMethod.Get && answer.status < 400) progress = true;
            // A home's answer that carries a §1 result (spec §14, §19): read only the `result`, validated against the result
            // grammar and bounded (`homeRefusal`), never any other byte of the body. It is the home's word about one
            // request, not a verified state of the account.
            let pendingRefusal: HomeProblem | undefined;
            // A busy answer from this home (429, or 503 with `Retry-After`) goes to the engine, which ends the pass and names
            // when to try again (`exchange_retry_at`), capped and jittered.
            const busy = destination === home.id && (answer.status === 429 || answer.status === 503);
            let busyProblem: HomeProblem | undefined;
            let fullList = false;
            // A peer head changes the destination, but the engine still labels the request with the pass owner.
            const refusal = request.home === home.id ? homeRefusal(answer) : undefined;
            const authorityReply = outgoing.method === 'POST' && request.url === base(configured.endpoint) + '/authority' &&
              (answer.status === 403 || answer.status === 422);
            const wait = refusal?.retryAfterSeconds;
            if (refusal && (!authorityReply || wait !== undefined)) {
              const { code } = refusal;
              const retry = wait === undefined ? {} : { retryAfterSeconds: wait };
              let problem: HomeProblem | undefined;
              if (code !== undefined && code.startsWith('refused:')) {
                problem = code === 'refused:revoked' && awaitingApproval
                  ? { kind: 'waitingForApproval' } : { kind: 'remoteCallRefused', code, ...retry };
              } else if ((refusal.status === 503 && code === 'unavailable') || wait !== undefined) {
                problem = { kind: 'homeUnavailable', ...retry };
              }
              if (problem) {
                // The core decides which authority uploads need an upgrade and which signed refusals deny this device.
                if (authorityReply || (answer.status === 403 && request.headers.some(h => h.name.toLowerCase() === 'authorization' && h.value.startsWith('Colophon ')))) {
                  pendingRefusal = problem;
                } else if (busy && (answer.status === 429 || wait !== undefined) && !(only && code === 'refused:overQuota')) {
                  busyProblem = problem;
                } else if (only && request.method === glue.HttpMethod.Put && (wait !== undefined || problem.kind === 'homeUnavailable')) {
                  // The engine hears it first: it says of each listed record what the home answered. A list ends at a home that
                  // is full for its writer, and holds back no ordinary exchange, which goes on with the rest.
                  fullList = busy;
                  pendingRefusal = problem;
                } else {
                  if (wait !== undefined) pause(destination, wait, problem);
                  if (!optionalPeer && (wait !== undefined || problem.kind === 'homeUnavailable')) { stopped = problem; break homeLoop; }
                  if (wait !== undefined || answer.status !== 401) record(destination, problem);
                }
              }
            }
            throwIfAborted(signal);
            // The answer and the persistence of its stores are one step: never abandoned half way.
            const { report, busyUntil } = await this.gated(async () => {
              // The engine counts a busy home's time from its own clock, so that is set first: a pass can last a while.
              if (busy) plain(engine.run(e => e.advance(BigInt(this.nowMs))));
              const headers = answer.headers.slice(0, 256).map(h => new glue.Header(h.name, h.value));
              const r = plain<Report>(engine.run(e => e.exchange_answer(home.id, request.ticket, new glue.HttpAnswer(answer.status, headers, answer.body))));
              await this.persist(r.store, engine);
              const at = busy ? engine.run(e => e.exchange_retry_at(home.id)) : undefined;
              return { report: r, busyUntil: at === undefined ? undefined : Number(at) };
            });
            if (request.method === glue.HttpMethod.Put) {
              // The changes pull comes before record PUTs. A new record or a live replacement may leave unread
              // changes in the feed. A 200 for an immutable path only confirms the bytes were already present.
              const path = request.url.slice(base(target.endpoint).length);
              if (path.startsWith('/records/') && (answer.status === 201 || (answer.status === 200 && path.startsWith('/records/state/')))) {
                followUp = true;
              }
            }
            for (const fault of report.faults) {
              if (answer === noPeerHead && fault.kind === glue.ExchangeFaultKind.Status && fault.status === 0) continue;
              if (fault.code === 'newerFormat' && fault.what === 'authority' && fault.why) {
                if (authorityReply && answer.status === 422) pendingRefusal = undefined;
                record(home.id, { kind: 'authorityDeferred', warning: fault.why });
                continue;
              }
              result.faults.push({ home: destination === home.id ? fault.home : destination, fault });
              if (fault.kind === glue.ExchangeFaultKind.Unauthorized) result.unauthorized = true;
              if (stopsAtHistory(fault)) result.failed = true; // Nothing was sent, so the pass is no sync.
              if (fault.kind === glue.ExchangeFaultKind.More) followUp = true;
            }
            if (report.store.length > 0 || report.changes.reorganized || report.changes.authorityToSeq !== report.changes.authorityFromSeq || report.changes.namespaces.length > 0) {
              result.changed = true; progress = true; followUp = true;
            }
            if (busyUntil !== undefined) {
              const problem: HomeProblem = busyProblem
                ?? { kind: 'homeUnavailable', retryAfterSeconds: Math.max(1, Math.ceil((busyUntil - this.nowMs) / 1000)) };
              result.homeUnavailable = true;
              // The engine's clock never goes back, so it can be ahead of this device's: never longer than was asked.
              this.retry.set(home.id, { until: Math.min(busyUntil, this.nowMs + HomeLimits.longestWaitMs(wait)), problem, denied: false });
              stopped = problem; break homeLoop;
            }
            // It is full for one writer's records without effect, or can't sign its head now, which waiting may not fix (a fork): the pass went on without it.
            if (busyProblem) { record(home.id, busyProblem); result.homeUnavailable = true; }
            if (pendingRefusal) {
              const denied = report.faults.some(f => f.kind === glue.ExchangeFaultKind.Unauthorized);
              if (wait !== undefined) pause(destination, wait, pendingRefusal, denied, fullList ? this.listRetry : this.retry);
              if (denied || wait !== undefined || pendingRefusal.kind === 'homeUnavailable') { stopped = pendingRefusal; break homeLoop; }
              record(destination, pendingRefusal);
            }
          }
          result.passes++;
          if (maxPasses !== undefined && followUp) progress = true;
        }
        finished = stopped === undefined;
        // Publish each capped home's result before a later home can throw or stop the exchange.
        if (maxPasses !== undefined && finished && followUp && passIndex === passLimit) reportMore?.();
      } catch (error) {
        // The pass brought in the final raise that stops this account: the engine then refuses the next step
        // (`unavailable`). That is the stop, not a fault of the exchange.
        if (signal.aborted || !this.isStopped(engine)) throw error;
        result.stopped = true; result.changed = true;
      } finally {
        // Every exit that is not a completed pass abandons the request in flight, a cancelled caller included.
        if (!finished) await this.abortPass(engine, home.id);
        if (only) await this.endOnly(engine, home.id, only);
      }
      if (result.stopped) break;
      if (stopped) record(destination, stopped);
    }
    const now = this.nowMs;
    const reachable = homes.filter(h => this.transportFor(h));
    const waits = reachable.map(h => this.retryFor(h.id)?.until ?? 0).filter(until => until > now);
    const failed = result.unauthorized || result.failed || result.homeUnavailable === true;
    if (waits.length > 0) result.wait = { inMs: Math.min(...waits) - now, everyHome: waits.length === reachable.length, failed };
    if (waitedFor) result.homeUnavailable = true;
    if (waitedDenied) result.unauthorized = true;
    return result;
  }

  /** Takes what the engine says of the listed records and lets it send `home` everything again. Never throws: a locked engine lost its list with it. */
  private async endOnly(engine: ColophonEngine, home: string, only: OnlyThese): Promise<void> {
    await this.gated(async () => {
      if (engine.isLocked) return;
      try {
        const records = JSON.parse(engine.run(e => e.exchange_only_sent_json(home))) as RecordSend[];
        const sent = only.homes.find(h => h.home === home);
        if (sent) sent.records = only.records.flatMap(id => records.filter(r => r.id === id));
      } finally { plain(engine.run(e => e.exchange_everything(home))); }
    }).catch(() => { /* the engine is gone, and its list with it; every exchange starts by taking a list off */ });
  }

  /** Abandons the pass in flight with `home`. Never throws: a locked or discarded engine has nothing to abandon. */
  private async abortPass(engine: ColophonEngine, home: string): Promise<void> {
    try {
      await this.gated(async () => {
        if (engine.isLocked) return;
        await this.persist(plain<Report>(engine.run(e => e.exchange_abort(home))).store, engine);
      });
    } catch { /* the engine is gone or the store refused: the next open starts clean */ }
  }

  /**
   * The engine binds the call to its request. The member signs ordinary calls and the owner signs the final
   * exchange before removal. A need for another home or audience is not signed (`callNotBound`); a call the
   * core's own check refuses is `callRefused`.
   */
  private async provideCall(need: CallNeed, home: Home, configured: ConfiguredHome, signal?: AbortSignal, owner?: OwnerSweep): Promise<void> {
    const engine = owner?.engine ?? this.engine; const custody = owner?.custody ?? this.memberCustody; const id = owner?.id ?? this.memberId;
    if (!engine || !custody || id === undefined) throw new SessionError('notReady');
    if (need.home !== home.id || base(need.audience) !== base(configured.endpoint) || need.url !== base(need.audience) + need.path) {
      throw new HomeProblemError({ kind: 'callNotBound', why: 'the engine asked a call for another home than the configured one' });
    }
    const signing = (await custody.provider(id).publicKeys()).signing;
    let written: Written;
    try {
      written = await this.gated(() => engine.execute(custody, e => withEntropy(32, entropy => e.exchange_begin_call(need.home, need.ticket, signing, entropy)), undefined, this.waiting(signal)));
    } catch (error) {
      if (isAccountFault(error) && (error.kind === 'Refused' || error.kind === 'Unavailable' || error.kind === 'Denied')) throw new HomeProblemError({ kind: 'callRefused', code: error.code });
      throw error;
    }
    const artifact = written.artifact;
    if (!artifact) throw makeFault('Internal', 'internal', 'a call returned no envelope');
    await this.gated(async () => engine.run(e => e.exchange_provide_call(need.home, need.ticket, artifact)));
  }

  /**
   * A call (spec §12.2) for `audience` and `purpose` with `argsJson` (a JSON object), signed by this device's member key
   * with no links, as the envelope's bytes. The signer's own check comes first: a service this session did
   * not ask for (`SessionConfiguration.services`) is `refused:outOfScope` before the key is asked; then the core judges
   * the signed call by §12.3 over the history this device holds (its grant's services, expiry and conditions, a
   * revocation it holds, fresh heads) and returns the bytes only when that judgement is `ok`, so a call the grant does not
   * cover never leaves the device. Each call has a fresh request ID: sign one per request.
   */
  signCall(audience: string, purpose: string, argsJson: string, signal?: AbortSignal): Promise<Uint8Array> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      const engine = this.engine; const custody = this.memberCustody; const id = this.memberId;
      if (!engine || !custody || id === undefined) throw new SessionError('notReady');
      if (!isJsonObject(argsJson)) throw new SessionError('invalidCommand');
      if (!servicesCover(this.configuration.services ?? [], audience, purpose)) {
        throw makeFault('Refused', 'refused:outOfScope', `this session asked for no service ${JSON.stringify(purpose)} at ${JSON.stringify(audience)}`);
      }
      const signing = (await custody.provider(id).publicKeys()).signing;
      // Judged at the session's clock, not the time of the engine's last refresh.
      plain(engine.run(e => e.advance(BigInt(this.nowMs))));
      const written = await engine.execute(custody, e => withEntropy(32, entropy => e.begin_call(signing, [], audience, purpose, argsJson,
        new glue.CallTarget([audience], [], [], []), entropy)), undefined, this.waiting(signal));
      if (!written.artifact) throw makeFault('Internal', 'internal', 'a call returned no envelope');
      return written.artifact;
    });
  }

  /**
   * The `colophon.home.read` call for this library's inbox at its first home, by this device's member key and bound to one
   * request (`method`, `path`, no body), with the home it goes to. The home takes it from a device of the library only.
   */
  inboxCall(method: 'GET' | 'POST', path: string, signal?: AbortSignal): Promise<{ call: Uint8Array; home: ConfiguredHome }> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      const engine = this.engine; const custody = this.memberCustody; const id = this.memberId; const [home] = this.homes;
      if (!engine || !custody || id === undefined || !home) throw new SessionError('notReady');
      if (path !== '/requests' && !/^\/requests\/[0-9a-f]{32}\/decline$/.test(path)) throw new SessionError('invalidCommand');
      if (!home.isAllowed) throw new SessionError('insecureHome');
      const audience = base(home.endpoint);
      const signing = (await custody.provider(id).publicKeys()).signing;
      plain(engine.run(e => e.advance(BigInt(this.nowMs))));
      // The SHA-256 of no bytes: the home binds the call to the body it got.
      const args = canonicalJson({ method, path, body: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' });
      const written = await engine.execute(custody, e => withEntropy(32, entropy => e.begin_call(signing, [], audience, 'colophon.home.read', args,
        new glue.CallTarget([audience], [], [], [audience]), entropy)), undefined, this.waiting(signal));
      if (!written.artifact) throw makeFault('Internal', 'internal', 'a call returned no envelope');
      return { call: written.artifact, home };
    });
  }

  /** The homes that may hold this browser's push address, the one that orders the library's changes first. Undefined while the library isn't open. */
  pushHomes(): Promise<PushHome[] | undefined> {
    return this.gated(async () => {
      const engine = this.engine;
      if (!engine || this.lockedFlag || this.lastPhase.kind !== 'ready') return undefined;
      return plain<Home[]>(engine.run(e => e.exchange_homes())).sort((a, b) => Number(b.primary) - Number(a.primary)).flatMap(({ id, endpoints }) => {
        const home = this.homes.find(configured => endpoints.some(e => trimSlashes(e) === trimSlashes(configured.endpoint)));
        return home?.isAllowed ? [{ id, home, paused: this.retryFor(id) !== undefined }] : [];
      });
    });
  }
  /** Whether the person turned pushes on here; with `on`, that they did now, or turned them off. */
  pushAsked(on?: boolean): Promise<boolean> {
    return this.gated(async () => {
      await this.loadJournal();
      if (on !== undefined && on !== this.journal.push) { this.journal.push = on; await this.saveJournal(); }
      return this.journal.push;
    });
  }
  /** The home asked for time: neither a sync nor anything else contacts it before then. */
  pauseHome(id: string, seconds: number): void {
    this.retry.set(id, { until: this.nowMs + seconds * 1000, problem: { kind: 'homeUnavailable', retryAfterSeconds: seconds }, denied: false });
  }
  /** The call for a request this device makes itself, for exactly what is sent, by its member key and judged by the core with the home's own rule. */
  homeCall(home: ConfiguredHome, method: 'GET' | 'POST' | 'DELETE', path: string, body: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
    return this.gated(async () => {
      const engine = this.engine, custody = this.memberCustody, id = this.memberId;
      if (!engine || !custody || id === undefined || this.lockedFlag) throw new SessionError('notReady');
      const signing = (await custody.provider(id).publicKeys()).signing;
      plain(engine.run(e => e.advance(BigInt(this.nowMs))));
      const written = await engine.execute(custody, e => withEntropy(32, entropy => e.begin_home_call(base(home.endpoint), method, path, body, signing, entropy)), undefined, this.waiting(signal));
      if (!written.artifact) throw makeFault('Internal', 'internal', 'a call returned no envelope');
      return written.artifact;
    });
  }

  /**
   * The `colophon.home.stream` call that mints a stream ticket at `home` (0.6 stream §1.1), signed by this device's
   * member key and judged by the core with the home's own rule, as the envelope's bytes (`HomeStream.ticket_request`
   * takes them). Before the first pass with the home the core refuses it (`Unavailable`: no fresh head).
   */
  streamCall(home: string, signal?: AbortSignal): Promise<Uint8Array> {
    return this.gated(async () => {
      if (!this.engine) await this.reconcile(signal);
      const engine = this.engine; const custody = this.memberCustody; const id = this.memberId;
      if (!engine || !custody || id === undefined) throw new SessionError('notReady');
      const signing = (await custody.provider(id).publicKeys()).signing;
      plain(engine.run(e => e.advance(BigInt(this.nowMs))));
      const written = await engine.execute(custody, e => withEntropy(32, entropy => e.stream_begin_call(home, signing, entropy)), undefined, this.waiting(signal));
      if (!written.artifact) throw makeFault('Internal', 'internal', 'a call returned no envelope');
      return written.artifact;
    });
  }
  /** The configured transport of the home `home` (matched by its endpoints), if any. */
  transportOf(home: string): HomeTransport | undefined {
    const engine = this.engine;
    if (!engine) return undefined;
    const found = plain<Home[]>(engine.run(e => e.exchange_homes())).find(h => h.id === home);
    return found ? this.transportFor(found)?.transport : undefined;
  }

  /** Records transitions that came due (§8.7) and puts in force the changes of law this device signed that are due. A schedule calls it. */
  async recordDue(): Promise<SessionSnapshot> {
    const tried = new Set<string>();
    const next = (first = false): Promise<string | undefined> => this.gated(async () => {
      if (!this.engine) await this.reconcile();
      const engine = this.engine;
      if (!engine) return;
      if (first) {
        plain(engine.run(e => e.advance(BigInt(this.nowMs))));
        for (const written of plain<Written[]>(engine.run(e => e.record_due()))) await this.persist(written.stores);
      }
      return this.nextOwnDue(tried);
    });
    for (let id = await next(true); id !== undefined; id = await next()) {
      tried.add(id);
      try { await this.enactChange(id, undefined, {}, true); } catch (error) {
        if (error instanceof ChangeRefused) {
          await this.gated(async () => { if (this.engine) await this.holdOff(id, this.engine, error); });
          continue;
        }
        // A home could not be heard, someone couldn't read it, or the library moved on meanwhile: it stays waiting for the next time.
        if (error instanceof HomeTransportError || waitsForReaders(error) || (error instanceof SessionError && (error.code === 'notReady' || error.code === 'staleRevision'))) continue;
        // It can't be made as signed, or not by this key alone. It stays waiting, and is tried again once this device holds more.
        if (!isAccountFault(error) && !(error instanceof SessionError && error.code === 'invalidCommand')) throw error;
        const engine = this.engine;
        if (engine) this.notHere.set(id, this.heldNow(engine));
      }
    }
    return this.gated(async () => this.engine ? this.build() : this.reconcile());
  }
  /** How many homes hold a verified receipt for `object`, and how many the account names. */
  receipts(object: string): { receipted: number; homes: number } {
    const engine = this.requireEngine();
    return { receipted: engine.run(e => e.receipted_by(object)).length, homes: plain<Home[]>(engine.run(e => e.exchange_homes())).length };
  }
  /** Whether the transition `digest` is still pending in what this device holds. */
  isPending(digest: string): boolean {
    return plain<{ digest: string }[]>(this.requireEngine().run(e => e.pending())).some(p => p.digest === digest);
  }
  /** Test hook. */
  engineForTests(): ColophonEngine | undefined { return this.engine; }
}

/** What nobody may write by itself: someone, or a home, couldn't read it. A person is asked, or the home is updated first. */
function waitsForReaders(error: unknown): boolean {
  return error instanceof LeavesBehindError || error instanceof HomeNeedsUpdateError;
}

/** What the library refuses for now, as past the day's limit. */
function refusedForNow(error: unknown): boolean {
  return isAccountFault(error) && (error.kind === 'Malformed' || error.kind === 'Refused');
}

/** Drives `AccountCreation` through its stages with the host's key custody. Every PRF output is wiped on every path. */
async function runCreation(params: glue.CreateParams, identity: Identity, custody: KeyCustody, nowMs: number, signal: AbortSignal):
  Promise<{ creation: glue.AccountCreation; created: Created }> {
  const who = new glue.AccountIdentity(identity.kind === 'member' ? glue.AccountIdentityKind.Member : glue.AccountIdentityKind.Controller, identity.id);
  const creation = withEntropy(96, entropy => glue.AccountCreation.begin(params, who, BigInt(nowMs), entropy));
  try {
    const requests = plain<PrfRequest[]>(creation.prf_requests());
    if (requests.length > 0) {
      const answers = await custody.answer(requests, signal);
      try { creation.provide_prf(toPrfAnswers(answers)); } finally { closeAll(answers); }
    }
    for (let round = 0; round < 8; round++) {
      const signatures = await custody.sign(plain<SigningStep[]>(creation.steps()), signal);
      throwIfAborted(signal);
      if (creation.provide_signatures(toSignatures(signatures)) === glue.CreateStage.Done) return { creation, created: plain<Created>(creation.take_result()) };
    }
    throw makeFault('Internal', 'internal', 'the creation did not finish');
  } catch (error) {
    try { creation.free(); } catch { /* consumed */ }
    throw error;
  }
}

/** A home's own name where the app gave none: its host. */
function homeName(endpoint: string): string { try { return new URL(endpoint).host; } catch { return endpoint; } }
function base64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function isJsonObject(text: string): boolean {
  try { const v: unknown = JSON.parse(text); return typeof v === 'object' && v !== null && !Array.isArray(v); } catch { return false; }
}
function requestedRecords(termsJson: string): { namespace: string; access: string }[] {
  try {
    const parsed = JSON.parse(termsJson) as { records?: unknown };
    if (!Array.isArray(parsed.records)) return [];
    return parsed.records.flatMap((r: unknown) => typeof r === 'object' && r !== null && typeof (r as { namespace?: unknown }).namespace === 'string'
      ? [{ namespace: (r as { namespace: string }).namespace, access: typeof (r as { access?: unknown }).access === 'string' ? (r as { access: string }).access : 'read' }] : []);
  } catch { return []; }
}

/**
 * A member's terms (§9.1, §10.1): `records` for `namespaces` (sorted; absent when there are none) and `services` when
 * asked, as canonical JSON (keys sorted).
 */
export function terms(namespaces: readonly string[], access: readonly ('read' | 'write')[], expires?: string, budget?: bigint, services?: readonly ServiceTerms[]): string {
  const out: Record<string, unknown> = {};
  if (expires !== undefined) out.expires = expires;
  if (namespaces.length > 0) out.records = [...namespaces].sort().map(namespace => ({ access: access.includes('write') ? 'write' : 'read', namespace }));
  if (services !== undefined && services.length > 0) out.services = sortedServices(services);
  if (budget !== undefined) out.writes = budget;
  return canonicalJson(out);
}
const sortedServices = (services: readonly ServiceTerms[]): ServiceTerms[] =>
  [...services].map(s => ({ audience: s.audience, purposes: [...s.purposes].sort() })).sort((a, b) => a.audience < b.audience ? -1 : a.audience > b.audience ? 1 : 0);
/** JSON with every object's keys sorted. Numbers and strings as `JSON.stringify` writes them, a `bigint` as its digits; the core re-reads what it signs. */
export function canonicalJson(value: unknown): string {
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o).filter(k => o[k] !== undefined).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}
/** The `services` a member's terms ask for (spec §10.1); anything not of that shape is left out. */
export function requestedServices(termsJson: string): ServiceTerms[] {
  try {
    const parsed = JSON.parse(termsJson) as { services?: unknown };
    if (!Array.isArray(parsed.services)) return [];
    return parsed.services.flatMap((s: unknown) => {
      if (typeof s !== 'object' || s === null) return [];
      const { audience, purposes } = s as { audience?: unknown; purposes?: unknown };
      if (typeof audience !== 'string' || !Array.isArray(purposes) || !purposes.every(p => typeof p === 'string')) return [];
      return [{ audience, purposes: purposes as string[] }];
    });
  } catch { return []; }
}
/** Whether `asked` purposes cover `granted` ones (§10.3: `["*"]` covers all; a granted `["*"]` needs an asked `["*"]`). */
function purposesCover(asked: readonly string[], granted: readonly string[]): boolean {
  if (granted.length === 0) return false;
  if (asked.includes('*')) return true;
  return !granted.includes('*') && granted.every(p => asked.includes(p));
}
/** Whether `services` name `purpose` at exactly `audience`. A membership proof (`colophon.membership`) needs none. */
export function servicesCover(services: readonly ServiceTerms[], audience: string, purpose: string): boolean {
  return purpose === 'colophon.membership' || services.some(s => s.audience === audience && purposesCover(s.purposes, [purpose]));
}
/** Whether date `a` is after `b`. A date has two spellings (§2.2), with and without milliseconds, that don't sort as text; the core refuses any other. */
function isLater(a: string, b: string): boolean {
  const full = (date: string): string => date.length === 20 ? `${date.slice(0, 19)}.000Z` : date;
  return full(a) > full(b);
}
/**
 * The terms an approver grants for a request (its terms `requestTermsJson`), narrowed by `grant` (`ServiceGrant`): the
 * services it names and no other; the records it names, or as asked when it names neither records nor a service; `expires`
 * no later than a requested one; `conditions` added to any the request carries. A grant wider than the request, or one
 * that would leave no `records` or `services`, is `invalidCommand`.
 */
export function narrowedTerms(requestTermsJson: string, grant: ServiceGrant = {}): string {
  let terms: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(requestTermsJson);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
    terms = { ...(parsed as Record<string, unknown>) };
  } catch { throw new SessionError('invalidCommand'); }
  delete terms.serves; delete terms.import;
  const services = grant.services ?? [];
  if (grant.records !== undefined || services.length > 0) {
    const asked = Array.isArray(terms.records) ? terms.records as { namespace?: unknown }[] : [];
    const named = grant.records ?? [];
    if (!named.every(n => asked.some(r => r.namespace === n))) throw new SessionError('invalidCommand');
    terms.records = asked.filter(r => named.includes(String(r.namespace)));
    if (named.length === 0) { delete terms.records; delete terms.writes; } // the write budget is the records'
  }
  const askedServices = requestedServices(requestTermsJson);
  for (const g of services) {
    const a = askedServices.find(x => x.audience === g.audience);
    if (!a || !purposesCover(a.purposes, g.purposes)) throw new SessionError('invalidCommand');
  }
  if (services.length > 0) terms.services = sortedServices(services); else delete terms.services;
  // Sessions sign only for services.
  if (services.length === 0 || grant.sessions === false) delete terms.depth;
  if (grant.expires !== undefined) {
    if (typeof terms.expires === 'string' && isLater(grant.expires, terms.expires)) throw new SessionError('invalidCommand');
    terms.expires = grant.expires;
  }
  if (grant.conditions !== undefined && grant.conditions.length > 0) {
    const held = Array.isArray(terms.conditions) ? terms.conditions as unknown[] : [];
    const seen = new Set(held.map(canonicalJson));
    terms.conditions = [...held, ...grant.conditions.filter(c => !seen.has(canonicalJson(c)))];
  }
  if (terms.records === undefined && terms.services === undefined) throw new SessionError('invalidCommand');
  return canonicalJson(terms);
}
/** The digest an object's store path names (`transitions/<digest>.json`). */
export function objectDigest(stores: readonly Store[], prefix: string): string | undefined {
  for (const s of stores) {
    if (prefix !== '' && !s.path.startsWith(prefix)) continue;
    const name = s.path.slice(s.path.lastIndexOf('/') + 1).replace(/\.json$/, '');
    if (/^[0-9a-fA-F]{64}$/.test(name)) return name;
  }
  return undefined;
}
/** `ops/<author>/<namespace>/<clock>-<id>.json`: the operation ID is the part after the clock. */
export function operationId(stores: readonly Store[]): string | undefined {
  for (const s of stores) {
    if (!s.path.startsWith('ops/')) continue;
    const name = s.path.slice(s.path.lastIndexOf('/') + 1).replace(/\.json$/, '');
    const dash = name.indexOf('-');
    if (dash >= 0) return name.slice(dash + 1);
  }
  return undefined;
}
const declaredNames = (engine: ColophonEngine): string[] =>
  (JSON.parse(engine.run(e => e.namespaces_json())) as { namespace: string }[]).map(n => n.namespace);

const knownReasons = new Set(['notFound', 'deleted', 'notGranted', 'unavailable', 'invalidArgument', 'staleCursor', 'contentTooLarge']);
/**
 * The engine's `{"ok":true,"value":X}` outcome as the value's JSON text, or `{"ok":false,"reason":...}`. The value passes
 * through `JSON.parse`, so a `u64` above 2^53 inside it loses precision (a known gap of the `*_json` results,
 * docs/bindings-05.md §9); `view` returns the engine's text untouched.
 */
export function queryResult(text: string): string {
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { return text; }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return text;
  const o = parsed as { ok?: unknown; value?: unknown; reason?: unknown };
  if (o.ok === true && 'value' in o) return JSON.stringify(o.value);
  const reason = typeof o.reason === 'string' && knownReasons.has(o.reason) ? o.reason : 'unavailable';
  return JSON.stringify({ ok: false, reason });
}

/** A request as an approver sees it: no code (approving spends a confirmed pairing, §9.1). */
function accessRequest(info: RequestInfo): AccessRequest {
  const records = requestedRecords(info.termsJson);
  return { id: info.member, label: info.label, kind: info.kind, termsJson: info.termsJson, record: info.raw,
    namespaces: records.map(r => r.namespace), access: records.some(r => r.access === 'write') ? ['read', 'write'] : ['read'],
    services: requestedServices(info.termsJson) };
}

/** The library and the home addresses a member request's signed body names. */
function requestBody(raw: Uint8Array): { account?: string; endpoints: string[] } {
  const envelope = JSON.parse(new TextDecoder().decode(raw)) as { body: string };
  const body = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(envelope.body), c => c.charCodeAt(0)))) as { account?: string; service?: { endpoints?: string[] } };
  return { account: body.account, endpoints: body.service?.endpoints ?? [] };
}

/**
 * A member's readiness, judged as the core judges a member current (spec §10.1): a member that is missing, revoked,
 * provisional or past its expiry (inclusive: denied only once `nowMs > lastMs`) is `denied` before any namespace is
 * asked about, so a service or identity-only grant, or one with no namespace in `namespaces`, cannot come out `ready`.
 * Then each library namespace: a `notGranted` one its verified grant does not let it read now is skipped (a wider library, an
 * approval that narrowed the request, or one section taken away: the others stay open), unless that leaves none of those
 * the grant names; a missing epoch key is `unavailable`; any other reason, including one this SDK does not know, is `denied`.
 */
export function memberReadiness(member: AccountMember | undefined, nowMs: bigint, namespaces: readonly string[],
  access: (namespace: string) => AccountDenial | undefined): { phase: SessionPhase; readable: string[] } {
  if (!member || member.revokedAt !== undefined || member.provisional || (member.lastMs !== undefined && nowMs > member.lastMs))
    return { phase: { kind: 'denied' }, readable: [] };
  const granted = member.grant?.namespaces ?? [], inForce = member.grant?.readable ?? [];
  const readable: string[] = [];
  let lost = false;
  for (const namespace of namespaces) {
    const denial = access(namespace);
    if (!denial) { readable.push(namespace); continue; }
    if (denial.reason === glue.AccountDenialReason.NotGranted && !inForce.includes(namespace)) { lost ||= granted.includes(namespace); continue; }
    const unavailable = denial.reason === glue.AccountDenialReason.NotReadable || denial.reason === glue.AccountDenialReason.Unavailable;
    return { phase: unavailable ? { kind: 'unavailable', reason: denial.detail } : { kind: 'denied' }, readable: [] };
  }
  return { phase: { kind: lost && readable.length === 0 ? 'denied' : 'ready' }, readable };
}
