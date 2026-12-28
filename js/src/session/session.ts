import { BatchInterruption, ChangeRefused, KeyCustodyError, HomeTransportError, ProvisionRefusal, SessionError, StorageError } from './errors.js';
import { LibraryCatalog, type CatalogNamespace } from './library-catalog.js';
import { base64url, keyDescriptorOf, type AsyncKeyProvider } from './keys.js';
import type { AccountDenial, AccountMember, Controller, Home, SealedSeed } from './records.js';
import { FetchHomeTransport, homeRefusal, HomeWords, type HomeIssue, type HomeTransport } from './transport.js';
import {
  emptyNotices, failureMessage, noDuties, phaseUsable, samePhase, SessionRefusal,
  type AccessRequest, type AddedRecord, type ApprovalStart, type DomainCommand, type HomeFault, type HostDuties, type InvalidOperation, type LibraryRenewal, type LinkedPerson, type ObservedRevision, type RelayedRequest, type ScannedRequest, type SessionConfiguration, type SessionNotices,
  type SessionPhase, type SessionSnapshot, type SessionState, type Submission, type SendOnlyResult, type SyncNowOptions, type SyncNowResult, type Suggestion, type WriteReceipt, type ServiceGrant, type ChangeOptions, type LeavingBehind, type LibraryReader,
} from './types.js';
import { glue, isAccountFault } from './wasm.js';
import type { InboxCall } from './home-inbox.js';
import { Modules } from './modules.js';
import { BrowserPush, type PushOptions, type PushState } from './web-push.js';
import { homeRefusalOf, reasonFor, removedAtHome, type LibraryReason } from './reasons.js';
import { attachPageEvents, LibraryScheduler, type JobNext, type LibraryJob } from './scheduler.js';
import { fellShort } from './sync-status.js';
import { cannotReadHistory, canonicalJson, narrowedTerms, retrySync, SessionWorker, type ExchangeResult, type HomeWait, type OnlyThese } from './worker.js';

const describe = (error: unknown): string => error instanceof Error ? error.message : String(error);
const sleep = (ms: number, signal: AbortSignal): Promise<void> => new Promise(resolve => {
  if (signal.aborted) { resolve(); return; }
  const timer = setTimeout(done, ms);
  function done(): void { clearTimeout(timer); signal.removeEventListener('abort', done); resolve(); }
  signal.addEventListener('abort', done, { once: true });
});

/** How long the first rows have the page to themselves before the records behind them load. */
const FIRST_ROWS_MS = 50;

/** Told of each exchange with the homes: `started` before it, and what it answered when it ended, with what kept a home from taking everything. */
export type ExchangeObserver = () => (why?: LibraryReason) => void;

/** What kept a home from taking everything this device holds, or undefined when nothing did. */
function exchangeReason(result: ExchangeResult, homes: Home[]): LibraryReason | undefined {
  if (removedAtHome({ homes, homeIssues: result.issues, homeFaults: result.faults })) return { code: 'removed', sinceMs: null, canStillRead: true };
  for (const { problem } of result.issues) {
    switch (problem.kind) {
      case 'authorityDeferred': continue;
      case 'offline': case 'tooSlow': return { code: 'offline', retryAtMs: null };
      case 'homeUnavailable': return { code: 'homeBusy', retryAtMs: problem.retryAfterSeconds === undefined ? null : Date.now() + problem.retryAfterSeconds * 1000 };
      case 'remoteCallRefused': case 'callRefused': return { code: 'homeRefusedChanges', refusal: homeRefusalOf(problem.code) ?? 'unnamed' };
      default: return { code: 'notSyncing' };
    }
  }
  return result.unauthorized || result.failed || result.homeUnavailable || result.stopped || result.faults.some(f => f.fault.kind !== glue.ExchangeFaultKind.More) ? { code: 'notSyncing' } : undefined;
}

/**
 * The one object a web app holds over one Colophon 0.5 account: it opens the account's records, unlocks this device's
 * member, keeps the engine fresh as the store and the homes change, performs writes with observed revisions, and
 * surfaces what a person must see (pending changes, unseen activations, "this account has no home", update required).
 * Own exactly one per page and account, and call `init()` (the wasm module) before constructing it.
 *
 * Published state is `state`, a value the session replaces on every change and never changes in place (read-only); `subscribe` is told when it is. What the
 * session decides: nothing about the account. Every verdict is the engine's. The twin of the Swift and Kotlin
 * `ColophonSession`, with the same names where JavaScript allows.
 */
export class ColophonSession {
  /** @internal */
  readonly worker: SessionWorker;
  readonly homesConfigured: boolean;
  /** The most writes one `perform` takes. */
  static readonly maximumBatchCount = 256;
  /** Whether this open still has to look for the shared catalog. */
  private catalogUnchecked: boolean;
  private current: SessionState;
  private readonly listeners = new Set<(state: SessionState) => void>();
  private restoring: Promise<void> | undefined;
  private usable = false;
  private commandFailureRevision = 0;
  /** Counts the refreshes that moved `ready` to `refreshing`; only the latest such refresh puts `ready` back. */
  private refreshMark = 0;
  /** A test seam: awaited by every refresh after the worker answered and before its outcome is published. Unset outside tests. @internal */
  refreshWillFinish: (() => Promise<void>) | undefined;
  private retryCreate = false;
  private creating = false;
  /** Stream hosts that run a `syncNow` of their own when the home says something changed. @internal */
  streamHosts = 0;
  /** The end of the test library being made, kept for `retry`. */
  private createExpiresMs: number | undefined;
  private readonly submissions = new Map<string, Submission>();
  /** Aborted by `shutdown`: every loop and every pass in flight ends. */
  private readonly life = new AbortController();
  private syncing: AbortController | undefined;
  private unwatch: (() => void) | undefined;
  private syncTail: Promise<unknown> = Promise.resolve();
  /** What runs this session's background work: its own, or the one its configuration named. */
  readonly scheduler: LibraryScheduler;
  private readonly detachPage: (() => void) | undefined;
  private readonly syncJob: LibraryJob;
  /** @internal */
  readonly dueJob: LibraryJob;
  private readonly refreshJob: LibraryJob;
  private readonly checkpointJob: LibraryJob;
  private readonly resealJob: LibraryJob;
  private readonly loadJob: LibraryJob;
  private loading: Promise<void> | undefined;
  private syncFailures = 0;
  /** What the homes that asked for time left of the last exchange. */
  private homeWait: HomeWait | undefined;
  private exchanging = false;
  /** The record store changed and this session has not read it since. */
  private changedOutside = false;
  private readonly exchanges = new Set<ExchangeObserver>();
  /** In-progress blob downloads by digest. @internal */
  readonly blobDownloads = new Map<string, { completed: number; total: number }>();

  /** @internal */
  readonly push: BrowserPush;

  constructor(configuration: SessionConfiguration) {
    this.worker = new SessionWorker(configuration);
    this.push = new BrowserPush(this.worker, this.life.signal, push => this.set({ push }));
    this.homesConfigured = (configuration.homes ?? []).length > 0;
    this.catalogUnchecked = configuration.ownerController !== undefined;
    this.scheduler = configuration.scheduler ?? new LibraryScheduler();
    this.detachPage = configuration.scheduler ? undefined : attachPageEvents(this.scheduler).detach;
    this.syncJob = this.scheduler.register('sync', ['foreground', 'homeEvent', 'networkChange'], () => this.runSyncJob(), { paused: true, keepsProcess: true });
    this.dueJob = this.scheduler.register('due', ['foreground'], () => this.runDueJob(), { paused: true });
    this.refreshJob = this.scheduler.register('refresh', ['foreground'], async () => { if (this.changedOutside) await this.refreshKeeping(true); return undefined; });
    this.checkpointJob = this.scheduler.register('checkpoint', ['leaving'], async trigger => {
      try { await this.worker.saveCheckpoint(trigger === 'leaving'); } catch (error) { this.set({ lastError: describe(error) }); }
      return undefined;
    });
    this.resealJob = this.scheduler.register('reseal', [], async () => { try { await this.worker.saveCheckpoint(true); } catch { /* the checkpoint job reports it */ } return undefined; });
    this.loadJob = this.scheduler.register('load', ['foreground'], async () => { await this.finishLoad(); return undefined; });
    this.current = Object.freeze<SessionState>({
      phase: { kind: 'opening' }, revision: 0, namespaceRevisions: {}, members: [], libraryKeys: [], libraryOwnerSlots: [], requests: [], context: crypto.randomUUID(), notices: emptyNotices,
      homes: [], duties: noDuties, syncState: this.homesConfigured ? { kind: 'idle' } : { kind: 'disabled' }, settledSyncState: { kind: 'idle' }, homeFaults: [], homeIssues: [], setupPending: false,
    });
  }

  /** Follows every exchange with the homes (the outbox: what was sent, and what kept the rest). Returns the function that stops it. */
  observeExchanges(observer: ExchangeObserver): () => void { this.exchanges.add(observer); return () => { this.exchanges.delete(observer); }; }

  /** Everything the session publishes. */
  get state(): SessionState { return this.current; }
  /** Calls `listener` after every change of `state`. Returns the function that stops it. */
  subscribe(listener: (state: SessionState) => void): () => void { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; }
  get phase(): SessionPhase { return this.current.phase; }
  get revision(): number { return this.current.revision; }
  get libraryId(): string | undefined { return this.current.libraryId; }
  get memberId(): string | undefined { return this.current.memberId; }
  get members(): AccountMember[] { return this.current.members; }
  /** The keys that may change this library (`addController`, `removeFollowUp`), as this device knows them. Empty while it is not open. */
  get libraryKeys(): Controller[] { return this.current.libraryKeys; }
  get requests(): AccessRequest[] { return this.current.requests; }
  get notices(): SessionNotices { return this.current.notices; }
  get homes(): Home[] { return this.current.homes; }
  /** When this test library ends (ms since the epoch), or undefined for a lasting library. */
  get testLibraryEndsMs(): number | undefined { return this.current.testLibraryEndsMs; }
  /** Since when this app has got no further though a home has more: say so only after `CANNOT_FOLLOW_MS`. */
  get cannotFollowSinceMs(): number | undefined { return this.current.cannotFollowSinceMs; }
  get duties(): HostDuties { return this.current.duties; }
  get homeFaults(): HomeFault[] { return this.current.homeFaults; }
  get homeIssues(): HomeIssue[] { return this.current.homeIssues; }
  get lastError(): string | undefined { return this.current.lastError; }
  get observedRevision(): ObservedRevision { return { context: this.current.context, revision: this.current.revision }; }
  get hasUsableContent(): boolean { return this.usable && phaseUsable(this.current.phase); }
  /** @internal */
  get context(): string { return this.current.context; }

  private set(change: Partial<SessionState>): void {
    const settled = change.syncState && change.syncState.kind !== 'syncing' ? { settledSyncState: change.syncState } : {};
    this.current = Object.freeze({ ...this.current, ...settled, ...change });
    if (change.phase?.kind === 'denied') this.push.accessEnded = true;
    for (const listener of [...this.listeners]) { try { listener(this.current); } catch { /* a listener's failure is its own */ } }
  }

  /** Stops the background loops, aborts what is in flight and locks the engine. The session is unusable afterwards. */
  shutdown(): void {
    this.life.abort(new SessionError('cancelled'));
    this.stopSync();
    this.unwatch?.(); this.unwatch = undefined;
    this.detachPage?.();
    for (const job of [this.syncJob, this.dueJob, this.refreshJob, this.checkpointJob, this.resealJob, this.loadJob]) this.scheduler.remove(job);
    this.worker.lock();
    this.usable = false;
  }

  private scheduleCheckpoint(): void {
    this.scheduler.wake(this.checkpointJob, 1000, { inBackground: true, replace: true });
    this.scheduler.wake(this.resealJob, 2000, { replace: true });
  }
  /**
   * A library opened from this device's saved copy shows its first rows from it; the records behind them load here, a
   * moment later so the page can draw first, and before any exchange. A call that needs the records loads them sooner.
   */
  private finishLoad(): Promise<void> {
    if (!this.worker.hasDeferredLoad) return this.loading ?? Promise.resolve();
    return this.loading ??= (async () => {
      const lease = this.context;
      try {
        await sleep(FIRST_ROWS_MS, this.life.signal);
        const snapshot = await this.worker.finishDeferredLoad();
        if (snapshot && lease === this.context) this.apply(snapshot);
      } catch (error) { if (!this.life.signal.aborted && lease === this.context) this.fail(error); } finally { this.loading = undefined; }
    })();
  }
  /** Persist the sealed saved state now (it is otherwise saved one second after the last change, and when the page is hidden). */
  async flushCheckpoint(): Promise<void> { await this.worker.saveCheckpoint(); }

  /** A shared completion barrier: dependent startup work awaits this before using the session. */
  restore(): Promise<void> { return this.restoring ??= this.runRestore(); }
  private async runRestore(): Promise<void> {
    const lease = this.context;
    this.startWatching();
    try {
      const snapshot = await this.worker.restore();
      if (lease === this.context) this.apply(snapshot);
    } catch (error) { if (lease === this.context) this.fail(error); }
    // With a home, the first exchange brings in what other devices declared, and the check follows it.
    if (!this.homesConfigured) await this.openCatalog();
    this.startBackground();
  }
  /**
   * Declares the shared catalog for an app that lists one of its namespaces, once an open, and opens only the listed ones to
   * this device. Housekeeping, not something the
   * person asked for: a failure is not shown, and the next open tries again.
   */
  private async openCatalog(): Promise<void> {
    if (!this.catalogUnchecked || !phaseUsable(this.current.phase) && this.current.phase.kind !== 'denied') return;
    this.catalogUnchecked = false;
    const catalog = LibraryCatalog.defaultNamespaces;
    if (!catalog.some(n => this.worker.configuration.namespaces.includes(n.namespace))) return;
    const lease = this.context;
    try {
      const snapshot = await this.worker.ensureCatalog(catalog, this.worker.configuration.namespaces, this.life.signal);
      if (snapshot && lease === this.context) this.apply(snapshot);
    } catch { /* tried again at the next open, or by `ensureCatalog` */ }
  }

  refresh(): Promise<void> { return this.refreshKeeping(false); }
  private async refreshKeeping(_preservingCommandFailure: boolean): Promise<void> {
    await this.restore();
    const lease = this.context;
    const failureRevision = this.commandFailureRevision;
    let marked = false;
    this.changedOutside = false;
    if (this.phase.kind === 'ready') { this.set({ phase: { kind: 'refreshing' } }); this.refreshMark++; marked = true; }
    // This refresh's generation. A refresh that a newer one has since re-marked is stale: its outcome (snapshot or error) is
    // dropped and the phase follows the newer one.
    const generation = this.refreshMark;
    const current = (): boolean => generation === this.refreshMark && lease === this.context;
    // A command that failed while this refresh was in flight keeps the phase its failure set; a failure that set none (a
    // cancelled key prompt) leaves the refresh's own outcome to decide.
    const failureHoldsPhase = (): boolean => failureRevision !== this.commandFailureRevision && this.phase.kind !== 'refreshing';
    try {
      const snapshot = await this.worker.refresh();
      await this.refreshWillFinish?.();
      if (!current()) return;
      if (snapshot.phase.kind === 'ready' && failureHoldsPhase()) return;
      this.apply(snapshot);
      this.startWatching();
    } catch (error) {
      if (current() && !failureHoldsPhase()) this.fail(error);
    } finally {
      // A finished refresh never leaves the phase at `refreshing`: whatever path ends it (a snapshot apply() ignored, a
      // failure that set no phase), the phase this refresh replaced comes back.
      if (marked && current() && this.phase.kind === 'refreshing') this.set({ phase: { kind: 'ready' } });
    }
  }

  /**
   * Creates the account for this device: the owner controller, this device's member, and (spec §18) the configured
   * homes appointed at once, with the creation's own engine (a passkey owner is asked once).
   *
   * `expiresMs` makes a test library: its end is signed into it, and its home removes it then. Only a loopback home or
   * the configured staging home may keep one; with any other this throws before the home is asked for anything.
   */
  async create(options: { expiresMs?: number } = {}): Promise<void> {
    this.worker.requireOwnerController();
    await this.restore();
    // A new account, or the unfinished setup of one this device made.
    if (this.phase.kind !== 'noLibrary' && !this.current.setupPending) return;
    const expiresMs = options.expiresMs ?? this.createExpiresMs;
    if (expiresMs !== undefined) this.worker.checkTestLibrary(expiresMs);
    this.retryCreate = true; this.createExpiresMs = expiresMs;
    this.set({ phase: { kind: 'creating' } });
    const lease = this.context;
    try {
      const snapshot = await this.worker.create(this.life.signal, expiresMs);
      if (lease !== this.context) return;
      // The check exchanges beside the queue, so `sendOnly` waits until it is through.
      this.creating = true;
      this.apply(snapshot); this.retryCreate = false; this.createExpiresMs = undefined; this.catalogUnchecked = true;
      try { await this.openCatalog(); } finally { this.creating = false; }
      this.startWatching(); this.startBackground();
      if (this.homesConfigured) { try { this.apply(await this.worker.registerRoutes()); } catch { /* shown as an unregistered route */ } }
    } catch (error) {
      if (lease !== this.context) return;
      if (error instanceof SessionError && error.code === 'noHome') { this.retryCreate = false; this.set({ lastError: error.message, phase: { kind: 'noLibrary' } }); return; }
      this.fail(error);
      // If the genesis was stored before the failure, say so: the phase and `setupPending` tell the app that retry finishes it.
      try {
        const snapshot = await this.worker.refresh();
        if (lease === this.context && snapshot.setupPending) { this.apply(snapshot); this.set({ lastError: describe(error) }); }
      } catch { /* the failure above stands */ }
    }
  }
  /** Retries the lifecycle action that failed, an interrupted create included. */
  async retry(): Promise<void> {
    await this.refresh();
    if (this.current.setupPending || (this.retryCreate && this.phase.kind === 'noLibrary')) await this.create();
  }

  /**
   * One write, bound to the revision observed when the person began the action. The first one about which apps open a library
   * marks this device as its owner's, which can throw `LeavesBehindError` before anything changes.
   */
  perform(command: DomainCommand, observed: ObservedRevision, options?: LeavingBehind): Promise<WriteReceipt>;
  /** Several writes in order, at most `maximumBatchCount`. One that fails after the first is a `BatchInterruption` with the receipts of those saved. */
  perform(commands: readonly DomainCommand[], observed: ObservedRevision, options?: LeavingBehind): Promise<WriteReceipt[]>;
  perform(input: DomainCommand | readonly DomainCommand[], observed: ObservedRevision, options: LeavingBehind = {}): Promise<WriteReceipt | WriteReceipt[]> { return this.performAll(input, observed, undefined, options); }
  /** `perform`, with `keeping` told the signed operation before the record store takes it (the outbox). @internal */
  async performKeeping(command: DomainCommand, observed: ObservedRevision, keeping: (operation: { id: string; path: string }) => Promise<void>): Promise<WriteReceipt> {
    return await this.performAll(command, observed, keeping) as WriteReceipt;
  }
  private async performAll(input: DomainCommand | readonly DomainCommand[], observed: ObservedRevision,
    keeping?: (operation: { id: string; path: string }) => Promise<void>, options: LeavingBehind = {}): Promise<WriteReceipt | WriteReceipt[]> {
    const commands = 'namespace' in input ? [input] : input;
    if (commands.length > ColophonSession.maximumBatchCount) throw new SessionError('invalidCommand');
    const receipts = await this.writing(observed, async signal => commands.length === 0 ? undefined : this.worker.write(commands, observed.revision, signal, keeping, options.leaveBehind));
    return 'namespace' in input ? receipts[0]! : receipts;
  }
  /**
   * Suggests one command (spec §11.6): signed, and nothing changes until a person who may write there accepts it. For an app that
   * may not make a record itself, such as its own `library.app` where the library's owner is on another device.
   */
  async propose(command: DomainCommand, observed: ObservedRevision): Promise<WriteReceipt> {
    return (await this.writing(observed, signal => this.worker.propose(command, observed.revision, signal)))[0]!;
  }
  /** What is suggested in `namespace` and waits for a person. */
  async suggestions(namespace: string): Promise<Suggestion[]> { await this.restore(); return this.worker.suggestions(namespace); }
  /** Accepts or declines suggestions, all in one namespace, with this device's write access. An accepted one then counts as its writer's own change. Throws `LeavesBehindError` as `perform` does, and for the first yes to several records in a section. */
  async resolve(suggestions: readonly Suggestion[], accept: boolean, observed: ObservedRevision, options: LeavingBehind = {}): Promise<void> {
    const namespace = suggestions[0]?.namespace;
    if (namespace === undefined || suggestions.some(s => s.namespace !== namespace)) throw new SessionError('invalidCommand');
    await this.writing(observed, signal => this.worker.resolve(namespace, suggestions.map(s => s.id), accept, observed.revision, signal, options.leaveBehind));
  }
  private async writing(observed: ObservedRevision, write: (signal: AbortSignal) => Promise<{ receipts: WriteReceipt[]; snapshot: SessionSnapshot } | undefined>): Promise<WriteReceipt[]> {
    await this.restore();
    if (observed.context !== this.context) throw new SessionError('destinationChanged');
    try {
      const written = await write(this.life.signal);
      if (!written) return [];
      const { receipts, snapshot } = written;
      if (observed.context !== this.context) throw new SessionError('destinationChanged');
      this.apply(snapshot);
      if (this.homesConfigured) this.requestSync();
      return receipts;
    } catch (error) {
      if (error instanceof BatchInterruption) {
        // What was saved before it stopped is shown and sent.
        if (observed.context === this.context) { await this.refresh(); this.handleCommandError(error.cause); }
        if (this.homesConfigured) this.requestSync();
        throw error;
      }
      if (error instanceof SessionRefusal) {
        if (observed.context === this.context) this.showRefusal(error);
        throw error.error;
      }
      if (observed.context === this.context) this.handleCommandError(error);
      throw error;
    }
  }

  /**
   * Approves a member's request with the owner controller, spending `pairing`: confirmed on this device for exactly this
   * request's key (spec §9.1), by the six-digit code (`beginApproval`, `approvalCode`, then `confirmPairing(pairing)` once the
   * person saw the same digits on both devices), by `scanRequest`, or by the check of a `relayedRequest`. Any other pairing is refused, and signing the approval
   * spends it. The default omits services. Explicit `terms` overrides the requested terms: their JSON as given, or a `ServiceGrant` that narrows the
   * request (the services and records it names, an expiry, conditions; `narrowedTerms`), refused as `invalidCommand` if it would widen it.
   */
  async approve(request: AccessRequest, pairing: glue.AccountPairing, terms?: string | ServiceGrant, options: ChangeOptions = {}): Promise<void> {
    this.worker.requireOwnerController();
    const termsJson = typeof terms === 'object' ? narrowedTerms(request.termsJson, terms) : terms;
    return this.owner(signal => this.worker.approve(request, pairing, termsJson, signal, options));
  }

  // Calls for services (§12)

  /**
   * Signs a call (spec §12.2) for `audience` and `purpose` with `args` (a JSON object, as its JSON text or a value) by
   * this device's member key, and returns the call's bytes base64url-encoded, ready for `Authorization: Colophon <call>`.
   * Refused locally, with nothing sent anywhere: a service this session did not ask for (`refused:outOfScope`, before the
   * key is asked), and any call the core's own §12.3 check refuses over what this device holds (its grant's services,
   * expiry or conditions, a revocation it holds). Sign a fresh call for each request: a home refuses a replay.
   */
  async signCall(audience: string, purpose: string, args: string | Record<string, unknown>): Promise<string> {
    await this.restore();
    const argsJson = typeof args === 'string' ? args : canonicalJson(args);
    return base64url(await this.worker.signCall(audience, purpose, argsJson, this.life.signal));
  }

  /** A signed call for this library's inbox at its first home (`listRequests`, `declineRequest`). @internal */
  async inboxCall(method: 'GET' | 'POST', path: string): Promise<InboxCall> {
    await this.restore();
    const { call, home } = await this.worker.inboxCall(method, path, this.life.signal);
    return { home: home.endpoint, transport: home.transport, authorization: `Colophon ${base64url(call)}` };
  }

  /**
   * Provisions a slot at a home's door by this member's grant (the reference home's gate `"grant"`, relay/README.md):
   * signs a fresh call for `audience` with purpose `home.provision` and args exactly the body `{"account","base","slot"}`,
   * POSTs the body to `door` with `Content-Type: application/json`, its `Content-Length` and `Authorization: Colophon
   * <call>`, and returns the home's signed member request (§9.1). So it plugs into `HomeConfiguration.request`:
   * `request: account => rig.provisionRequest(door, audience, slot, base, account)`. A refusal is a `ProvisionRefusal`
   * with the door's status and code; the signer's own refusal is the engine's fault and sends nothing. `transport`
   * defaults to `FetchHomeTransport` (`allowsLoopbackHttp` for a test door on loopback).
   */
  async provisionRequest(door: string, audience: string, slot: string, base: string, account: string,
    options: { transport?: HomeTransport; allowsLoopbackHttp?: boolean } = {}): Promise<Uint8Array> {
    const body = canonicalJson({ account, base, slot });
    const call = await this.signCall(audience, 'home.provision', body);
    const bytes = new TextEncoder().encode(body);
    const transport = options.transport ?? new FetchHomeTransport({ allowingLoopbackHttp: options.allowsLoopbackHttp ?? false });
    const answer = await transport.send({ method: 'POST', url: door, body: bytes, headers: [
      { name: 'Content-Type', value: 'application/json' }, { name: 'Content-Length', value: String(bytes.length) },
      { name: 'Authorization', value: `Colophon ${call}` },
    ] }, this.life.signal);
    if (answer.status === 200) return answer.body;
    const refusal = homeRefusal(answer);
    throw new ProvisionRefusal(answer.status, refusal?.code, refusal?.retryAfterSeconds);
  }

  // Pairing before approval (§7.3)

  /**
   * The joining device, code path: a pairing for this device's member key. Send `pairing.commitment()` to the approving
   * device; when its nonce arrives, `pairing.receive_nonce(na)` gives the reveal to send back and `pairing.digits()` the six
   * digits to show. On a match `confirmPairing(pairing)`, otherwise `rejectPairing(pairing)`.
   */
  async beginJoinPairing(): Promise<glue.AccountPairing> { await this.restore(); return this.worker.beginJoinPairing(); }
  /** The approving device's person starts a ceremony for one incoming commitment: send `nonce` back. Call it only when the person asked (an incoming commitment is never started by itself). One ceremony at a time; every start counts toward five an hour until it confirms (§7.3). */
  async beginApproval(commitment: Uint8Array): Promise<ApprovalStart> { this.worker.requireOwnerController(); await this.restore(); return this.worker.beginApproval(commitment); }
  /** The approving device received the reveal: the six digits to show. A reveal that does not open the commitment aborts and counts as a failure. */
  async approvalCode(pairing: glue.AccountPairing, e: Uint8Array, nb: Uint8Array): Promise<string> { this.worker.requireOwnerController(); return this.worker.approvalCode(pairing, e, nb); }
  /** The codes differed or the person stopped: the session ends on this device and counts as a failure. */
  rejectPairing(pairing: glue.AccountPairing): Promise<void> { return this.worker.rejectPairing(pairing); }
  /** Ends a ceremony this device started (the person cancelled, the other device went away). It stays counted. */
  async abandonApproval(pairing: glue.AccountPairing): Promise<void> { this.worker.requireOwnerController(); return this.worker.abandonApproval(pairing); }
  /** What a device about to be let in has to read (`account_reads_of` what it says of itself). 0: any version opens the library. */
  async libraryNeeds(): Promise<number> { await this.restore(); return this.worker.libraryNeeds(); }
  /** The approving device scanned a request from the joining device's screen (its canonical envelope, §9.1). Nothing is stored. */
  async scanRequest(data: Uint8Array): Promise<ScannedRequest> { this.worker.requireOwnerController(); await this.restore(); return this.worker.scanRequest(data); }
  /**
   * The approving device got a request any other way than from the joining device's screen: a home, a message, a link, a
   * pasted line. Whoever carried it could have put another in its place, so show its `check` and ask the person whether the
   * joining device shows the same: `confirmPairing(pairing)` if it does, then `approve`; otherwise `rejectPairing(pairing)`.
   */
  async relayedRequest(data: Uint8Array): Promise<RelayedRequest> { this.worker.requireOwnerController(); await this.restore(); return this.worker.relayedRequest(data); }
  /** The person says both screens show the same check or code: `approve` takes `pairing`, and the next request needn't wait for it. */
  async confirmPairing(pairing: glue.AccountPairing): Promise<void> { return this.worker.confirmPairing(pairing); }
  /** What one named act of the library's law would change, before anyone signs. `args` is the act's one object. */
  async previewAct(act: string, args: unknown): Promise<string> { await this.restore(); return this.worker.previewAct(act, args); }
  /** Does one named act of the library's law, signed by the owner key on this device. `options.keeping`: as for `enactChange`. */
  performAct(act: string, args: unknown, options: ChangeOptions = {}): Promise<void> { return this.act(act, args, options); }
  private act(act: string, args: unknown, options: ChangeOptions, approved: readonly unknown[] = []): Promise<void> {
    return this.owner(signal => this.queueSync(() => this.worker.performAct(act, args, signal, options, false, approved)));
  }
  /** The modules this library installs: read a document, preview, install, upgrade, remove, list. */
  readonly modules = new Modules({
    read: async document => { await this.restore(); return this.worker.readModule(document); },
    list: async () => { await this.restore(); return this.worker.listModules(); },
    preview: async (act, args) => { await this.restore(); return this.worker.previewModule(act, args); },
    addKinds: (args, options) => this.owner(signal => this.queueSync(() => this.worker.addModuleKinds(args, signal, options))),
    readyToTranslate: async options => {
      const { translations } = LibraryCatalog, { namespace } = translations;
      if (!this.worker.lists(namespace)) throw new SessionError('invalidCommand', { message: `This app doesn't open ${namespace}, where a module's translations are kept.` });
      if (!this.worker.writes(namespace)) await this.ensureCatalog([translations]);
      if (!this.worker.writes(namespace)) throw new SessionError('invalidCommand', { message: `This device may not write ${namespace}, where a module's translations are kept.` });
      await this.owner(signal => this.queueSync(() => this.worker.beOwners(namespace, signal, options)));
    },
    translate: async (act, args, options) => {
      const commands = this.worker.moduleTranslations(act, args);
      if (commands.length > 0) await this.perform(commands, this.observedRevision, options);
    },
    perform: (act, args, approved, options) => this.act(act, args, options, approved),
  });
  revoke(memberId: string, options: ChangeOptions = {}): Promise<void> { return this.owner(signal => this.queueSync(() => this.worker.revoke(memberId, signal, options))); }
  /** Declares namespaces with kind documents. Open one to an existing member afterwards with `performAct('member.access', …)`. */
  addNamespaces(declarations: { namespace: string; kinds: unknown[] }[], options: ChangeOptions = {}): Promise<void> {
    return this.owner(signal => this.worker.addNamespaces(JSON.stringify(declarations), signal, options));
  }
  /**
   * Declares Colophon's shared catalog (`LibraryCatalog`) in a library that lacks part of it, and gives this device write
   * access to the parts this session lists, or to all of `catalog` when the app names it, when this device holds the library's own key as a device key. A passkey owner is never asked: nothing
   * happens then, and another device or the CLI declares it. Safe to call on every open; it writes only what is missing. A
   * session that lists a catalog namespace does this by itself.
   */
  async ensureCatalog(catalog?: readonly CatalogNamespace[]): Promise<void> {
    const write = catalog?.map(n => n.namespace) ?? this.worker.configuration.namespaces;
    await this.restore();
    const lease = this.context;
    const snapshot = await this.queueSync(() => this.worker.ensureCatalog(catalog ?? LibraryCatalog.defaultNamespaces, write, this.life.signal));
    if (snapshot && lease === this.context) this.apply(snapshot);
  }
  /** Replaces one kind document with an additive higher version. */
  updateKind(namespace: string, document: unknown, options: ChangeOptions = {}): Promise<void> {
    return this.owner(signal => this.worker.updateKind(namespace, JSON.stringify(document), signal, options));
  }
  /** Signs an attestation from this person's account for a member key in a project account. */
  async memberLinkProof(project: string, member: string, home: string): Promise<Uint8Array> {
    this.worker.requireOwnerController();
    await this.restore();
    return this.worker.memberLinkProof(project, member, home, this.life.signal);
  }
  /** Verifies a member-link attestation at the person's home and stores it in this project. */
  linkMember(proof: Uint8Array, transport?: HomeTransport, options: ChangeOptions = {}): Promise<void> {
    return this.owner(signal => this.worker.linkMember(proof, transport, signal, options));
  }
  /** Resolves a project member's stored link at the person's home. */
  async linkedPerson(member: string, transport?: HomeTransport): Promise<LinkedPerson | undefined> {
    await this.restore();
    return this.worker.linkedPerson(member, transport, this.life.signal);
  }
  /** Admits this device's member key with the owner controller it also holds, for this session's namespaces. */
  admitThisDevice(options: ChangeOptions = {}): Promise<void> { return this.owner(signal => this.worker.admitOwnDevice(signal, options)); }
  /** Every declared namespace: `{namespace, epoch, kinds}` from the verified history. */
  async declaredNamespaces(): Promise<{ namespace: string; epoch: number; kinds: unknown[] }[]> {
    await this.restore();
    return JSON.parse(this.worker.declaredNamespaces()) as { namespace: string; epoch: number; kinds: unknown[] }[];
  }
  /** Leaves locally; does not revoke the member or delete the person's records. */
  async leave(): Promise<void> {
    await this.restore();
    const pushed = await this.push.forget();
    try { await this.worker.leave(); } catch (error) { if (pushed) void this.push.restore().catch(() => { /* off until it is turned on again */ }); throw error; }
    this.stopSync(); this.invalidateContext(); this.set({ phase: { kind: 'noLibrary' } });
  }
  /** A revoked identity needs fresh keys. */
  async rejoin(keys: AsyncKeyProvider): Promise<void> {
    await this.restore(); this.invalidateContext(); this.set({ phase: { kind: 'opening' } });
    const lease = this.context;
    try { const s = await this.worker.rejoin(keys); if (lease === this.context) { this.apply(s); this.startWatching(); this.startBackground(); } }
    catch (error) { if (lease === this.context) this.fail(error); }
  }
  /** This device's own signed membership request (its canonical envelope), to show as a QR code for the approving device to scan (`scanRequest`). */
  async exportRequest(): Promise<Uint8Array> { await this.restore(); return this.worker.exportRequest(); }

  /** Prepare and save a signed request from just an account ID. Give the bytes to the owner for `scanRequest`, or for
   *  `relayedRequest` with `requestCheck` of them shown here for the person to compare. */
  async requestJoin(account: string, records?: { namespace: string; access: 'read' | 'write' }[]): Promise<Uint8Array> {
    await this.restore();
    return this.worker.requestJoin(account, records, this.life.signal);
  }

  /** Fetch and verify this member's admission from the first configured home. False while waiting for approval. */
  async join(account: string, signal?: AbortSignal): Promise<boolean> {
    await this.restore();
    const snapshot = await this.worker.join(account, signal ? AbortSignal.any([signal, this.life.signal]) : this.life.signal);
    this.apply(snapshot);
    return snapshot.libraryId === account && snapshot.phase.kind !== 'waitingForApproval';
  }

  /**
   * Whether that library let this member in. Only asks its first home: nothing of the library is kept or opened here, for a
   * library whose address the person hasn't confirmed yet. `requestJoin` comes first, as for `join`.
   */
  async wasLetIn(account: string, signal?: AbortSignal): Promise<boolean> {
    await this.restore();
    return this.worker.wasLetIn(account, signal ? AbortSignal.any([signal, this.life.signal]) : this.life.signal);
  }

  /** A bounded core query (`query_json`), fenced against namespace and identity changes. Returns the value's JSON. */
  async query(namespace: string, name: string, argumentsJson = '{}'): Promise<string> {
    await this.restore();
    if (!this.hasUsableContent) throw new SessionError('notReady');
    try { return this.worker.query(namespace, name, argumentsJson); } catch (error) { this.handleCommandError(error); throw error; }
  }
  /** Operations rejected by the current kind fold, in fold order. */
  async invalidOperations(namespace: string): Promise<InvalidOperation[]> {
    const result: unknown = JSON.parse(await this.query(namespace, 'invalidOperations'));
    if (!Array.isArray(result)) {
      throw new SessionError('invalidCommand', { message: `Cannot read invalid operations for ${namespace}.`, cause: result });
    }
    return result as InvalidOperation[];
  }
  /** Writes a display label after this member has write access and a local controller link. */
  async rename(id: string, name: string): Promise<WriteReceipt> {
    await this.restore();
    const observed = this.observedRevision;
    const record: { ok?: boolean; value?: { labels?: Record<string, string> } } | null =
      JSON.parse(await this.query('library.names', 'get', '{"kind":"names","id":"names"}'));
    if (record?.ok === false) throw new SessionError('invalidCommand', { message: 'This device cannot read library.names.' });
    return this.perform({
      namespace: 'library.names', kind: 'names',
      payloadJson: JSON.stringify({ id: 'names', labels: { ...record?.value?.labels, [id]: name } }),
    }, observed);
  }

  /** A verified display label or the short ID. Keep the ID visible when confirming an identity. */
  async displayName(id: string): Promise<string> {
    await this.restore();
    const fallback = [...id].slice(0, 8).join('');
    if (!this.hasUsableContent) return fallback;
    try {
      const result: { name?: string } = JSON.parse(this.worker.query('library.names', 'displayName', JSON.stringify({ id })));
      return result.name ?? fallback;
    } catch {
      return fallback;
    }
  }
  /** The verified reason this member may not write a namespace, or undefined when allowed. */
  async writeDenial(namespace: string): Promise<AccountDenial | undefined> {
    await this.restore();
    return this.worker.writeDenial(namespace);
  }
  /** The namespace's fold as the engine reports it (`view_json`, `{"ok":...,"value":...}`), for screens and tests. */
  async view(namespace: string): Promise<string> {
    await this.restore();
    if (!this.hasUsableContent) throw new SessionError('notReady');
    return this.worker.view(namespace);
  }
  /** Who follows the library and how far, as its homes last heard, newest call first. Empty until a home has said. */
  async readers(): Promise<LibraryReader[]> { await this.restore(); return this.worker.readers(); }
  /** The verified history as the engine reports it (JSON). */
  async ledger(): Promise<string> { await this.restore(); return this.worker.ledger(); }

  // Adding a device, pending changes

  /** Adds one of the library's own keys: a second device's owner key, or a passkey. With `Control` it may change the rules; without, only let others in. */
  async addController(key: AsyncKeyProvider, label: string, roles: glue.ControllerRole[] = [glue.ControllerRole.Approve], options: ChangeOptions = {}): Promise<void> {
    this.worker.requireOwnerController();
    const descriptor = await keyDescriptorOf(key);
    return this.owner(signal => this.queueSync(() => this.worker.addController(descriptor, label, roles, key, signal, options)));
  }
  /**
   * Adds a passkey that opens and changes this library by itself, asked for once. Not `done` while the library's rules hold
   * the change (`notices.waiting`): keep `change`, and call this again with the same key and `made: change` once that is due;
   * it asks for the passkey once more. A change that isn't `made` is never finished here: `enactChange` does, once a person
   * read it.
   */
  async appointKey(key: AsyncKeyProvider, label: string, made?: string, options: LeavingBehind = {}): Promise<{ done: boolean; change?: string }> {
    this.worker.requireOwnerController();
    const descriptor = await keyDescriptorOf(key);
    let done = false, change: string | undefined;
    await this.owner(signal => this.queueSync(async () => {
      const appointed = await this.worker.appointKey(descriptor, label, key, made, signal, options);
      ({ done, change } = appointed);
      return appointed.snapshot;
    }));
    return { done, ...(change === undefined ? {} : { change }) };
  }
  /** Gives a member already in more parts, a later end, or both, while its grant is exactly the `reviewed` one (`worker.renewalReview`). @internal */
  changeAccess(reviewed: LibraryRenewal, change: { records?: readonly AddedRecord[]; expiresMs?: number }, options: LeavingBehind = {}): Promise<void> {
    return this.owner(signal => this.queueSync(() => this.worker.changeAccess(reviewed, change, signal, options)));
  }
  /**
   * Removes one of the library's own keys (`libraryKeys`), never the last that can open and change it. `options.keeping`: as for
   * `enactChange`. A removal the library's rules hold shows in `notices.waiting`; once it is due, removing it again finishes it.
   */
  removeLibraryKey(id: string, options: ChangeOptions = {}): Promise<void> {
    return this.owner(signal => this.queueSync(() => this.worker.removeLibraryKey(id, signal, options)));
  }
  /**
   * Puts a waiting change of law in force once it is due (`notices.waiting`). Where it removes a key, the lock that key
   * opened is replaced, so every passkey that stays has to be asked: `options.keeping` names those the configuration doesn't.
   * It syncs with every home first, and is refused if it would take back what someone wrote while it waited.
   * Call it off and make it again to keep that, or pass `options.asSigned` to leave it out, or when a home is gone for good.
   */
  enactChange(id: string, options: ChangeOptions = {}): Promise<void> {
    return this.owner(signal => this.queueSync(() => this.worker.enactChange(id, signal, options)));
  }
  /** Calls off every waiting change of law. With `options.only` (IDs from `notices.waiting`), nothing is signed when others wait too: `staleRevision`. */
  cancelChanges(options: ChangeOptions = {}): Promise<void> { return this.owner(signal => this.queueSync(() => this.worker.cancelChanges(signal, options))); }
  /** The existing device's half of "add a device": seals the vault seed to the new device. */
  async transferSeed(pairing: glue.AccountPairing): Promise<SealedSeed> { this.worker.requireOwnerController(); await this.restore(); return this.worker.transferSeed(pairing, this.life.signal); }
  /** The new device's half: takes the sealed seed and builds this controller's own slot. */
  acceptSeedTransfer(key: glue.PairingTransferKey, pairing: glue.AccountPairing, sealed: SealedSeed, label: string, options: ChangeOptions = {}): Promise<void> {
    return this.owner(signal => this.worker.acceptSeedTransfer(key, pairing, sealed, label, signal, options));
  }
  /** The removal follow-up (§17.5, `duties.removals`): revokes and removes in one action what a removed key admitted. */
  removeFollowUp(seq: bigint, options: ChangeOptions = {}): Promise<void> { return this.owner(signal => this.queueSync(() => this.worker.removeFollowUp(seq, signal, options))); }
  /** The person keeps what a removed key admitted; the card is not shown again. */
  keepFollowUp(seq: bigint): Promise<void> { return this.owner(() => this.worker.keepFollowUp(seq)); }
  /** One call to veto a pending transition (§17.5): signs, stores, and submits to every home until each receipted it or 300 s passed. */
  async veto(transition: string, options: ChangeOptions = {}): Promise<void> {
    // What is submitted and waited for is the veto object itself, by its own digest.
    // It is done when every home receipted it, or when the transition is no longer pending (a home recorded the veto,
    // after which the other homes have nothing left to receipt).
    await this.submitted('veto', signal => this.worker.veto(transition, signal, options), () => !this.worker.isPending(transition));
  }
  private async submitted(kind: Submission['kind'], body: (signal: AbortSignal) => Promise<{ digest: string; snapshot: SessionSnapshot }>, settled?: () => boolean): Promise<string> {
    this.worker.requireOwnerController();
    await this.restore();
    let digest: string;
    try { const done = await body(this.life.signal); this.apply(done.snapshot); digest = done.digest; }
    catch (error) { this.handleCommandError(error); throw error; }
    await this.submitUntilReceipted(digest, kind, 300_000, settled);
    return digest;
  }
  /** Records that the person saw one activation. A pending transition stays until it is vetoed, activates or is dead. */
  async acknowledgeActivation(seq: bigint): Promise<void> {
    try { this.apply(await this.worker.acknowledgeActivation(seq)); } catch (error) { this.set({ lastError: describe(error) }); }
  }
  /**
   * Records that the person was told of these changes that came second (`notices.cameSecond.changes`, `notices.madeAfterAll`, by ID). Who they
   * would have ended may stay, so what was held back for that goes out.
   */
  async answerCameSecond(changes: string[]): Promise<void> {
    try { this.apply(await this.worker.answerCameSecond(changes)); this.requestSync(); } catch (error) { this.set({ lastError: describe(error) }); }
  }
  /** Tries now what the homes refused of this device's own work for the library (`notices.heldOff`), for a person who doesn't want to wait. */
  async retryHeldOff(): Promise<void> {
    try {
      const snapshot = await this.worker.retryHeldOff();
      if (!snapshot) return;
      this.apply(snapshot);
    } catch (error) { this.set({ lastError: describe(error) }); return; }
    this.requestSync();
    this.scheduler.run(this.dueJob, 'foreground');
  }
  /**
   * Writes again, with its date, what this device wrote after a change that came second and the library can't take
   * (`notices.cameSecond.again`). Only when the person asks. Files stay.
   */
  async writeAgain(): Promise<void> {
    try { const { made, snapshot } = await this.worker.writeAgain(this.life.signal); this.apply(snapshot); if (made) this.requestSync(); }
    catch (error) { this.handleCommandError(error); throw error; }
  }
  /** How many homes hold a verified receipt for a transition, out of how many the account names. */
  receipts(object: string): { receipted: number; homes: number } { return this.worker.receipts(object); }

  private async owner(body: (signal: AbortSignal) => Promise<SessionSnapshot>): Promise<void> {
    this.worker.requireOwnerController();
    await this.restore();
    const lease = this.context;
    try { const s = await body(this.life.signal); if (lease === this.context) this.apply(s); }
    catch (error) { if (lease === this.context) this.handleCommandError(error); throw error; }
  }

  /** §17.5 submission: exchanges with every home, repeated until each receipted `object` or `deadlineMs` passed. */
  async submitUntilReceipted(object: string, kind: Submission['kind'], deadlineMs = 300_000, settled?: () => boolean): Promise<void> {
    if (!this.homesConfigured || object === '') return;
    const end = performance.now() + deadlineMs;
    let wait = 500;
    let last: Submission = { object, kind, receipted: 0, homes: this.homes.length, finished: false };
    this.record(last);
    while (performance.now() < end && !this.life.signal.aborted) {
      await this.syncNow();
      try {
        const counts = this.worker.receipts(object);
        last = { object, kind, receipted: counts.receipted, homes: counts.homes, finished: false };
        this.record(last);
        if (counts.homes === 0 || counts.receipted >= counts.homes || settled?.() === true) break;
      } catch { /* not ready now: try again */ }
      await sleep(Math.min(wait, Math.max(0, end - performance.now())), this.life.signal);
      wait = Math.min(wait * 2, 15_000);
    }
    this.record({ ...last, finished: true });
  }
  private sortedSubmissions(): Submission[] { return [...this.submissions.values()].sort((a, b) => (a.object < b.object ? -1 : a.object > b.object ? 1 : 0)); }
  private record(s: Submission): void {
    this.submissions.set(s.object, s);
    this.set({ duties: { ...this.duties, submissions: this.sortedSubmissions() } });
  }

  // Push (docs/colophon-0.6-stream.md §6)

  /**
   * The person asked to be told, also while the page is closed, of a change that waits. Call it in their click, before
   * anything is awaited: the browser asks for its permission then and at no other time. Call `keepPush` at the open before it:
   * then it is known whether a home can push. Without that the homes are asked first, for two seconds at most. `state.push` says how it stands.
   * Works before the library is open, and while its home can't be reached: it is finished after the next sync.
   */
  turnOnPush(options: PushOptions): Promise<PushState> { return this.push.turnOn(options); }
  /**
   * At every open of the page, whether or not it is on: says how it stands and asks the person nothing. When it is on it
   * registers this browser's address again, with a new subscription where the browser or the home changed theirs.
   */
  async keepPush(options: PushOptions): Promise<PushState> { await this.restore(); return this.push.keep(options); }
  /**
   * The person turned it off: every home deletes this browser's address, and the subscription ends. False when a home
   * couldn't be asked; it is asked again after the next sync, and forgets an address its push service calls dead.
   */
  async turnOffPush(): Promise<boolean> { await this.restore(); return this.push.turnOff(); }

  // Lock

  /**
   * Hides the content and drops every secret the engine holds, at once: it does not wait for an operation in flight
   * or for a key prompt nobody answers (both end as `Locked` or `cancelled`). Call it when the page is hidden.
   */
  lock(): void {
    const snapshot = this.worker.lock();
    this.usable = false;
    this.apply(snapshot);
  }
  async unlock(): Promise<void> {
    const lease = this.context;
    try { const s = await this.worker.unlock(); if (lease === this.context) { this.apply(s); this.startWatching(); } }
    catch (error) { if (lease === this.context) this.fail(error); }
  }

  // Exchange with the homes

  /**
   * Limits passes per home. Requires a positive integer for `maxPasses`.
   * A result with `more: true` means a home reached the limit and its exchange may still need a follow-up.
   */
  syncNow(options: SyncNowOptions): Promise<SyncNowResult>;
  /**
   * Exchanges with every home now, repeating each home's pass until it makes no progress, up to four passes.
   * Refreshes when something arrives and returns false if the exchange fails. Calls queue and can be aborted.
   */
  syncNow(signal?: AbortSignal | null): Promise<boolean>;
  syncNow(signalOrOptions?: AbortSignal | SyncNowOptions | null): Promise<boolean | SyncNowResult> {
    const input = signalOrOptions ?? undefined;
    if (input !== undefined && typeof input !== 'object') {
      return Promise.reject(new TypeError('syncNow expects an AbortSignal or sync options'));
    }
    const limited = input !== undefined && !('aborted' in input);
    const maxPasses = limited ? input.maxPasses : undefined;
    const signal = limited ? input.signal : input;
    if (limited && (maxPasses === undefined || !Number.isInteger(maxPasses) || maxPasses < 1)) {
      return Promise.reject(new RangeError('maxPasses must be a positive integer'));
    }
    if (!this.homesConfigured) return Promise.resolve(limited ? { ok: false, more: false } : false);
    return this.queueSync(async () => {
      const cancel = signal ? AbortSignal.any([signal, this.life.signal]) : this.life.signal;
      const result = await this.runSync(cancel, maxPasses);
      return limited ? result : result.ok;
    });
  }
  /**
   * One exchange that sends the library's homes only these records of this device's, by `WriteReceipt.operationId`, and says
   * what became of each at each home. It reads from the homes as `syncNow` does. Everything else this device has still to
   * send stays here for a later `syncNow`: other records, changes of the library, files and live values.
   *
   * When one of the records can't go, none goes, and `code` and `needs` say why. It never sends a record over an earlier
   * one of this device's in the same section that waits: list that one too, or leave both.
   *
   * Call `stopSync()` and stop a stream host first: the background exchange and a stream's wake send everything, so while
   * either runs this throws `invalidCommand`.
   * What goes wrong with a home or on the way is in the result; it throws when the library isn't ready or the list isn't
   * 1 to 1,000 different records that this device wrote and holds.
   */
  sendOnly(records: readonly string[], options: { signal?: AbortSignal } = {}): Promise<SendOnlyResult> {
    const listed = [...records];
    return this.queueSync(async () => {
      await this.restore();
      if (this.syncing) throw new SessionError('invalidCommand', { message: 'The background exchange sends everything. Call stopSync() first.' });
      if (this.streamHosts > 0) throw new SessionError('invalidCommand', { message: 'A stream host sends everything when the home wakes it. Stop it first.' });
      if (!this.homesConfigured) throw new SessionError('noHome');
      if (this.phase.kind !== 'ready' || this.creating) throw new SessionError('notReady');
      const lease = this.context;
      const signal = options.signal ? AbortSignal.any([options.signal, this.life.signal]) : this.life.signal;
      const only: OnlyThese = { records: listed, homes: [], begun: false };
      let ended: LibraryReason | undefined;
      this.exchanging = true;
      try {
        const result = await this.worker.exchange(signal, undefined, undefined, undefined, only);
        for (const home of only.homes) {
          home.problems = result.issues.filter(i => i.home === home.home).map(i => i.problem);
          home.faults = result.faults.filter(f => f.home === home.home).map(f => f.fault);
        }
      } catch (error) {
        if (!only.begun) throw error;
        ended = reasonFor(error);
      } finally { this.exchanging = false; }
      // It may have brought something in, however it ended.
      if (lease === this.context && !this.life.signal.aborted) await this.refreshKeeping(true);
      return { homes: only.homes, ...(ended ? { ended } : {}) };
    });
  }
  private queueSync<T>(operation: () => Promise<T>): Promise<T> {
    const run = this.syncTail.then(operation);
    this.syncTail = run.catch(() => {});
    return run;
  }
  private async runSync(signal: AbortSignal, maxPasses?: number): Promise<SyncNowResult> {
    this.exchanging = true;
    try { return await this.runExchange(signal, maxPasses); } finally { this.exchanging = false; }
  }
  private async runExchange(signal: AbortSignal, maxPasses?: number): Promise<SyncNowResult> {
    await this.restore();
    if (signal.aborted) return { ok: false, more: false };
    // With no library there is nothing to exchange. A pass here would refresh to `noLibrary` and erase what a failed
    // `create()` just published (its `failed` phase and error), which an app would see as a missing error.
    if (this.current.libraryId === undefined) return { ok: false, more: false };
    // A stopped account runs no exchange (spec §1 "A stop"): not a failure, and nothing to retry.
    if (this.phase.kind === 'stopped') { this.set({ syncState: { kind: 'disabled' } }); return { ok: true, more: false }; }
    this.set({ syncState: { kind: 'syncing' } });
    let more = false;
    let finished = [...this.exchanges].map(started => started());
    const ended = (why?: LibraryReason): void => { for (const tell of finished) tell(why); finished = []; };
    this.homeWait = undefined;
    try {
      const result = await this.worker.exchange(signal, maxPasses, () => { more = true; });
      this.homeWait = result.wait;
      ended(exchangeReason(result, this.current.homes) ?? (more ? { code: 'notSyncing' } : undefined));
      if (result.stopped) { this.set({ syncState: { kind: 'disabled' } }); await this.refreshKeeping(true); return { ok: true, more }; }
      // Keep records received from a reachable home, but only date a successful exchange: a refused write is no sync.
      const ok = !result.unauthorized && !result.failed && !result.homeUnavailable;
      this.set({ homeFaults: result.faults, homeIssues: result.issues, ...(ok && !fellShort({ homeFaults: result.faults, homeIssues: result.issues }) ? { lastSyncedMs: Date.now() } : {}),
        syncState: result.unauthorized ? { kind: 'unauthorized' }
          : result.failed ? { kind: 'error', reason: result.faults.some(f => cannotReadHistory(f.fault)) ? HomeWords.cannotRead : 'A home exchange could not finish.' }
          : result.homeUnavailable ? { kind: 'offline', reason: HomeWords.unavailable } : { kind: 'idle' } });
      if (result.changed || this.phase.kind !== 'ready') await this.refreshKeeping(true);
      else { try { this.apply(await this.worker.currentSnapshot()); } catch { /* the next refresh shows it */ } }
      if (ok && !more && result.faults.length === 0 && result.issues.length === 0) await this.keepUp(signal);
      if (ok) await this.openCatalog();
      // Beside the sync, which never waits for it.
      void this.push.afterSync(this.current).catch(() => { /* asked again after the next one */ });
      return { ok, more };
    } catch (error) {
      ended(reasonFor(error));
      if (error instanceof SessionError && error.code === 'cancelled') { this.set({ syncState: { kind: 'idle' }, settledSyncState: this.current.settledSyncState }); return { ok: false, more }; }
      if (error instanceof HomeTransportError) { this.set({ syncState: { kind: 'offline', reason: error.message }, homeFaults: [], homeIssues: [] }); return { ok: false, more }; }
      this.set({ syncState: { kind: 'error', reason: describe(error) } });
      if (isAccountFault(error) && (error.kind === 'NewerFormat' || error.kind === 'Locked')) this.fail(error);
      return { ok: false, more };
    }
  }

  /** The library's own keys a day's limit or an end of access left owed. They are not what this sync was for, so a failure doesn't fail it. */
  private async keepUp(signal: AbortSignal): Promise<void> {
    if (this.phase.kind !== 'ready') return;
    try { if (await this.worker.keepUp(signal)) { await this.refreshKeeping(true); this.requestSync(); } }
    catch (error) { if (!signal.aborted) this.handleCommandError(error); }
  }

  /** Asks for a background exchange now (a local change, the network came back). */
  requestSync(): void { this.scheduler.run(this.syncJob, 'write'); }
  /** Stops the background exchange. Local storage and the session keep working. */
  stopSync(): void {
    this.syncing?.abort(); this.syncing = undefined;
    this.scheduler.pause(this.syncJob); this.scheduler.pause(this.dueJob);
  }
  private startBackground(): void {
    if (this.life.signal.aborted) return;
    this.scheduler.resume(this.dueJob);
    this.armDue();
    if (!this.homesConfigured || this.syncing) return;
    this.syncing = new AbortController();
    this.syncFailures = 0;
    this.scheduler.resume(this.syncJob);
    this.scheduler.run(this.syncJob, 'foreground');
  }
  /** One exchange. While the page is shown it runs again after `duties.pollIntervalMs`, or as `retrySync` says after a failure. */
  private async runSyncJob(): Promise<JobNext> {
    const signal = this.syncing?.signal;
    if (!signal || signal.aborted) return undefined;
    await this.finishLoad();
    this.homeWait = undefined;
    const ok = this.phase.kind === 'locked' ? true : await this.syncNow(signal);
    const wait = this.homeWait as HomeWait | undefined;
    // A home still waited for is no failure of this exchange, whether the others were all in order or there is none.
    if (ok) this.syncFailures = 0; else if (wait?.failed !== false) this.syncFailures++;
    // Stopped or locked: nothing to repeat. Only an event asks again, and a stopped pass returns without contacting a home.
    if (this.phase.kind === 'stopped' || this.phase.kind === 'locked') return undefined;
    return { afterMs: ok ? this.duties.pollIntervalMs : retrySync(this.syncFailures, 0.5 + Math.random() / 2, wait, this.duties.pollIntervalMs) };
  }
  /** Records what came due when it comes due, without waiting for an exchange. */
  private async runDueJob(): Promise<JobNext> {
    await this.finishLoad();
    if (this.phase.kind === 'ready') {
      try { this.apply(await this.queueSync(() => this.worker.recordDue())); } catch (error) { if (!this.life.signal.aborted) this.handleCommandError(error); }
    }
    const next = this.nextDueMs();
    return next === undefined ? undefined : { afterMs: next };
  }
  private armDue(): void { const next = this.nextDueMs(); if (next !== undefined) this.scheduler.wake(this.dueJob, next); }
  /** How long until something in the library comes due; a minute for what is due and still waits (a home it needs, a full disk). */
  private nextDueMs(): number | undefined {
    const now = (this.worker.configuration.now ?? Date.now)();
    const own = this.members.find(m => m.id === this.memberId)?.expiresMs;
    const waiting = [...this.notices.pending.map(p => p.dueMs), ...this.notices.waiting.map(w => w.dueMs)].filter(ms => ms !== undefined).map(Number);
    const delays = waiting.map(ms => ms > now ? ms - now : 60_000);
    for (const end of [own === undefined ? undefined : Number(own), this.testLibraryEndsMs]) if (end !== undefined && end > now) delays.push(end - now + 1);
    return delays.length === 0 ? undefined : Math.min(...delays);
  }

  private startWatching(): void {
    if (this.unwatch || this.life.signal.aborted) return;
    this.unwatch = this.worker.storage.changes(() => this.externalChange());
  }
  /** One trailing batch coalesces bursts of store changes. A hidden page reads them when it is shown, or for its next write. */
  private externalChange(): void {
    this.changedOutside = true;
    this.scheduler.wake(this.refreshJob, 75, { as: 'foreground' });
  }
  /** A deterministic barrier for hosts and tests. */
  async flushExternalChanges(): Promise<void> { await this.refreshKeeping(true); }

  private apply(s: SessionSnapshot): void {
    if (s.revision < this.current.revision) return;
    // What an exchange itself brought needs no other exchange.
    if (this.homesConfigured && !this.exchanging && (s.revision !== this.current.revision || !samePhase(s.phase, this.current.phase))) this.requestSync();
    const lost = !phaseUsable(s.phase);
    // Before `set`: whoever is told of the change reads what is true after it.
    this.usable = !lost;
    this.set({
      phase: s.phase, revision: s.revision, namespaceRevisions: s.namespaceRevisions, libraryId: s.libraryId ?? this.current.libraryId,
      memberId: s.memberId ?? this.current.memberId, members: s.members, libraryKeys: s.libraryKeys, libraryOwnerSlots: s.libraryOwnerSlots, requests: s.requests, notices: s.notices, homes: s.homes, setupPending: s.setupPending,
      testLibraryEndsMs: s.testLibraryEndsMs, cannotFollowSinceMs: s.cannotFollowSinceMs, duties: { ...s.duties, submissions: this.sortedSubmissions() }, lastError: undefined,
    });
    if (!lost) this.scheduleCheckpoint();
    if (this.worker.hasDeferredLoad) this.scheduler.run(this.loadJob, 'foreground');
    this.armDue();
  }
  private showRefusal(refusal: SessionRefusal): void { this.apply(refusal.snapshot); this.set({ lastError: refusal.error.message }); }
  private invalidateContext(): void {
    this.usable = false;
    this.set({ context: crypto.randomUUID(), members: [], libraryKeys: [], libraryOwnerSlots: [], requests: [], libraryId: undefined, memberId: undefined, notices: emptyNotices, testLibraryEndsMs: undefined, cannotFollowSinceMs: undefined });
  }
  private handleCommandError(error: unknown): void {
    if (isAccountFault(error) && error.kind === 'Denied') {
      // A refused command does not decide the phase: the engine's access check does, on the next refresh.
      this.set({ lastError: error.message });
      void this.refresh();
    } else if (isAccountFault(error) && (error.code === 'refused:rule' || error.code === 'refused:outdated')) {
      // The kind's rules don't take this change. Nothing was signed, and nothing is wrong with the library.
      this.set({ lastError: error.message });
    } else if (isAccountFault(error) || error instanceof StorageError || error instanceof KeyCustodyError) {
      this.commandFailureRevision++; this.fail(error);
    } else {
      this.set({ lastError: describe(error) });
      // The homes have something this device doesn't, so it catches up before the person makes the change again.
      if (error instanceof ChangeRefused) this.requestSync();
    }
  }
  private fail(error: unknown): void {
    // A stopped account refuses every write (`newerFormat`) and every call (`unavailable`): that is the stopped phase the
    // person already sees, not a new fault, so the phase and the readable content stay.
    if (this.phase.kind === 'stopped' && isAccountFault(error) && (error.kind === 'NewerFormat' || error.kind === 'Unavailable')) return;
    this.set({ lastError: describe(error) });
    let phase: SessionPhase;
    if (isAccountFault(error)) {
      // An entry this version can't read stops the account for writes only: the refresh finds the stop and shows the stopped
      // phase, whose content stays readable. It never hides what the device holds (galley issue 178, gap 1).
      if (error.kind === 'NewerFormat') { void this.refresh(); return; }
      else if (error.kind === 'Denied') phase = error.reason === 'notReadable' || error.reason === 'unavailable' ? { kind: 'unavailable', reason: error.detail } : { kind: 'denied' };
      else if (error.kind === 'Host' || error.kind === 'Unavailable' || error.kind === 'Reentered' || error.kind === 'Integrity') { this.set({ phase: { kind: 'retry' } }); return; }
      else if (error.kind === 'Locked') phase = { kind: 'locked' };
      else phase = { kind: 'failed', failure: { kind: 'other', detail: error.message || error.code } };
    } else if (error instanceof KeyCustodyError) {
      // A cancelled prompt is not a broken key: the session stays where it was.
      if (error.outcome === 'cancelled') return;
      phase = { kind: 'failed', failure: { kind: 'keysUnavailable', detail: error.message } };
    } else if (error instanceof StorageError) {
      this.set({ phase: error.reason === 'unavailable' && error.message.includes('download pending') ? { kind: 'waitingForDownload' }
        : { kind: 'retry', ...(error.reason === 'limitExceeded' ? { full: true as const } : {}) } }); return;
    } else if (error instanceof SessionError && error.code === 'cancelled') {
      return;
    } else phase = { kind: 'failed', failure: { kind: 'other', detail: describe(error) } };
    this.set({ phase });
    this.usable = false;
  }
}

export { failureMessage };
