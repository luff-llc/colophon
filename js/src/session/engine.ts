import { HomeNeedsUpdateError, LeavesBehindError, throwIfAborted, type LeftBehind } from './errors.js';
import { closeAll } from './secrets.js';
import { descriptorView, toEpochAnswers, toPrfAnswers, toSignatures, toUnlockSecrets, type HostEpochAnswer, type HostUnlockSecret, type KeyCustody } from './keys.js';
import type { MediumEntry, RecordMedium } from './medium.js';
import type { SavedStateData } from './private.js';
import type { AccountDenial, Changes, Home, KeyDescriptor, PrfRequest, SigningStep, Written } from './records.js';
import { SecretBytes } from './secrets.js';
import { glue, isAccountFault, makeFault, plain, type AccountAction, type AccountEngine } from './wasm.js';

export type Identity = { kind: 'member' | 'controller'; id: string };
const identityRecord = (i: Identity): glue.AccountIdentity =>
  new glue.AccountIdentity(i.kind === 'member' ? glue.AccountIdentityKind.Member : glue.AccountIdentityKind.Controller, i.id);
export const listed = (entries: readonly MediumEntry[]): glue.ListedPath[] => entries.map(e => new glue.ListedPath(e.path, e.version));
const savedRecord = (s: SavedStateData | undefined): glue.SavedState =>
  new glue.SavedState(s?.verifier.slice() ?? new Uint8Array(0), s?.checkpoint.slice() ?? new Uint8Array(0), (s?.parts ?? []).map(p => new glue.SavedPart(p.namespace, p.bytes.slice())), []);

/** The record source the engine reads through: the medium, nothing else. Synchronous, and it never calls the engine. */
const source = (medium: RecordMedium): unknown =>
  ({ read: (path: string) => medium.read(path), readBlob: (path: string) => medium.readBlob(path) });

const wire: Record<number, string> = {
  [glue.AccountDenialReason.NotGranted]: 'notGranted', [glue.AccountDenialReason.Revoked]: 'revoked', [glue.AccountDenialReason.Expired]: 'expired',
  [glue.AccountDenialReason.BudgetSpent]: 'budgetSpent', [glue.AccountDenialReason.NotReadable]: 'notReadable',
  [glue.AccountDenialReason.Unavailable]: 'unavailable', [glue.AccountDenialReason.Unknown]: 'unknown',
};
/** The §19 access reason as the protocol writes it. */
export const denialReason = (d: AccountDenial): string => d.reasonRaw ?? wire[d.reason] ?? 'unknown';

/** Time spent inside engine calls since the page started: what the scheduler's budget counts. */
export const engineTime = { ms: 0 };
let depth = 0;

/**
 * One `AccountEngine` and its lifecycle. Every engine call is synchronous and JavaScript has one thread, so calls are
 * ordered by construction; what this adds is the rule of docs/bindings-05.md §3b: the object is freed when its session ends,
 * and a locked or discarded engine answers `Locked` instead of a dead wasm object's plain `Error`.
 */
export class ColophonEngine {
  private engine: AccountEngine | undefined;
  /**
   * The device's own engine, for an owner engine: only it has talked to the homes, so only it knows which versions the
   * library's devices use. Undefined: this engine judges its own writes.
   */
  follower: ColophonEngine | undefined;
  /** Who the person was shown and chose to leave behind, for the one operation this engine was opened for. */
  chosen: readonly LeftBehind[] = [];
  /**
   * For an owner engine: sends the home a change that counts only once the home has recorded it, and stores it then. Until that
   * is done the change has not happened, and this engine never syncs, so every finish waits for it.
   */
  record: ((stores: Written['stores']) => Promise<void>) | undefined;
  /** Calls of this engine in progress, and the engine to free once they have returned. */
  private calls = 0;
  private ending: AccountEngine | undefined;
  private constructor(readonly account: string, readonly identity: Identity, engine: AccountEngine) { this.engine = engine; }

  /** Opens the engine over `medium`. See `AccountEngine.open` for the arguments. The device key is lent for the call. */
  static open(options: { medium: RecordMedium; listing: readonly MediumEntry[]; identity: Identity; account: string; namespaces: string[];
    saved?: SavedStateData; deviceKey: SecretBytes; nowMs: number }): ColophonEngine {
    const engine = options.deviceKey.lend(key => glue.AccountEngine.open(source(options.medium), listed(options.listing), identityRecord(options.identity),
      options.account, [...options.namespaces], 0n, savedRecord(options.saved), key, BigInt(options.nowMs)));
    return new ColophonEngine(options.account, options.identity, engine);
  }
  /**
   * Opens the engine over the stores `creation.take_result()` returned (stored and listed by the host), unlocked as
   * the creation left it: the owner is asked once at first run. One shot.
   */
  static openCreated(creation: glue.AccountCreation, options: { medium: RecordMedium; listing: readonly MediumEntry[]; identity: Identity;
    account: string; namespaces: string[]; deviceKey: SecretBytes; nowMs: number }): ColophonEngine {
    const engine = options.deviceKey.lend(key => creation.open_engine(source(options.medium), listed(options.listing), [...options.namespaces], 0n, key, BigInt(options.nowMs)));
    return new ColophonEngine(options.account, options.identity, engine);
  }

  /** Runs `body` with the engine. A locked or discarded engine is `Locked`. */
  run<T>(body: (engine: AccountEngine) => T): T {
    if (!this.engine) throw makeFault('Locked', 'locked', 'this engine was locked or discarded; open a new one');
    const outer = depth++ === 0, started = outer ? performance.now() : 0;
    this.calls++;
    try { return body(this.engine); } finally {
      if (--this.calls === 0) this.end();
      depth--; if (outer) engineTime.ms += performance.now() - started;
    }
  }
  get isLocked(): boolean { return this.engine === undefined; }

  /**
   * Frees the engine: its keys, opened plaintext and folded state are zeroed as each block is freed (the wasm build's
   * allocator). Further calls are `Locked`. Never throws. `AccountEngine.lock` is not called first: it keeps an engine
   * open for its verified history, and for that it judges every record it holds again. A lock that arrives during a
   * call of this engine (from the medium it reads through) refuses further calls at once and frees when that call
   * returns: the engine cannot be freed while Rust is running in it.
   */
  lock(): void {
    const engine = this.engine;
    if (!engine) return;
    this.engine = undefined;
    this.ending = engine;
    if (this.calls === 0) this.end();
  }
  private end(): void {
    const engine = this.ending;
    if (!engine) return;
    this.ending = undefined;
    // Freeing is the only wipe, so a failure is said. It throws nothing: other engines are still to be locked.
    try { engine.free(); } catch (error) { console.error('colophon: an engine was not freed; what it opened may still be in memory', error); }
  }
  /** Frees the engine, as `lock` does, after a call that ended in `Integrity` (it is unusable). */
  discard(): void { this.lock(); }

  /** The secrets are wiped whether the call succeeds, refuses or the engine is locked. */
  finishUnlockSlot(index: bigint, secrets: HostUnlockSecret[]): Changes {
    try { return plain<Changes>(this.run(e => e.finish_unlock_slot(index, toUnlockSecrets(secrets)))); } finally { closeAll(secrets); }
  }
  /** The keys only: queries answer from the saved folds (`query_saved_json`) until `load`, or a call that needs the records, reads them. */
  unlockEpochsBeforeLoad(answers: HostEpochAnswer[]): Changes {
    try { return plain<Changes>(this.run(e => e.unlock_epochs_before_load(toEpochAnswers(answers)))); } finally { closeAll(answers); }
  }
  /** An early unlock left the records to load, and nothing has needed them yet. */
  get loadIsDeferred(): boolean { return this.engine !== undefined && this.run(e => e.is_load_deferred()); }
  finishUnlockEpochs(answers: HostEpochAnswer[]): Changes {
    try { return plain<Changes>(this.run(e => e.finish_unlock_epochs(toEpochAnswers(answers)))); } finally { closeAll(answers); }
  }

  /**
   * An action from `begin` to `Written`: prepare, answer PRF requests, sign every step, finish. The key ceremonies in
   * between are awaited outside any engine call, so a person's pause never holds the engine, and they end when
   * `signal` is aborted. A write refused for access reasons throws `Denied` (a value in the bindings). A failed finish
   * changes nothing and consumes the action. `then` runs with the finished stores before anything else may run: the
   * finish and the persistence of its stores are one step, which a cancelled caller cannot cut in half.
   */
  execute(custody: KeyCustody, begin: (engine: AccountEngine) => AccountAction, then?: (written: Written) => Promise<void>, signal?: AbortSignal): Promise<Written>;
  /** The same for an action there may be none of: then nothing happens. */
  execute(custody: KeyCustody, begin: (engine: AccountEngine) => AccountAction | undefined, then?: (written: Written) => Promise<void>, signal?: AbortSignal): Promise<Written | undefined>;
  async execute(custody: KeyCustody, begin: (engine: AccountEngine) => AccountAction | undefined, then?: (written: Written) => Promise<void>, signal?: AbortSignal): Promise<Written | undefined> {
    throwIfAborted(signal);
    const action = this.run(begin);
    if (!action) return undefined;
    try {
      const denial = plain<AccountDenial | undefined>(action.denial());
      if (denial) throw makeFault('Denied', `denied:${denialReason(denial)}`, denial.detail, denialReason(denial));
      const requests = plain<PrfRequest[]>(action.prf_requests());
      if (requests.length > 0) {
        const answers = await custody.answer(requests, signal);
        try { this.run(e => e.provide_prf(action, toPrfAnswers(answers))); } finally { closeAll(answers); }
      }
      // Asked before the change itself is signed, so one the person turns down changes nothing. Only this device's vote on a
      // change that needs evidence is signed earlier; it goes nowhere when they turn it down.
      this.judge(action);
      const signatures = await custody.sign(plain<SigningStep[]>(action.steps()), signal);
      throwIfAborted(signal);
      let written: Written;
      try { written = plain<Written>(this.run(e => e.finish(action, toSignatures(signatures)))); } catch (error) { throw refusedForReaders(error); }
      await this.record?.(written.stores);
      if (then) await then(written);
      return written;
    } finally {
      try { action.free(); } catch { /* consumed */ }
    }
  }

  /** Refuses a write that would leave someone behind, unless the person chose it: so what an app writes by itself is left out. */
  private judge(action: AccountAction): void {
    const own = this.follower;
    const judge = own && !own.isLocked ? own : this;
    // The device's own engine may not have heard yet that this one let a home go. By ID: two homes may have one name.
    const still = judge === this ? undefined
      : new Set(plain<Home[]>(this.run(e => e.homes())).filter(h => h.status === glue.HomeStatus.Home).map(h => h.id));
    const kept = (id: string): boolean => still?.has(id) ?? true;
    const home = judge.homesBehind(action).find(h => kept(h.id)) ?? (judge === this ? undefined : this.homesBehind(action)[0]);
    if (home) throw new HomeNeedsUpdateError(home.label);
    const left = judge.leftBehind(action).filter(l => !l.home || kept(l.id));
    if (left.some(l => !this.chosen.some(c => c.id === l.id))) throw new LeavesBehindError(left);
    // With nobody left behind, this only answers for an owner engine, which has no home's word and would refuse.
    if (left.length > 0 || judge !== this) action.leave_behind();
  }
  private homesBehind(action: AccountAction): Home[] { return plain<Home[]>(this.run(e => e.homes_behind(action))); }
  private leftBehind(action: AccountAction): LeftBehind[] { return JSON.parse(this.run(e => e.left_behind_json(action))) as LeftBehind[]; }
  /** Whether a write of the app's own waits: a home, or someone who reads the library now, couldn't read it. */
  waits(action: AccountAction): boolean { return this.homesBehind(action).length > 0 || this.leftBehind(action).length > 0; }
}

/**
 * The core's own word when it knows more than the engine that was asked first, as an owner engine that has just talked to
 * the homes does. Nothing was changed, and the library is as it was.
 */
function refusedForReaders(error: unknown): unknown {
  if (!isAccountFault(error) || error.kind !== 'Unavailable') return error;
  const home = /^homeNeedsUpdate: (.*) can't read this change until it is updated$/s.exec(error.detail)?.[1];
  if (home !== undefined) return new HomeNeedsUpdateError(home, { cause: error });
  return error.detail.startsWith('leavesBehind: ') ? new LeavesBehindError([], { cause: error }) : error;
}

export { descriptorView };
export type { KeyDescriptor };
