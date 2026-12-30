/** Errors the session layer raises itself. Engine errors are the glue's `AccountFault` (see `wasm.ts`). */
import type { WriteReceipt } from './types.js';

export type StorageReason = 'unavailable' | 'invalidPath' | 'conflict' | 'limitExceeded';
/** A record store failure. `unavailable` is never read as "empty". */
export class StorageError extends Error {
  constructor(readonly reason: StorageReason, message: string, readonly path?: string, options?: ErrorOptions) {
    super(message, options); this.name = 'StorageError';
  }
  static unavailable(why: string, cause?: unknown): StorageError { return new StorageError('unavailable', why, undefined, { cause }); }
  static invalidPath(path: string): StorageError { return new StorageError('invalidPath', `Invalid record path: ${path}`, path); }
  /** Immutable bytes already exist at the path and differ. */
  static conflict(path: string): StorageError { return new StorageError('conflict', `Immutable record conflict: ${path}`, path); }
  static limitExceeded(): StorageError { return new StorageError('limitExceeded', 'Storage limit exceeded'); }
}

/** What a write says when this reader is stopped for the library: reads go on, writes need a newer Colophon. */
export const UPDATE_TO_WRITE = 'Update to a newer Colophon to keep writing to this library. What this device holds stays readable.';

export type SessionErrorCode = 'notReady' | 'staleRevision' | 'destinationChanged' | 'invalidCommand' | 'noHome' | 'ownerRequired' | 'noOwnerController' | 'insecureHome' | 'changeRefused' | 'cancelled' | 'leavesBehind' | 'homeNeedsUpdate';
const sessionMessages: Record<SessionErrorCode, string> = {
  notReady: 'The library is not ready. Restore access and retry.',
  staleRevision: 'The library changed while this action was open. Review the current values and try again.',
  destinationChanged: 'The library or device changed while this was open. Start again.',
  invalidCommand: 'That can’t be done with this library.',
  noHome: 'This library has no home. Without one nothing keeps the time or order of your changes; add a home before relying on it.',
  ownerRequired: "This step needs your library's passkey or security key.",
  noOwnerController: 'No passkey or security key that can change this library is on this device.',
  insecureHome: 'A home must be reached over HTTPS. This one is not, so it was not used.',
  changeRefused: 'The library’s home didn’t take this change, so this device didn’t keep it either.',
  cancelled: 'Cancelled. Nothing changed.',
  leavesBehind: 'Some devices couldn’t follow your library after this change. Nothing changed.',
  homeNeedsUpdate: 'This home needs an update first. Nothing changed.',
};
export class SessionError extends Error {
  constructor(readonly code: SessionErrorCode, options?: ErrorOptions & { message?: string }) { super(options?.message ?? sessionMessages[code], options); this.name = 'SessionError'; }
}

/**
 * The library's homes refused the change just made (`refusal`: their code, `fork` where another device's change came
 * first, or, for a change that counts only once the home has it, `noAnswer` where none came and `notSent` where the home
 * couldn't be asked, or `partly` where it took only the first part of it), so this device didn't keep it.
 */
export class ChangeRefused extends SessionError {
  constructor(readonly refusal: string) {
    super('changeRefused', { message: refusal === 'fork'
      ? 'Another device changed the library at the same moment, so the library’s home didn’t take this change. Look at the library and make it again if you still want it.'
      : refusal === 'noAnswer'
      ? 'The library’s home didn’t answer, and this change counts only once the home has it, so this device didn’t keep it. The home may have the change all the same: sync and look before you make it again.'
      : refusal === 'notSent'
      ? 'The library’s home couldn’t be asked just now, and this change counts only once the home has it. Nothing was sent. Make it again when the home can be reached.'
      : refusal === 'partly'
      ? 'The library’s home took only the first part of this change. That part is made, and the rest isn’t. Sync and look at the library before you make the rest again.'
      : `The library’s home didn’t take this change (${refusal.replace(/^refused:/, '')}), so this device didn’t keep it either.` });
  }
}

/**
 * A waiting change stays waiting (`enactChange`): put in force now, it would take back what someone wrote while it waited, or
 * put out someone let in since.
 */
export class WouldTakeBack extends SessionError {
  constructor(cause?: Error) {
    super('invalidCommand', { cause, message: 'This change would take back what someone wrote while it waited, or put out someone let in since. Call it off and make it again to keep that.' });
  }
}

/** A batch that stopped partway: `receipts` are the commands saved before `index`, the one that failed with `cause`. */
export class BatchInterruption extends Error {
  constructor(readonly receipts: WriteReceipt[], readonly index: number, cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause), { cause }); this.name = 'BatchInterruption';
  }
}

/** Who a change would leave behind: a device, app, agent or key whose version couldn't read the library after it. */
export interface LeftBehind { id: string; label: string; /** Empty when it did not say. */ app: string; version: string; lastMs: number | null; /** It goes on following the library, and only doesn’t show what this change writes. */ follows?: boolean; /** It is a home of the library that can’t read a change which only takes access away: it takes neither that change nor a later one until it is updated, and the person may go ahead without it. */ home?: boolean }
/**
 * `who` reads the library now and couldn't read it after this change. Nothing was signed or changed. Show them to the
 * person, and make the same call again with `{ leaveBehind: error.who }` when they go ahead
 * (`approve` needs a new pairing for it: each is used once).
 */
export class LeavesBehindError extends SessionError {
  constructor(readonly who: readonly LeftBehind[], options?: ErrorOptions) { super('leavesBehind', options); this.name = 'LeavesBehindError'; }
}

/**
 * `home` (its name) can't read this change, or the library it was about to hold. Nothing was signed or changed, and no
 * choice passes this: whoever runs that home updates it first. Everything on this device goes on working. A change that
 * only takes access away names the home in `LeavesBehindError` instead.
 */
export class HomeNeedsUpdateError extends SessionError {
  constructor(readonly home: string, options?: ErrorOptions) {
    super('homeNeedsUpdate', { ...options, message: `This home needs an update first: ${home}. Nothing changed.` }); this.name = 'HomeNeedsUpdateError';
  }
}

export type HomeTransportReason = 'offline' | 'invalidRequest' | 'responseTooLarge' | 'insecureEndpoint' | 'redirected' | 'timeout';
/** A transport failure: the request did not produce an answer the engine may judge. */
export class HomeTransportError extends Error {
  constructor(readonly reason: HomeTransportReason, message: string, readonly limit?: number, options?: ErrorOptions) {
    super(message, options); this.name = 'HomeTransportError';
  }
}

/**
 * A home's door refused a provisioning request (`ColophonSession.provisionRequest`): `status` is the HTTP status and
 * `code` the `result` it gave when valid (for a refused grant call, the core's code, such as `refused:revoked` or
 * `refused:outOfScope`; 403 is final, never retried on another path). `retryAfterSeconds` is its `Retry-After`.
 */
export class ProvisionRefusal extends Error {
  constructor(readonly status: number, readonly code: string | undefined, readonly retryAfterSeconds?: number) {
    super(`the home refused to provision: ${status}${code ? ` ${code}` : ''}`); this.name = 'ProvisionRefusal';
  }
}

/** What a home answered in place of what was asked for. */
export interface HomeStatus { status: number; retryAfterSeconds?: number }
const answered = new WeakMap<object, HomeStatus>();
/** Notes what the home answered beside the fault it became. @internal */
export function withHomeStatus<E extends object>(error: E, status: HomeStatus): E { answered.set(error, status); return error; }
/** @internal */
export const homeStatusOf = (error: unknown): HomeStatus | undefined => typeof error === 'object' && error !== null ? answered.get(error) : undefined;

export type KeyOutcome = 'cancelled' | 'presenceFailed' | 'unsupportedHere' | 'credentialMissing' | 'hardwareUnavailable' | 'noKey' | 'missingChallenge';
/** A host key failure, classified at its origin. Protocol verification errors still come from the core. */
export class KeyCustodyError extends Error {
  constructor(readonly outcome: KeyOutcome, message: string, options?: ErrorOptions) { super(message, options); this.name = 'KeyCustodyError'; }
  /** Classifies a browser failure by its `name`, never by a localized message. */
  static from(error: unknown): KeyCustodyError | SessionError {
    if (error instanceof KeyCustodyError || error instanceof SessionError) return error;
    const name = error instanceof Error ? error.name : '';
    const outcome: KeyOutcome = name === 'AbortError' ? 'cancelled'
      : name === 'NotAllowedError' || name === 'SecurityError' ? 'presenceFailed'
      : name === 'NotFoundError' ? 'credentialMissing'
      : name === 'NotSupportedError' ? 'unsupportedHere' : 'hardwareUnavailable';
    return new KeyCustodyError(outcome, error instanceof Error ? error.message : 'Key operation failed', { cause: error });
  }
}

export type BlobErrorCode = 'unpublished' | 'missing' | 'inaccessible' | 'invalid' | 'tooLarge' | 'digestMismatch';
export class BlobError extends Error {
  constructor(readonly code: BlobErrorCode, message: string) { super(message); this.name = 'BlobError'; }
}

/** Throws `SessionError('cancelled')` when `signal` is aborted. */
export function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new SessionError('cancelled', { cause: signal.reason });
}

/**
 * `promise`, or a `SessionError('cancelled')` as soon as `signal` is aborted, whichever comes first: something that
 * never settles (a prompt nobody answers, a transport that ignores its signal) cannot hold the caller. If the promise
 * settles after the abort, `dispose` receives its value (to wipe a secret nobody will use).
 */
export function raceAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined, dispose?: (value: T) => void): Promise<T> {
  if (!signal) return promise;
  return new Promise<T>((resolve, reject) => {
    let done = false;
    const onAbort = () => { if (done) return; done = true; reject(new SessionError('cancelled', { cause: signal.reason })); };
    if (signal.aborted) onAbort(); else signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      value => { signal.removeEventListener('abort', onAbort); if (done) { try { dispose?.(value); } catch { /* best effort */ } return; } done = true; resolve(value); },
      error => { signal.removeEventListener('abort', onAbort); if (done) return; done = true; reject(error as Error); },
    );
  });
}
