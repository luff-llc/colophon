/**
 * Why something the person asked for did not happen. The closed list, what still works, the way on and the words are the
 * core's (`colophon_core::device`): this file classifies the errors JavaScript can meet and carries the core's JSON.
 */
import { homeStatusOf, HomeTransportError, KeyCustodyError, ProvisionRefusal, SessionError, StorageError } from './errors.js';
import { SessionRefusal, type SessionState } from './types.js';
import { glue, isAccountFault } from './wasm.js';

export type LibraryHomeRefusal = 'full' | 'accessEnded' | 'needsAccess' | 'unnamed';
/** A reason as the core writes it, tagged by `code`. */
export type LibraryReason =
  | { code: 'offline' | 'homeBusy' | 'homeShowsLess'; retryAtMs: number | null }
  | { code: 'homeRefusedChanges'; refusal: LibraryHomeRefusal }
  | { code: 'testLibraryEnded'; endedMs: number }
  | { code: 'removed'; sinceMs: number | null; canStillRead: boolean }
  | { code: 'cannotFollow'; sinceMs: number }
  | { code: 'copyDamaged'; homeHasIt: boolean }
  | { code: 'appAccessEnded'; sinceMs: number | null; removed: boolean }
  | { code: 'unexpected'; typeName: string }
  | { code: 'notSyncing' | 'updateRequired' | 'keysUnavailable' | 'deviceFull' | 'storageUnavailable' | 'homeGone' | 'libraryChanged'
      | 'passkeyCancelledMadeLibrary' | 'passkeyLibraryNotReached' | 'passkeyNotForLibrary' | 'passkeyForAnotherLibrary'
      | 'earlierHomeUnreachable' | 'keptHomeUnreachable' | 'bringInStopped' | 'writeRefused' | 'changedSinceSeen'
      | 'forAnotherLibrary' | 'invalidChange' | 'tooManyWaiting' };

export interface LibraryWayOn {
  kind: 'waitsByItself' | 'tryAgain' | 'update' | 'unlockDevice' | 'freeSpace' | 'seeHome' | 'leaveLibrary' | 'getFreshCopy' | 'useExistingLibrary' | 'askKeyHolder' | 'nothing';
  retryAtMs?: number | null;
}
export interface LibraryReasonInfo {
  stillWorks: 'everything' | 'readingOnDevice' | 'nothing';
  wayOn: LibraryWayOn;
  /** A pill over the content, never a card. */
  quiet: boolean;
  /** A bug of the SDK or the app, to log. */
  bug: boolean;
}
/** A reason in words. `action` is the button for the way on, when there is something to press. */
export interface LibraryReasonWords extends LibraryReasonInfo { title: string; line: string; action: string | null }

/** What went wrong, as the core takes it (`Fault`). */
export type LibraryFault =
  | { kind: 'offline' | 'homeShowsLess' | 'homeGone' | 'newerFormat' | 'keysUnavailable' | 'deviceFull' | 'storageUnavailable' | 'passkeyCancelled' | 'libraryChanged' }
  | { kind: 'homeBusy'; retryAtMs: number | null }
  | { kind: 'removed'; sinceMs: number | null; canStillRead: boolean }
  | { kind: 'homeRefused'; refusal: LibraryHomeRefusal }
  | { kind: 'unexpected'; typeName: string };

/** What still works while `reason` holds, and the way on. */
export const reasonInfo = (reason: LibraryReason): LibraryReasonInfo => JSON.parse(glue.device_reason_info(JSON.stringify(reason))) as LibraryReasonInfo;

/** The words for `reason`. `app` is the app's name; `device` is what the person calls the device ("browser", "computer"). */
export function reasonWords(reason: LibraryReason, app: string, options: { device?: string; locale?: string; nowMs?: number } = {}): LibraryReasonWords {
  const moment = whenWords(reason, options);
  const place = { app, device: options.device ?? 'browser', platform: 'web', ...('retryAtMs' in reason ? { when: moment } : { day: moment }) };
  return { ...reasonInfo(reason), ...JSON.parse(glue.device_reason_words(JSON.stringify({ reason, place }))) as Pick<LibraryReasonWords, 'title' | 'line' | 'action'> };
}
/** The moment in a reason, as the person's locale writes it: the time for a retry today, otherwise the day. */
function whenWords(reason: LibraryReason, options: { locale?: string; nowMs?: number }): string | undefined {
  const at = 'retryAtMs' in reason ? reason.retryAtMs : 'endedMs' in reason ? reason.endedMs : 'sinceMs' in reason ? reason.sinceMs : null;
  if (at === null) return undefined;
  const date = new Date(at);
  if ('retryAtMs' in reason && date.toDateString() === new Date(options.nowMs ?? Date.now()).toDateString())
    return `at ${new Intl.DateTimeFormat(options.locale, { timeStyle: 'short' }).format(date)}`;
  return `on ${new Intl.DateTimeFormat(options.locale, { dateStyle: 'medium' }).format(date)}`;
}

/** A home's refusal code as a refusal of this device's changes, or undefined when it is something else. */
export const homeRefusalOf = (code: string): LibraryHomeRefusal | undefined => (JSON.parse(glue.device_home_refusal(code)) as LibraryHomeRefusal | null) ?? undefined;

/** The reason `fault` is shown as. `retryAtMs`: when the library tries again by itself. */
export const faultReason = (fault: LibraryFault, retryAtMs?: number): LibraryReason => JSON.parse(glue.device_fault_reason(JSON.stringify(fault), retryAtMs)) as LibraryReason;

const typeName = (error: unknown): string => error instanceof Error ? error.name : typeof error;

/** Classifies an error this SDK or the browser raised. */
export function faultFor(error: unknown): LibraryFault {
  if (error instanceof SessionRefusal) return faultFor(error.error);
  if (error instanceof StorageError) return { kind: error.reason === 'limitExceeded' ? 'deviceFull' : 'storageUnavailable' };
  if (error instanceof KeyCustodyError) return { kind: error.outcome === 'cancelled' ? 'passkeyCancelled' : 'keysUnavailable' };
  if (error instanceof HomeTransportError) return error.reason === 'offline' || error.reason === 'timeout' ? { kind: 'offline' } : { kind: 'unexpected', typeName: `HomeTransportError.${error.reason}` };
  if (error instanceof ProvisionRefusal) {
    if (error.status === 429 || error.status === 503) return { kind: 'homeBusy', retryAtMs: error.retryAfterSeconds === undefined ? null : Date.now() + error.retryAfterSeconds * 1000 };
    if (error.status === 404 || error.status === 410) return { kind: 'homeGone' };
    return { kind: 'homeRefused', refusal: homeRefusalOf(error.code ?? '') ?? 'unnamed' };
  }
  const home = homeStatusOf(error);
  if (home?.status === 404 || home?.status === 410) return { kind: 'homeGone' };
  if (home && (home.status >= 500 || home.status === 408 || home.status === 429)) return { kind: 'homeBusy', retryAtMs: home.retryAfterSeconds === undefined ? null : Date.now() + home.retryAfterSeconds * 1000 };
  if (isAccountFault(error)) switch (error.kind) {
    case 'NewerFormat': return { kind: 'newerFormat' };
    case 'Locked': return { kind: 'keysUnavailable' };
    case 'Host': case 'Unavailable': return { kind: 'storageUnavailable' };
    case 'Denied': if (error.reason === 'revoked' || error.reason === 'expired') return { kind: 'removed', sinceMs: null, canStillRead: false }; break;
  }
  if (error instanceof SessionError && (error.code === 'staleRevision' || error.code === 'destinationChanged')) return { kind: 'libraryChanged' };
  if (typeof DOMException !== 'undefined' && error instanceof DOMException) return { kind: error.name === 'QuotaExceededError' ? 'deviceFull' : 'storageUnavailable' };
  if (error instanceof TypeError && /fetch|network|load failed/i.test(error.message)) return { kind: 'offline' };
  return { kind: 'unexpected', typeName: isAccountFault(error) ? `AccountFault.${error.kind}` : error instanceof SessionError ? `SessionError.${error.code}` : typeName(error) };
}
export const reasonFor = (error: unknown, retryAtMs?: number): LibraryReason => faultReason(faultFor(error), retryAtMs);

/**
 * Whether the library's home answered, in the last exchange, that this device was removed: it refused the device's own
 * call, although the history here still lets it in. A removed device can't fetch the entry that removed it, so this is the
 * home's word, not proof: what is here stays readable, and nothing may be deleted because of it. The device comes back
 * only when it is let in again with a new key. (`denied` is a removal this device verified itself.)
 */
export function removedAtHome(state: Pick<SessionState, 'homes' | 'homeIssues' | 'homeFaults'>): boolean {
  const main = (state.homes.find(h => h.primary) ?? state.homes[0])?.id;
  return main !== undefined
    && state.homeIssues.some(i => i.home === main && i.problem.kind === 'remoteCallRefused' && i.problem.code === 'refused:revoked')
    && state.homeFaults.some(f => f.home === main && f.fault.kind === glue.ExchangeFaultKind.Unauthorized);
}

/** Why the library can't take a write in this state, or undefined while it is only opening or waiting to be let in. */
export function closedReason(state: Pick<SessionState, 'phase' | 'members' | 'memberId'>): LibraryReason | undefined {
  switch (state.phase.kind) {
    case 'locked': case 'unavailable': return { code: 'keysUnavailable' };
    case 'retry': case 'waitingForDownload': return { code: 'storageUnavailable' };
    case 'updateRequired': case 'stopped': return { code: 'updateRequired' };
    case 'denied': {
      const since = state.members.find(m => m.id === state.memberId)?.expiresMs;
      return { code: 'removed', sinceMs: since === undefined ? null : Number(since), canStillRead: false };
    }
    case 'failed': return state.phase.failure.kind === 'keysUnavailable' ? { code: 'keysUnavailable' } : { code: 'unexpected', typeName: 'SessionPhase.failed' };
    default: return undefined;
  }
}
