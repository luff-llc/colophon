/**
 * What the last exchange with the homes came to, for the Library row and the line over the content, with the time of the
 * last one that worked: the twin of Swift's `LibraryFlow.syncStatus`. Apart from Swift's, a home that answers but can't serve
 * (`homeUnavailable`) is not `offline`: there is nothing to check on this device's connection.
 */
import type { ExchangeFault } from './records.js';
import { homeRefusalOf, removedAtHome } from './reasons.js';
import type { HomeIssue } from './transport.js';
import type { HomeFault, SessionState } from './types.js';
import { glue } from './wasm.js';
import { cannotReadHistory } from './worker.js';

/** Why a home said no, where waiting won't help. */
export type LibraryRefusal = 'homeFull' | 'notPaidFor' | 'accessEnded' | 'other';
export type LibrarySyncStatus =
  /** No home keeps the library. */
  | { kind: 'deviceOnly' }
  /** No exchange with a home has finished yet since the library was opened. */
  | { kind: 'notYet' }
  /** The last exchange finished, and no home refused, failed or left anything. */
  | { kind: 'synced'; lastMs: number }
  /** No answer. */
  | { kind: 'offline'; lastMs?: number }
  /** The home answered that it can't serve now (5xx, busy). */
  | { kind: 'homeUnavailable'; lastMs?: number }
  | { kind: 'refused'; refusal: LibraryRefusal; lastMs?: number }
  /** The home says that this device was removed (`removedAtHome`). It comes back only when it is let in with a new key. */
  | { kind: 'removed'; lastMs?: number }
  /** An exchange ended before everything was through. It goes on by itself. */
  | { kind: 'unfinished'; lastMs?: number }
  /** The library has a change that this version can't read, so nothing is sent; or it was moved to a newer format. */
  | { kind: 'updateNeeded'; lastMs?: number }
  /** The home, or the library's own rules, no longer take this device's changes. */
  | { kind: 'notAccepted'; lastMs?: number };

type Exchange = { homeIssues: readonly HomeIssue[]; homeFaults: readonly HomeFault[] };
const statusOf = (fault: ExchangeFault): number => fault.kind === glue.ExchangeFaultKind.Status ? fault.status ?? 0 : 0;
const isLater = (status: number): boolean => status >= 500 || status === 408 || status === 429;

/** A home's refusal that waiting won't fix. One with a time to try again is a busy home. */
function refusalOf({ homeIssues, homeFaults }: Exchange): LibraryRefusal | undefined {
  for (const { problem } of homeIssues) {
    if (problem.kind !== 'remoteCallRefused' || problem.retryAfterSeconds !== undefined) continue;
    const named = homeRefusalOf(problem.code);
    return named === 'full' ? 'homeFull' : named === 'needsAccess' ? 'notPaidFor' : named === 'accessEnded' ? 'accessEnded' : 'other';
  }
  return homeFaults.some(({ fault }) => fault.kind === glue.ExchangeFaultKind.Refused || statusOf(fault) >= 400 && !isLater(statusOf(fault))) ? 'other' : undefined;
}
/** A home answered, but can't serve now. One that named why it refused (507 for a full one) is not that. */
function isUnavailable({ homeIssues, homeFaults }: Exchange): boolean {
  const named = new Set(homeIssues.filter(({ problem: p }) => p.kind === 'remoteCallRefused' && p.retryAfterSeconds === undefined).map(i => i.home));
  return homeIssues.some(({ problem: p }) => p.kind === 'homeUnavailable' || p.kind === 'remoteCallRefused' && p.retryAfterSeconds !== undefined)
    || homeFaults.some(({ home, fault }) => isLater(statusOf(fault)) && !named.has(home));
}
/** The library's own rules, as this device holds them, refused its call: its access ended. */
const isCallRefused = ({ homeIssues }: Exchange): boolean => homeIssues.some(({ problem }) => problem.kind === 'callRefused');

/** Whether anything went wrong or was left in this exchange: then it is no sync, and the last one stays when it was. @internal */
export const fellShort = ({ homeIssues, homeFaults }: Exchange): boolean => homeIssues.length > 0 || homeFaults.length > 0;

export function librarySyncStatus(state: SessionState, homesConfigured: boolean): LibrarySyncStatus {
  if (!homesConfigured) return { kind: 'deviceOnly' };
  const { settledSyncState: settled, homeIssues, homeFaults } = state;
  const last = state.lastSyncedMs === undefined ? {} : { lastMs: state.lastSyncedMs };
  // A stopped library exchanges nothing, so what the last exchange met says nothing: only a later version goes on with it.
  if (state.phase.kind === 'stopped' || settled.kind === 'disabled') return { kind: 'updateNeeded', ...last };
  const unavailable = isUnavailable(state);
  if (homeIssues.some(({ problem: p }) => p.kind === 'offline' || p.kind === 'tooSlow') || settled.kind === 'offline' && !unavailable) return { kind: 'offline', ...last };
  if (unavailable) return { kind: 'homeUnavailable', ...last };
  if (removedAtHome(state)) return { kind: 'removed', ...last };
  const refusal = refusalOf(state);
  if (refusal) return { kind: 'refused', refusal, ...last };
  if (homeFaults.some(({ fault }) => cannotReadHistory(fault))) return { kind: 'updateNeeded', ...last };
  if (settled.kind === 'unauthorized' || settled.kind === 'error' || isCallRefused(state)) return { kind: 'notAccepted', ...last };
  if (fellShort(state) || settled.kind !== 'idle') return { kind: 'unfinished', ...last };
  return state.lastSyncedMs === undefined ? { kind: 'notYet' } : { kind: 'synced', lastMs: state.lastSyncedMs };
}
