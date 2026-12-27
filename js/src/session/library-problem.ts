/**
 * Why a library that this browser has can't be opened, and the way on: the twin of Swift's `LibraryProblem`. Only a home
 * that doesn't answer is "can't reach", and that one is tried again without being asked; every other reason is named.
 */
import { faultFor } from './reasons.js';
import type { SessionState } from './types.js';

export type LibraryProblem =
  /** No answer. It is tried again by itself. */
  | { kind: 'unreachable' }
  /** The home answered that it can't serve now. It is tried again by itself, not before `retryAtMs` when the home named a time. */
  | { kind: 'homeBusy'; retryAtMs?: number }
  | { kind: 'updateRequired' | 'keysUnavailable' | 'deviceFull' | 'homeGone' | 'other' }
  | { kind: 'testLibraryEnded'; endedMs: number };

/** Whether waiting can't help, so leaving the library is the way on. */
export const canLeave = (problem: LibraryProblem): boolean => problem.kind === 'homeGone' || problem.kind === 'testLibraryEnded' || problem.kind === 'other';
/** Whether the library is tried again without being asked. */
export const triesAgain = (problem: LibraryProblem): boolean => problem.kind === 'unreachable' || problem.kind === 'homeBusy';

/** Why the library didn't open, by the error. It asks nothing of the engine, which may be what didn't load. */
export function problemFor(error: unknown): LibraryProblem {
  const fault = faultFor(error);
  switch (fault.kind) {
    case 'offline': return { kind: 'unreachable' };
    case 'homeBusy': return { kind: 'homeBusy', ...(fault.retryAtMs === null ? {} : { retryAtMs: fault.retryAtMs }) };
    case 'newerFormat': return { kind: 'updateRequired' };
    case 'keysUnavailable': case 'deviceFull': case 'homeGone': return { kind: fault.kind };
    default: return { kind: 'other' };
  }
}

/**
 * Why the library isn't open, from `session.state` while `session.hasUsableContent` is false. Undefined while it is only
 * opening, locked, waiting to be let in, or its access ended: `gateContent` has those. Never `homeGone`: an exchange
 * doesn't say which request a 404 answered, so that comes only from the read of the library's history (`problemFor`).
 */
export function libraryProblem(state: SessionState, nowMs: number = Date.now()): LibraryProblem | undefined {
  const { phase, testLibraryEndsMs: ends } = state;
  if (phase.kind === 'locked') return undefined;
  if (ends !== undefined && ends <= nowMs) return { kind: 'testLibraryEnded', endedMs: ends };
  const home = (): LibraryProblem | undefined => {
    // Without a time: the issue names seconds from an answer that may be long past.
    if (state.homeIssues.some(({ problem }) => problem.kind === 'homeUnavailable')) return { kind: 'homeBusy' };
    return state.settledSyncState.kind === 'offline' ? { kind: 'unreachable' } : undefined;
  };
  switch (phase.kind) {
    case 'updateRequired': return { kind: 'updateRequired' };
    case 'failed': return state.setupPending ? undefined : { kind: phase.failure.kind === 'keysUnavailable' ? 'keysUnavailable' : 'other' };
    case 'unavailable': return { kind: 'other' };
    // The store on this device didn't answer: never the home's fault.
    case 'retry': return { kind: phase.full ? 'deviceFull' : 'other' };
    case 'waitingForDownload': return home();
    default: return undefined;
  }
}
