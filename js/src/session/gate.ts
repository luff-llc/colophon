/**
 * What a library screen shows for each phase, and when to lock: the web twin of the Swift `GateModel`, with no
 * framework. An app renders `gateContent(session.state, session.hasUsableContent)` and wires `attachPageLifecycle`.
 */
import type { ColophonSession } from './session.js';
import { CANNOT_FOLLOW_MS, failureMessage, type SessionPhase, type SessionState } from './types.js';

export type GateAction = 'create' | 'join' | 'rejoin' | 'retry' | 'checkAgain' | 'cancelPairing' | 'unlock';
export type GateContent =
  /** Show the library, with an optional status line above it (stale content during a refresh or a retry). */
  | { kind: 'content'; status?: string; actions: GateAction[] }
  /**
   * Show a full screen instead of the library. `detail` is what went wrong in the engine's own terms, for a support
   * line or a log only: never the screen's message.
   */
  | { kind: 'screen'; id: string; title: string; message: string; busy: boolean; actions: GateAction[]; detail?: string };

/** The words for a stopped library (the `stopped` phase): a verified state of the library, shown as what it is. No
 *  error, no retry: this app must be updated to continue, and what this device holds stays readable. */
export const StoppedWords = {
  title: 'Update to continue',
  message: 'Your library was moved to a newer format. Update the app to continue. What this device already holds stays readable here; nothing is changed or lost.',
  status: 'Your library was moved to a newer format; update the app to continue. You can still read what this device holds.',
} as const;

/** The line over an open library whose newest changes this app hasn't been able to read for an hour. */
export const CannotFollowWords = {
  status: (sinceMs: number, locale?: string) => `The newest changes to your library haven’t arrived here since ${dayWords(sinceMs, locale)}. What is here still works. Update the app to get them.`,
} as const;

/** The label each gate action's button carries, the same words as the Swift library screens. */
export const GateActionWords: Record<GateAction, string> = {
  create: 'Start a New Library',
  join: 'Use My Library',
  rejoin: 'Ask Again',
  retry: 'Try Again',
  checkAgain: 'Check Now',
  cancelPairing: 'Start Over',
  unlock: 'Open Library',
};

/** A day as the person's locale writes it ("12 Jan 2027"). */
export const dayWords = (ms: number | bigint, locale?: string): string =>
  new Intl.DateTimeFormat(locale, { dateStyle: 'medium' }).format(new Date(Number(ms)));
/** A day and time as the person's locale writes them. */
export const momentWords = (ms: number | bigint, locale?: string): string =>
  new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(Number(ms)));

/** The words for a test library (one made with an end: `colophon create --expires`, a rehearsal copy). */
export const TestLibraryWords = {
  /** The quiet line over an open test library, and on its Library page. */
  ends: (ms: number, locale?: string) => `Test library: ends ${momentWords(ms, locale)}. After that it no longer syncs.`,
  endedTitle: (ms: number, locale?: string) => `This test library ended on ${dayWords(ms, locale)}`,
  endedMessage: 'It no longer syncs, and nothing more can be added to it. Start over to use another library here.',
} as const;

/** The words a web page shows while it waits to be let in: where to approve it, on which device, and how. */
export const WaitingWords = {
  title: 'Waiting for your library',
  message: 'On a device that has your library, open a LUFF app, choose Let a Device In in Library, and scan this request. On a computer, run colophon approve with it.',
} as const;

const screen = (id: string, title: string, message: string, actions: GateAction[] = [], busy = false, detail?: string): GateContent =>
  ({ kind: 'screen', id, title, message, busy, actions, ...(detail ? { detail } : {}) });

/** When this device's access ends, from its own entry in the library. */
export function ownAccessEnd(state: Partial<Pick<SessionState, 'members' | 'memberId'>>): bigint | undefined {
  return state.members?.find(m => m.id === state.memberId)?.expiresMs;
}

/**
 * The engine's phase as a screen. Content is shown only while the session says it is usable. Pass the whole
 * `session.state` so an ended access can say when it ended, and a test library past its end says so.
 */
export function gateContent(state: Pick<SessionState, 'phase'> & Partial<Pick<SessionState, 'members' | 'memberId' | 'testLibraryEndsMs' | 'setupPending' | 'cannotFollowSinceMs'>>, usable: boolean, nowMs: number = Date.now()): GateContent {
  const phase: SessionPhase = state.phase;
  // A test library past its signed end no longer syncs: say so, rather than "Not syncing" for ever.
  const ends = state.testLibraryEndsMs;
  if (ends !== undefined && ends <= nowMs && phase.kind !== 'locked') {
    return screen('library.testEnded', TestLibraryWords.endedTitle(ends), TestLibraryWords.endedMessage, ['cancelPairing']);
  }
  if (usable) {
    if (phase.kind === 'ready' || phase.kind === 'refreshing') {
      const since = state.cannotFollowSinceMs;
      return { kind: 'content', ...(since !== undefined && nowMs - since >= CANNOT_FOLLOW_MS ? { status: CannotFollowWords.status(since) } : {}), actions: [] };
    }
    if (phase.kind === 'retry') return { kind: 'content', status: 'Not syncing. Changes stay on this device until your home answers.', actions: ['retry'] };
    if (phase.kind === 'waitingForDownload') return { kind: 'content', status: 'Updating your library…', actions: ['retry'] };
    if (phase.kind === 'stopped') return { kind: 'content', status: StoppedWords.status, actions: [] };
  }
  switch (phase.kind) {
    case 'ready': case 'refreshing': case 'opening': return screen('library.opening', 'Opening your library', '', [], true);
    case 'noLibrary': return screen('library.none', 'No library yet', 'Start a new library on this device, or use the one you already have.', ['create', 'join']);
    case 'creating': return screen('library.creating', 'Starting your library', '', [], true);
    case 'locked': return screen('library.locked', 'Your library is locked', 'Open it again to see your library on this device.', ['unlock']);
    case 'waitingForDownload': return screen('library.downloading', 'Updating your library', 'Your library is on its way to this device.', ['retry'], true);
    case 'retry': return phase.full
      ? screen('library.retry', 'This device is full', 'Free up space on this device, then try again. Nothing here is lost.', ['retry'])
      : screen('library.retry', 'Couldn’t open your library', 'This device’s storage didn’t answer. Try again. Nothing here is lost.', ['retry']);
    case 'stopped': return screen('library.stopped', StoppedWords.title, StoppedWords.message);
    case 'updateRequired': return screen('library.updateRequired', 'Update required', 'Your library was written by a newer version. Nothing is lost and nothing was changed. Update this app to open it.');
    case 'waitingForApproval': return screen('library.waiting', WaitingWords.title, WaitingWords.message, ['checkAgain', 'cancelPairing']);
    case 'denied': {
      const ended = ownAccessEnd(state);
      const when = ended === undefined ? '' : ` on ${dayWords(ended)}`;
      return screen('library.denied', 'Access ended', `This device’s access to your library ended${when}. Ask again to use your library here.`, ['rejoin']);
    }
    case 'unavailable': return screen('library.unavailable', 'Can’t open your library here', 'This device can’t open your library right now. Nothing here is lost. Try again, or start over.', ['retry', 'rejoin'], false, phase.reason);
    case 'failed':
      if (state.setupPending) {
        return screen('library.failed', 'Finish setting up your library', 'Try again to finish setting up this library.', ['retry'], false, failureMessage(phase.failure));
      }
      return phase.failure.kind === 'keysUnavailable'
      ? screen('library.failed', 'This device’s key is unavailable', 'Unlock this device or allow this site to use its key, then try again.', ['retry', 'rejoin'], false, failureMessage(phase.failure))
      : screen('library.failed', 'Couldn’t open your library', 'Nothing here is lost. Try again, or start over.', ['retry', 'rejoin'], false, failureMessage(phase.failure));
  }
}

/** Runs a gate action on the session. `join` and `rejoin` are the app's (they need a screen and new keys). */
export async function performGateAction(session: ColophonSession, action: GateAction): Promise<void> {
  switch (action) {
    case 'create': return session.create();
    case 'retry': return session.retry();
    case 'checkAgain': await session.syncNow(); return session.refresh();
    case 'cancelPairing': return session.leave();
    case 'unlock': return session.unlock();
    case 'join': case 'rejoin': return;
  }
}

export interface PageLifecycleOptions {
  /** Lock this long after the page is hidden (default 0: at once). `'never'` leaves locking to the app. */
  lockAfterMs?: number | 'never';
  document?: Pick<Document, 'visibilityState' | 'addEventListener' | 'removeEventListener'>;
}
/**
 * Locks the session when the page is hidden and unlocks (or refreshes) it when it is shown again, so no secret stays
 * in a tab nobody is looking at. Unlocking a device member key is silent. Returns the function that detaches.
 */
export function attachPageLifecycle(session: ColophonSession, options: PageLifecycleOptions = {}): () => void {
  const doc = options.document ?? globalThis.document;
  if (!doc) return () => {};
  const after = options.lockAfterMs ?? 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const onChange = (): void => {
    clearTimeout(timer); timer = undefined;
    if (doc.visibilityState === 'hidden') {
      if (after === 'never' || session.phase.kind === 'locked') return;
      if (after === 0) session.lock(); else timer = setTimeout(() => session.lock(), after);
    } else if (session.phase.kind === 'locked') void session.unlock();
    else void session.refresh();
  };
  doc.addEventListener('visibilitychange', onChange);
  return () => { clearTimeout(timer); doc.removeEventListener('visibilitychange', onChange); };
}
