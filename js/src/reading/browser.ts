/**
 * The page life cycle hooks a web reading app wires to its `ReadingNowSession` and `HomeStreamHost`. The protocol
 * needs nothing from them for correctness; they make the page react at once instead of waiting for a timer the
 * browser may have throttled or frozen, and they write the place when the page goes away.
 */
import type { ReadingNowSession } from './session.js';

/** What the hooks call on the stream (`HomeStreamHost` provides it). */
export interface ReadingNowLifecycleStream { retryNow(): void }
/** Something that dispatches DOM events (`window`, `document`). */
export interface ReadingNowLifecycleTarget {
  addEventListener(type: string, listener: (event: Event) => void, options?: AddEventListenerOptions | boolean): void;
  removeEventListener(type: string, listener: (event: Event) => void, options?: EventListenerOptions | boolean): void;
}
export interface ReadingNowLifecycleOptions {
  /** Default `globalThis` (the window). */
  window?: ReadingNowLifecycleTarget;
  /** Default `globalThis.document`. */
  document?: ReadingNowLifecycleTarget & { visibilityState?: string };
  /**
   * What to do when the page is unloaded for good (`pagehide` not kept in the back/forward cache). Default `close`:
   * the stored claim stays, and the other devices take over after `holderTimeoutMs`.
   */
  onUnload?: 'close' | 'nothing';
}

/**
 * Wires the page life cycle to `session` and `stream`; returns the function that removes every listener.
 *
 * - `visibilitychange` to hidden: `session.flush()` (leaving the foreground is a stop: a moved place this device
 *   writes is written now).
 * - `visibilitychange` to visible, `pageshow` from the back/forward cache, `resume` after a freeze, and `online`:
 *   `stream.retryNow()` (reconnect at once) and the session's housekeeping now.
 * - `pagehide` that is not persisted: `session.flush()`, then `session.close()` (the default `onUnload`).
 */
export function attachReadingNowLifecycle(session: ReadingNowSession, stream: ReadingNowLifecycleStream, options: ReadingNowLifecycleOptions = {}): () => void {
  const win = options.window ?? (globalThis as unknown as ReadingNowLifecycleTarget);
  const doc = options.document ?? (globalThis as unknown as { document?: ReadingNowLifecycleTarget & { visibilityState?: string } }).document;
  const awake = (): void => { try { stream.retryNow(); } catch { /* the stream was stopped */ } session.checkNow(); };
  const visibility = (): void => { if (doc?.visibilityState === 'visible') awake(); else if (doc?.visibilityState === 'hidden') session.flush(); };
  const pageshow = (event: Event): void => { if ((event as PageTransitionEvent).persisted) awake(); };
  const pagehide = (event: Event): void => {
    session.flush();
    if (!(event as PageTransitionEvent).persisted && (options.onUnload ?? 'close') === 'close') session.close();
  };
  const added: [ReadingNowLifecycleTarget, string, (event: Event) => void][] = [];
  const add = (target: ReadingNowLifecycleTarget | undefined, type: string, listener: (event: Event) => void): void => {
    if (!target) return;
    target.addEventListener(type, listener);
    added.push([target, type, listener]);
  };
  add(doc, 'visibilitychange', visibility);
  add(doc, 'resume', awake);
  add(win, 'pageshow', pageshow);
  add(win, 'pagehide', pagehide);
  add(win, 'online', awake);
  return () => { for (const [target, type, listener] of added.splice(0)) target.removeEventListener(type, listener); };
}
