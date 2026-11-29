/**
 * The page life cycle hooks a web player wires to its `NowPlayingSession` and `HomeStreamHost` (docs/now-playing.md
 * §10.5). The protocol needs nothing from them for correctness: the core repairs a link that went down, a holder that
 * was out of contact is gated and then retakes or yields, and the claim store's fence makes one tab supersede another.
 * They make the page react at once instead of waiting for a timer the browser may have throttled or frozen.
 */
import type { NowPlayingSession } from './session.js';

/** What the hooks call on the stream (`HomeStreamHost` provides it). */
export interface NowPlayingLifecycleStream { retryNow(): void }
/** Something that dispatches DOM events (`window`, `document`). */
export interface LifecycleTarget {
  addEventListener(type: string, listener: (event: Event) => void, options?: AddEventListenerOptions | boolean): void;
  removeEventListener(type: string, listener: (event: Event) => void, options?: EventListenerOptions | boolean): void;
}
export interface NowPlayingLifecycleOptions {
  /** Default `globalThis` (the window). */
  window?: LifecycleTarget;
  /** Default `globalThis.document`. */
  document?: LifecycleTarget & { visibilityState?: string };
  /**
   * What to do when the page is unloaded for good (`pagehide` not kept in the back/forward cache). Default `close`:
   * the stored claim stays, and the other devices take over after `holderTimeoutMs`. A release (`leave`) cannot be
   * relied on there: it waits for a durable write, and the page may be gone first.
   */
  onUnload?: 'close' | 'nothing';
}

/**
 * Wires the page life cycle to `session` and `stream`; returns the function that removes every listener.
 *
 * - `visibilitychange` to visible, `pageshow` from the back/forward cache, `resume` after a freeze, and `online`:
 *   `stream.retryNow()` (reconnect at once) and the session's housekeeping now. After `pageshow` (persisted) and
 *   `resume` the page may have been frozen, so the session also drops and re-measures its clock offsets
 *   (`session.resumed()`).
 * - `pagehide` that is not persisted: `session.close()` (the default `onUnload`): a holder is told to pause, every
 *   waiting request answers, and the stored claim is what the next start begins from.
 */
export function attachNowPlayingLifecycle(session: NowPlayingSession, stream: NowPlayingLifecycleStream, options: NowPlayingLifecycleOptions = {}): () => void {
  const win = options.window ?? (globalThis as unknown as LifecycleTarget);
  const doc = options.document ?? (globalThis as unknown as { document?: LifecycleTarget & { visibilityState?: string } }).document;
  const retry = (): void => { try { stream.retryNow(); } catch { /* the stream was stopped */ } };
  const awake = (): void => { retry(); session.checkNow(); };
  const resumed = (): void => { retry(); session.resumed(); };
  const visibility = (): void => { if (doc?.visibilityState === 'visible') awake(); };
  const pageshow = (event: Event): void => { if ((event as PageTransitionEvent).persisted) resumed(); };
  const pagehide = (event: Event): void => { if (!(event as PageTransitionEvent).persisted && (options.onUnload ?? 'close') === 'close') session.close(); };
  const added: [LifecycleTarget, string, (event: Event) => void][] = [];
  const add = (target: LifecycleTarget | undefined, type: string, listener: (event: Event) => void): void => {
    if (!target) return;
    target.addEventListener(type, listener);
    added.push([target, type, listener]);
  };
  add(doc, 'visibilitychange', visibility);
  // Page Lifecycle (Chromium): `resume` follows a freeze; `freeze` itself allows no asynchronous work, so nothing runs there.
  add(doc, 'resume', resumed);
  add(win, 'pageshow', pageshow);
  add(win, 'pagehide', pagehide);
  add(win, 'online', awake);
  return () => { for (const [target, type, listener] of added.splice(0)) target.removeEventListener(type, listener); };
}
