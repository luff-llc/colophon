/**
 * For the app's service worker: shows the notification of a change that waits, and opens the app from it. It holds no
 * library and loads no WebAssembly. A push has no content (docs/colophon-0.6-stream.md §6): the app reads the change itself.
 */

/**
 * What a notification says: the same words a home sends to an Apple device. It can show on a locked screen, so it names nothing.
 * One replaces the one before it and alerts again (`renotify`): a push doesn't say which change it is for, so a second
 * home's push of one change can alert twice, but a new change is never replaced in silence.
 */
export const PushNotice = { title: 'A change to your library is waiting', body: 'Open the app to see it.', tag: 'colophon-waiting', renotify: true } as const;

export interface PushNoticeOptions {
  /** What a click opens when no window of the app is open. Default: the scope of the service worker. */
  open?: string;
  /** Pictures for the notification. */
  icon?: string;
  badge?: string;
}

interface Window { url: string; focus(): Promise<unknown> }
interface Waits { waitUntil(work: Promise<unknown>): void }
interface NotificationClick extends Waits { notification: Notification }
/** The part of `ServiceWorkerGlobalScope` this uses. */
export interface PushNoticeScope {
  registration: Pick<ServiceWorkerRegistration, 'scope' | 'showNotification'>;
  clients: { matchAll(options: { type: 'window'; includeUncontrolled: true }): Promise<readonly Window[]>; openWindow(url: string): Promise<unknown> };
  addEventListener(type: string, listener: (event: never) => void): void;
}

/**
 * Call it once at the top of the service worker, before anything is awaited: `showPushNotices()`. Every push shows the
 * one notification, also while the app is open: a browser ends the subscription of a site that shows none.
 */
export function showPushNotices(options: PushNoticeOptions = {}, scope: PushNoticeScope = globalThis as unknown as PushNoticeScope): void {
  scope.addEventListener('push', (event: Waits) => {
    const { title, ...words } = PushNotice, { icon, badge } = options;
    event.waitUntil(scope.registration.showNotification(title, { ...words, ...(icon ? { icon } : {}), ...(badge ? { badge } : {}) }));
  });
  scope.addEventListener('notificationclick', (event: NotificationClick) => {
    // The app's own notifications are its own.
    if (event.notification.tag !== PushNotice.tag) return;
    event.notification.close();
    event.waitUntil((async () => {
      const home = scope.registration.scope;
      const open = (await scope.clients.matchAll({ type: 'window', includeUncontrolled: true })).find(({ url }) => url.startsWith(home));
      if (open) { try { return await open.focus(); } catch { /* it closed meanwhile */ } }
      return scope.clients.openWindow(new URL(options.open ?? '', home).href);
    })());
  });
}
