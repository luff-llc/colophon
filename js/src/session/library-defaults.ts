import { SessionError } from './errors.js';
import { recordNow } from './records-read.js';
import { recordLink, type RecordRef } from './sharing.js';
import type { ColophonSession } from './session.js';
import type { DomainCommand } from './types.js';

/**
 * An app the library knows (`library.app`): its record ID, the name and publisher shown to the person, and the link
 * template that opens one of its records (`SCHEME://record/{namespace}/{kind}/{id}?anchor={anchor}`).
 */
export interface LibraryApp { id: string; name: string; publisher: string; link: string }

async function library(session: ColophonSession): Promise<void> {
  await session.restore();
  // Read only by a session that lists `library` in its namespaces and may read it.
  if (session.state.namespaceRevisions.library === undefined) throw new SessionError('notReady');
}

/** The app chosen for `namespace`, by its ID: known even while its description is missing. Undefined: nothing chosen. */
export async function selectedAppID(session: ColophonSession, namespace: string): Promise<string | undefined> {
  await library(session);
  const chosen = recordNow<{ app?: string }>(session, 'library', 'default', namespace);
  if (chosen === undefined) return undefined;
  if (!chosen.app) throw new SessionError('notReady');
  return chosen.app;
}

/** The `library.app` record `id`, or undefined. */
export async function libraryApp(session: ColophonSession, id: string): Promise<LibraryApp | undefined> {
  await session.restore();
  if (session.state.namespaceRevisions.library === undefined) return undefined;
  const value = recordNow<Omit<LibraryApp, 'id'>>(session, 'library', 'app', id);
  return value && { id, name: value.name, publisher: value.publisher, link: value.link };
}

/**
 * The app that opens `namespace`. Undefined means the library has no selection. When the catalog or the chosen app is
 * unavailable this throws `notReady`: a caller must not put a different app in its place.
 */
export async function defaultApp(session: ColophonSession, namespace: string): Promise<LibraryApp | undefined> {
  const { context } = session.state;
  const id = await selectedAppID(session, namespace);
  if (id === undefined) return undefined;
  const app = await libraryApp(session, id);
  if (session.state.context !== context) throw new SessionError('staleRevision');
  if (!app?.name || !app.link) throw new SessionError('notReady');
  return app;
}

/** Whether `appID` opens `namespace`: a routing preference, apart from the app's permission to write. True while nothing is chosen. */
export async function isDefault(session: ColophonSession, appID: string, namespace: string): Promise<boolean> {
  const chosen = await selectedAppID(session, namespace);
  return chosen === undefined || chosen === appID;
}

/** The link that opens `ref` where it lives: in the default app of its namespace. Undefined when no app is chosen, or its link can't be followed. */
export async function openLink(session: ColophonSession, ref: RecordRef): Promise<string | undefined> {
  const app = await defaultApp(session, ref.namespace);
  return app && recordLink(app.link, ref);
}

/** This app's own `library.app` record. The owner's own device writes one (a page that holds the owner's key, which says so once with that key); any other suggests it (`propose`). */
export const libraryAppCommand = (app: LibraryApp): DomainCommand =>
  ({ namespace: 'library', kind: 'app', payloadJson: JSON.stringify({ id: app.id, name: app.name, publisher: app.publisher, link: app.link }) });

/**
 * Makes `appID` the default app for `namespace`, once the person accepts. Changes no access by itself: the app also needs
 * write on the namespace, given on the approve card. Written by the owner's own device, or suggested.
 */
export const libraryDefaultCommand = (namespace: string, appID: string): DomainCommand =>
  ({ namespace: 'library', kind: 'default', payloadJson: JSON.stringify({ id: namespace, app: appID }) });
