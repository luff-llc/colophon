import { StorageError } from './errors.js';
import type { RecordMedium } from './medium.js';
import type { PrivateStore } from './private.js';
import type { AccountMember } from './records.js';
import { ColophonSession } from './session.js';

/** What `look` found. */
export type LookOutcome<T> =
  | { outcome: 'looked'; value: T }
  /**
   * This browser may not read that part. `canAllow` is always false: a browser holds only its own member key, never a
   * key that can change the library, so access is given on a device that has one. Nothing was changed.
   */
  | { outcome: 'needsAccess'; canAllow: boolean }
  /** The library isn't open, doesn't keep that part, or has no home to read it from. */
  | { outcome: 'unavailable' }
  /** The read failed, or the part never reached this browser whole and its home couldn't be asked. */
  | { outcome: 'failed' };

/** One part's own storage beside the app's: its records, and its saved state. */
export interface LookPlace { medium: RecordMedium; privateStore: PrivateStore; close(): void | Promise<void> }
export interface LookPlaces {
  /** Opens (creating if needed) the storage of `namespace`, never the app's own. */
  open(namespace: string): Promise<LookPlace>;
  /** Deletes it, when there is any. */
  remove(namespace: string): Promise<void>;
}

/** How long a look waits for the home before it reads what an earlier one kept. */
const syncLimitMs = 8_000;
const recentMs = 300_000;
/** When a look last had all of the part, in the part's private store. */
const lookedFile = 'looked';
const history = ['authority/', 'transitions/', 'vetoes/', 'receipts/'];

const ownGrant = (session: ColophonSession): AccountMember['grant'] =>
  session.members.find(m => m.id === session.memberId && m.revokedAt === undefined && !m.provisional)?.grant;
const reads = (namespace: string, session: ColophonSession): boolean => ownGrant(session)?.readable.includes(namespace) === true;

/**
 * Side sessions over a part of the library the app doesn't open, one at a time. Each part has storage of its own; the
 * browser's member key and the open session's verified history open it, and nothing in it reaches the app's own records.
 */
export class LibraryLooks {
  private turn: Promise<unknown> = Promise.resolve();
  constructor(private readonly open: ColophonSession, private readonly places: LookPlaces) {}

  /**
   * Reads `namespace` once. It asks the home first, for a few seconds at most, unless it did so in the last five minutes,
   * and otherwise answers from what an earlier look kept. When the app opens the part itself, `read` gets the open
   * session. Access is never widened. `read`'s session refuses writes and is closed afterwards, so `read` must not keep
   * it. Looks take turns, so `read` must not call `look`.
   */
  look<T>(namespace: string, read: (session: ColophonSession) => T | Promise<T>): Promise<LookOutcome<T>> {
    const failed = (): LookOutcome<T> => ({ outcome: 'failed' });
    if (this.open.worker.configuration.namespaces.includes(namespace)) return this.inOpen(namespace, read).catch(failed);
    const run = this.turn.then(() => this.beside(namespace, read)).catch(failed);
    this.turn = run;
    return run;
  }

  private async closed(namespace: string): Promise<{ outcome: 'needsAccess'; canAllow: boolean } | { outcome: 'unavailable' }> {
    const declared = (await this.open.declaredNamespaces()).some(d => d.namespace === namespace);
    return declared ? { outcome: 'needsAccess', canAllow: false } : { outcome: 'unavailable' };
  }

  private async inOpen<T>(namespace: string, read: (session: ColophonSession) => T | Promise<T>): Promise<LookOutcome<T>> {
    const open = this.open;
    const context = open.context;
    if (!open.hasUsableContent) return { outcome: 'unavailable' };
    if (!reads(namespace, open)) return this.closed(namespace);
    const value = await read(open);
    return open.context === context && open.hasUsableContent ? { outcome: 'looked', value } : { outcome: 'unavailable' };
  }

  private async beside<T>(namespace: string, read: (session: ColophonSession) => T | Promise<T>): Promise<LookOutcome<T>> {
    const open = this.open;
    const { context, libraryId } = open;
    const current = (): boolean => open.context === context && open.hasUsableContent;
    // A browser keeps only this app's records: without a home, the part can't be here.
    if (!current() || libraryId === undefined || !open.homesConfigured) return { outcome: 'unavailable' };
    if (!reads(namespace, open)) {
      // What an earlier look kept goes with the access.
      await this.places.remove(namespace);
      return this.closed(namespace);
    }
    const place = await this.places.open(namespace);
    let side: ColophonSession | undefined;
    // Kept nowhere once the access, the library or the copy's agreement with the history is gone.
    let discard = false;
    try {
      const from = open.worker.configuration;
      try { await seed(from.medium, place.medium); } catch (error) {
        discard = error instanceof StorageError && error.reason === 'conflict';
        throw error;
      }
      side = new ColophonSession({
        memberLabel: from.memberLabel, memberKind: from.memberKind, namespaces: [namespace], access: ['read'],
        medium: place.medium, privateStore: place.privateStore, keys: from.keys, deviceSecrets: from.deviceSecrets,
        homes: (from.homes ?? []).map(({ request: _, ...home }) => home), now: from.now, exchangeTimeMs: from.exchangeTimeMs,
      });
      await side.restore();
      // One pass at most, and only when this look asks for it.
      side.stopSync();
      if (!current() || side.libraryId !== libraryId) return { outcome: 'unavailable' };
      if (!side.hasUsableContent) return { outcome: 'failed' };
      if (!await upToDate(side, place.privateStore, from.now ?? Date.now, open.state.syncState.kind === 'offline')) return { outcome: 'failed' };
      if (!current()) return { outcome: 'unavailable' };
      // The pass may have brought the end of this browser's access.
      if (!side.hasUsableContent || !reads(namespace, side)) { discard = true; return { outcome: 'needsAccess', canAllow: false }; }
      const value = await read(side);
      return current() ? { outcome: 'looked', value } : { outcome: 'unavailable' };
    } finally {
      if (current() && !discard) { try { await side?.flushCheckpoint(); } catch { /* read again next time */ } } else discard = true;
      side?.shutdown();
      await place.close();
      if (discard) await this.places.remove(namespace);
    }
  }
}

/** Asks the home when that is due. False when the part never reached this browser whole: an empty answer would say the person has nothing there. */
async function upToDate(side: ColophonSession, store: PrivateStore, now: () => number, offline: boolean): Promise<boolean> {
  const kept = await store.read(lookedFile);
  const last = kept && Number(new TextDecoder().decode(kept));
  if (last !== undefined && now() - last >= 0 && now() - last < recentMs) return true;
  const limit = AbortSignal.timeout(syncLimitMs);
  // A home that hasn't recorded a fresh change of access yet refuses a pass; it does so within moments.
  while (!offline && !limit.aborted && await side.syncNow(limit)) {
    if (side.homeFaults.length > 0 || side.homeIssues.length > 0) { await new Promise(resolve => setTimeout(resolve, 250)); continue; }
    await store.write(lookedFile, new TextEncoder().encode(String(now())));
    return true;
  }
  return last !== undefined;
}

/** The library's history as the open session holds it, so the side session opens the same library, as the same member. The engine verifies it again. */
async function seed(from: RecordMedium, into: RecordMedium): Promise<void> {
  const held = new Set(into.listing().map(e => e.path));
  const missing = from.listing().map(e => e.path).filter(path => !held.has(path) && history.some(prefix => path.startsWith(prefix)));
  if (missing.length > 0) await into.write(missing.map(path => ({ path, bytes: from.read(path) })));
}
