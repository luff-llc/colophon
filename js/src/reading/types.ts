/**
 * The public types of `ReadingNowSession` (sessions §S13, docs/reading-now-cell.md). Progress is the fraction of the
 * book read in millionths; a page is a safe integer. No clock is involved: a place does not move by itself.
 */
import type { ReadingNowAnchor } from './anchor.js';

/** What the reading device does when another device asks for the role. Both answer at once. */
export type ReadingNowHandoffPolicy = 'automatic' | 'never';

/**
 * What a request for the role means. `continue` (the default): the person opened the book and wants the account's
 * place. `here`: the person is reading at this device's reported place, which it keeps on gaining the role; a
 * different received place is delivered as `otherState`.
 */
export type ReadingNowIntent = 'continue' | 'here';

/** Where this device is in a book, as the app reports it. */
export interface ReadingNowPlace {
  /** The book's ID in `reading.books`. */
  book: string;
  /** The fraction read, in millionths (0 … 1,000,000). */
  progress: number;
  /** The page, when the app has pages. */
  page?: number;
  /** The app's own locator (an EPUB CFI, a PDF page and offset), when it has one. */
  locator?: string;
  /** Whether the book is open and being read. */
  reading: boolean;
}

/** A member of the cell as the app may show it. */
export interface ReadingNowMember {
  /** The member ID. */
  id: string;
  /** Its presence label, when it sent one. */
  label?: string;
  /** The member is this device. */
  isThisDevice: boolean;
}

/** Why handoff is not available. Reading here is never blocked by any of these. */
export type ReadingNowUnavailable =
  /** The cell has not been joined yet. */
  | { kind: 'starting' }
  /** The home stream is not live: other devices cannot be reached now. */
  | { kind: 'streamDown' }
  /** This member has no `records` entry for `reading.books`. */
  | { kind: 'notEntitled' }
  /** This member may read but not write `reading.books`: it can follow but not hold. */
  | { kind: 'readOnly' }
  /** The cell could not be joined (the store could not be opened, the delegation could not be signed, ...). */
  | { kind: 'couldNotJoin'; detail: string }
  /** The cell stopped acting (`store`, `rebuild`, `superseded`, `exhausted`). `retry()` opens it again when allowed. */
  | { kind: 'cellFailed'; reason: string }
  /** The app closed the session. */
  | { kind: 'closed' }
  /** The holder did not answer within `requestTimeoutMs`. */
  | { kind: 'noAnswer' }
  /** Too many requests were waiting already (16, for the holder and for a pass together). */
  | { kind: 'tooManyRequests' }
  /** The machine's request counter is spent (it never reuses an ID). */
  | { kind: 'exhausted' };

export type ReadingNowAvailability = { kind: 'available' } | { kind: 'unavailable'; reason: ReadingNowUnavailable };

/** What the app can show. Replaced, never changed in place. */
export interface ReadingNowState {
  readonly availability: ReadingNowAvailability;
  /** Who holds the cell (undefined: nobody). */
  readonly holder?: ReadingNowMember;
  /** This device holds the role: it is the account's reader. False from the moment this device starts to pass. */
  readonly isHolder: boolean;
  /** This device holds the role locally but may not act as holder yet; within `askTimeoutMs` it retakes or yields. */
  readonly gated: boolean;
  /** The holder has not been heard from for `holderTimeoutMs`. */
  readonly holderLapsed: boolean;
  /** The cell's latest anchor: what a follower mirrors. */
  readonly lastAnchor?: ReadingNowAnchor;
  /** This device's own place as the app last reported it. */
  readonly localAnchor?: ReadingNowAnchor;
  /** A `requestReading()` is waiting for the holder. */
  readonly requesting: boolean;
  /**
   * Whether this device writes passive `position` records (on the write interval) for the book of its own place: the
   * holder, a device that could hold but cannot reach the others, or any writer when the cell's anchor names another
   * book. The session asks for each write with a `writePosition` event; the app never decides when.
   */
  readonly writesPassivePosition: boolean;
}

/** Where to open the book, and what that place rests on. */
export interface ReadingNowStart {
  readonly source:
    /** The holder passed the role: its stopped place, exact. */
    | { kind: 'passed'; from: string }
    /** This device took the role (nobody held it, or the holder had lapsed), from the last anchor it knew. */
    | { kind: 'taken'; from?: string }
    /** This device already held the role. */
    | { kind: 'held' }
    /** This device's own reported place, kept on gaining the role (`here`). */
    | { kind: 'here' }
    /** Handoff was unavailable: this device's best knowledge. */
    | { kind: 'local' };
  /** The place. */
  readonly anchor: ReadingNowAnchor;
  /** The member that published it, when known. */
  readonly publisher?: string;
  /**
   * The place is this device's own kept or record-seeded anchor, not one received from the cell: it may be up to one
   * write interval old. Present it as the last known place.
   */
  readonly lastKnown: boolean;
}

/** What `requestReading()` decided. */
export type ReadingNowRequestOutcome =
  /**
   * This device holds the role: open at `start` (undefined: no place is known; show what the person chose and report
   * it with `update`). The kit has already published `reading: true` there.
   */
  | { kind: 'read'; start?: ReadingNowStart }
  /** Handoff is unavailable: read here anyway, from `start` when one is known. */
  | { kind: 'readLocally'; reason: ReadingNowUnavailable; start?: ReadingNowStart }
  /** The holder declined. */
  | { kind: 'declined'; by: ReadingNowMember }
  /** `cancelRequest()` was called, or the caller's `AbortSignal` was aborted. */
  | { kind: 'cancelled' };

/** Why this device steps back. */
export type ReadingNowStepBackReason =
  /** It passed the role to another device, which opens at the exact place this device stopped at. */
  | { kind: 'passed'; to: ReadingNowMember }
  /** Another device holds the role now (it took after this device lapsed to it, or a greater claim won). */
  | { kind: 'displaced'; by?: ReadingNowMember }
  /** Another instance of this app (another tab) holds the cell's store. */
  | { kind: 'superseded' }
  /** The cell failed (its store kept failing, or its endpoint could not be rebuilt). */
  | { kind: 'failed'; reason: string }
  /** The app closed or left the session while this device held the role. */
  | { kind: 'ended' };

/** The fields of the `position` operation that records a place; the app adds the book's `id`. */
export interface ReadingNowPositionFields {
  readonly fraction: number;
  readonly page: number | null;
  readonly readingNow: { readonly locator: string | null; readonly page: number | null; readonly progress: number };
}

/** What the app must act on, delivered in order to every `on` listener. */
export type ReadingNowEvent =
  /**
   * This device is no longer the reader: stop presenting it as the one reading. The book need not close. Sent exactly
   * once each time this device stops holding the role, before any frame that hands the role over leaves the device.
   */
  | { type: 'stepBack'; reason: ReadingNowStepBackReason }
  /**
   * Write this place durably now, as one `position` operation of `reading.books` with these `fields` and the book's
   * `id` (`anchor.book`). Sent at a stop, at most every write interval while this device is the passive writer, and
   * whenever a place this device reached would otherwise be dropped or replaced unwritten; never per page turn. Until
   * the cell has been opened the session assumes this member may write records: a write the account refuses is not
   * an error. Report how each write ended with `positionWritten(write, done)`: the place counts as written only when
   * the write was done. If a write fails for a place the session has since left (it was replaced, or the session
   * closed), no new event will ask for it: retry it with this event's `anchor` and `fields`.
   */
  | { type: 'writePosition'; write: number; anchor: ReadingNowAnchor; fields: ReadingNowPositionFields }
  /** An ask was not passed (the core refused, the stopped anchor's publish failed, or `noStoppedAnchor`). This device still holds the role. */
  | { type: 'passFailed'; to: ReadingNowMember; reason: string }
  /**
   * Another device's place this device did not open at: a displaced holder's last anchor, a pass that came after this
   * device took, or the place received while this device kept its own (`here`). Offer it; never apply it silently.
   */
  | { type: 'otherState'; anchor?: ReadingNowAnchor; from: ReadingNowMember }
  /** Handoff became available or unavailable. */
  | { type: 'availabilityChanged'; availability: ReadingNowAvailability }
  /** More inputs were waiting than the adapter keeps behind an effect that did not finish: the session closes, as `close()` does. */
  | { type: 'overloaded'; queued: number };

/** How `leave()` ended. */
export type ReadingNowLeaveResult =
  /** The release was written and the cell host closed after it (its `bye` was sent). */
  | { kind: 'released' }
  /** The cell host closed before the release was durably written. The other devices then see this device lapse. */
  | { kind: 'closedBeforeWritten'; reason: 'timedOut' | 'ended' }
  /** The session was already closed, or closed instead of leaving. */
  | { kind: 'closed' };

/** How a `ReadingNowSession` is set up. The defaults suit a reading app. */
export interface ReadingNowOptions {
  /** This device's name for other devices ("Kitchen iPad", "Firefox on the laptop"), sent as its presence. */
  label: string;
  /** Default `automatic`. */
  handoffPolicy?: ReadingNowHandoffPolicy;
  /**
   * The anchor the app kept from its last run (`ReadingNowSession.keptAnchor()`), as it is now: not `reading` unless
   * the book is open. It is a place this device reached and may never have written (the last run may have ended
   * before the write interval), so it is taken as unwritten unless `recordedAnchor` names the same place.
   */
  restoredAnchor?: Uint8Array;
  /**
   * The place the book's durable record holds now (`seedReadingNowAnchor`). It is what is known to be written; with
   * no kept anchor it is also where this device starts. Give both whenever the app has them.
   */
  recordedAnchor?: Uint8Array;
  /** How long `requestReading()` waits for the holder before it answers `readLocally` (`noAnswer`). Default 18 s with the default policy. */
  requestTimeoutMs?: number;
  /** The least time between two published anchors of one book while reading (default and least 500; less is refused). */
  publishIntervalMs?: number;
  /** The longest a moved place stays unwritten while this device writes passive positions (default and least 300,000; less is refused). */
  writeIntervalMs?: number;
  /**
   * The cell policy as JSON. Every member of the cell must use the same one; leave it unset outside tests. A policy
   * whose `fold` is not `latest` or whose `take` is not `free` is refused (`readingNow:policy`).
   */
  cellPolicy?: string;
}
