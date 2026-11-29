/**
 * The public types of `NowPlayingSession` (sessions §S12, docs/now-playing.md). Positions and clock readings are
 * milliseconds as `number`, always safe integers (every value §S12 defines lies within 0 … 2^53 − 1).
 */
import type { NowPlayingAnchor, NowPlayingProjection } from './anchor.js';

/** What the playing device does when another device asks to take over playback. Both answer at once. */
export type NowPlayingHandoffPolicy = 'automatic' | 'never';

/** What the player is doing at this instant, as the app reads it from its audio element or engine. */
export interface NowPlayingPlayback {
  episode: string;
  show: string;
  positionMs: number;
  /** Default 1,000. */
  ratePermille?: number;
  playing: boolean;
}

/**
 * Reads the player now; undefined (or null) when nothing is loaded. Called after the app was told to pause, and
 * bounded by `positionTimeoutMs`.
 */
export type NowPlayingPositionProvider = () => NowPlayingPlayback | undefined | null | Promise<NowPlayingPlayback | undefined | null>;

/** Where the position of the last stopped anchor (passed, or left behind) came from. */
export type NowPlayingPositionSource =
  /** The player, read after the pause. */
  | { kind: 'player' }
  /** The last `update`, projected to the moment of the pause, and why the player was not used. */
  | { kind: 'lastUpdate'; fallback: 'noProvider' | 'timedOut' | 'nothingLoaded' | 'invalidReading' };

/** A member of the cell as the app may show it. */
export interface NowPlayingMember {
  /** The member ID. */
  id: string;
  /** Its presence label, when it sent one. */
  label?: string;
  /** The member is this device. */
  isThisDevice: boolean;
}

/** Why handoff is not available. Local playback is never blocked by any of these. */
export type NowPlayingUnavailable =
  /** The cell has not been joined yet. */
  | { kind: 'starting' }
  /** The home stream is not live: other devices cannot be reached now. */
  | { kind: 'streamDown' }
  /** This member has no `records` entry for `listening.podcasts`. */
  | { kind: 'notEntitled' }
  /** This member may read but not write `listening.podcasts`: it can follow but not hold. */
  | { kind: 'readOnly' }
  /** The cell could not be joined (the store could not be opened, the delegation could not be signed, ...). */
  | { kind: 'couldNotJoin'; detail: string }
  /**
   * The cell stopped acting: its store kept failing (`store`), its endpoint could not be rebuilt (`rebuild`), another
   * instance of this app (another tab) holds its store (`superseded`), or the machine's counters are spent
   * (`exhausted`). `retry()` opens it again when the machine allows it.
   */
  | { kind: 'cellFailed'; reason: string }
  /** The app closed the session. */
  | { kind: 'closed' }
  /** The holder did not answer within `requestTimeoutMs`. */
  | { kind: 'noAnswer' }
  /** Too many requests were waiting already (16, for the holder and for a pass together). */
  | { kind: 'tooManyRequests' }
  /** The machine's request counter is spent (it never reuses an ID). */
  | { kind: 'exhausted' };

export type NowPlayingAvailability = { kind: 'available' } | { kind: 'unavailable'; reason: NowPlayingUnavailable };

/** What the app can show. Replaced, never changed in place. */
export interface NowPlayingState {
  readonly availability: NowPlayingAvailability;
  /** Who holds the cell (undefined: nobody). */
  readonly holder?: NowPlayingMember;
  /** This device holds the role: it is the account's player. False from the moment this device starts to pass. */
  readonly isHolder: boolean;
  /**
   * This device holds the role locally but may not act as holder yet (it restarted, or came back after being out of
   * contact); within `askTimeoutMs` it retakes or yields (§S6).
   */
  readonly gated: boolean;
  /** The holder has not been heard from for `holderTimeoutMs` (cleared by its next anchor or a claim change). */
  readonly holderLapsed: boolean;
  /** The cell's latest anchor: the holder's, on the clock of the member that published it. */
  readonly lastAnchor?: NowPlayingAnchor;
  /** This device's own playback as the app last reported it, on this device's clock. */
  readonly localAnchor?: NowPlayingAnchor;
  /** A `requestPlayback()` is waiting for the holder. */
  readonly requesting: boolean;
  /** Where the last stopped anchor's position came from (undefined until this device first passes or leaves as holder). */
  readonly lastStop?: NowPlayingPositionSource;
  /**
   * Whether this device should write passive `episode.position` progress (§S12: only the holder does; a device that
   * cannot reach the others keeps writing its own).
   */
  readonly writesPassiveProgress: boolean;
}

/** Where to start playback, and what that position rests on. */
export interface NowPlayingStart {
  readonly source:
    /** The holder passed the role: its stopped position, exact (§S12). */
    | { kind: 'passed'; from: string }
    /** This device took the role (nobody held it, or the holder had lapsed), from the last anchor it knew. */
    | { kind: 'taken'; from?: string }
    /** This device already held the role. */
    | { kind: 'held' }
    /** Handoff was unavailable: this device's best knowledge. */
    | { kind: 'local' };
  /** The anchor as received, on its publisher's clock. */
  readonly anchor: NowPlayingAnchor;
  /** The member whose clock `anchor.at` is on. */
  readonly publisher?: string;
  /**
   * The translation to this device's clock; undefined when the offset to the publisher was never measured (then
   * `positionMs` is the anchor's own position, not projected).
   */
  readonly projection?: NowPlayingProjection;
  /** The position to start from now. */
  readonly positionMs: number;
}

/** What `requestPlayback()` decided. */
export type NowPlayingRequestOutcome =
  /**
   * This device holds the role: start the player at `start` (undefined: no anchor is known; play what the user chose
   * and report it with `update`). The kit has already published `playing: true` at that position.
   */
  | { kind: 'play'; start?: NowPlayingStart }
  /** Handoff is unavailable: play here anyway, from `start` when one is known. */
  | { kind: 'playLocally'; reason: NowPlayingUnavailable; start?: NowPlayingStart }
  /** The holder declined. */
  | { kind: 'declined'; by: NowPlayingMember }
  /** `cancelRequest()` was called, or the caller's `AbortSignal` was aborted. */
  | { kind: 'cancelled' };

/** Why this device must pause. */
export type NowPlayingPauseReason =
  /** It passed the role to another device, which starts from the exact position this device stopped at. */
  | { kind: 'passed'; to: NowPlayingMember }
  /** Another device holds the role now (it took after this device lapsed to it, or a greater claim won). */
  | { kind: 'displaced'; by?: NowPlayingMember }
  /** Another instance of this app (another tab) holds the cell's store. */
  | { kind: 'superseded' }
  /** The cell failed (its store kept failing, or its endpoint could not be rebuilt). */
  | { kind: 'failed'; reason: string }
  /** The app closed or left the session while this device held the role. */
  | { kind: 'ended' };

/** What the app must act on, delivered in order to every `on` listener. */
export type NowPlayingEvent =
  /**
   * Pause the player now. Sent exactly once each time this device stops holding the role, before any frame that hands
   * the role over leaves the device.
   */
  | { type: 'pause'; reason: NowPlayingPauseReason }
  /**
   * An ask was not passed: the core refused the pass, the stopped anchor's publish failed (`reason` is the cell host's
   * code; the ask was declined), or no stopped anchor could be formed (`noStoppedAnchor`; declined). This device still
   * holds the role, paused if a `pause` was given.
   */
  | { type: 'passFailed'; to: NowPlayingMember; reason: string }
  /**
   * Another device's state this device did not start from (a displaced holder's last anchor, or a pass that came after
   * this device took, §S5 / G11). The app may offer it ("Resume where Kitchen iPad stopped?").
   */
  | { type: 'otherState'; anchor?: NowPlayingAnchor; from: NowPlayingMember }
  /** Handoff became available or unavailable. */
  | { type: 'availabilityChanged'; availability: NowPlayingAvailability }
  /**
   * More inputs were waiting than the adapter keeps (`MAX_QUEUED_INPUTS`) behind an effect that did not finish: the
   * session closes, as `close()` does (a holder is told to pause; waiting requests answer `playLocally`, `closed`).
   */
  | { type: 'overloaded'; queued: number };

/** How `leave()` ended. */
export type NowPlayingLeaveResult =
  /** The release was written and the cell host closed after it (its `bye` was sent). */
  | { kind: 'released' }
  /**
   * The cell host closed before the release was durably written: at its write deadline (`timedOut`), or because the
   * host had already ended (`ended`, a lost fence or a failed store). The other devices then see this device lapse.
   */
  | { kind: 'closedBeforeWritten'; reason: 'timedOut' | 'ended' }
  /** The session was already closed, or closed instead of leaving. */
  | { kind: 'closed' };

/** How a `NowPlayingSession` is set up. The defaults suit a podcast player. */
export interface NowPlayingOptions {
  /** This device's name for other devices ("Kitchen iPad", "Firefox on the laptop"), sent as its presence. */
  label: string;
  /** Default `automatic`. */
  handoffPolicy?: NowPlayingHandoffPolicy;
  /**
   * The anchor the app kept from its last run (§S12: a device SHOULD keep its last anchor): the canonical bytes
   * `NowPlayingSession.keptAnchor()` gave, as it is now (paused unless audio is in fact playing). A restarted holder
   * retakes the cell with it.
   */
  restoredAnchor?: Uint8Array;
  /** How far a playing anchor is projected at most (default 60,000 + the policy's `holderTimeoutMs`). */
  maximumProjectionMs?: number;
  /** How often the holder re-publishes its anchor while playing (default 30,000; kept within 1 … 59 s, §S12 requires 60 s). */
  republishMs?: number;
  /**
   * How long `requestPlayback()` waits for the holder before it answers `playLocally` (`noAnswer`). Default the
   * policy's `holderTimeoutMs` + 2 × `askTimeoutMs` (18 s with the default policy).
   */
  requestTimeoutMs?: number;
  /** Reads the player at the moment of a handover (also settable on the session). */
  positionProvider?: NowPlayingPositionProvider;
  /** How long the provider is given; default a quarter of the policy's `askTimeoutMs`, at most 250 ms. */
  positionTimeoutMs?: number;
  /** How often this device measures its clock offset to a holder it follows (default 30,000). */
  pingMs?: number;
  /** The cell policy as JSON. Every member of the cell must use the same one; leave it unset outside tests. */
  cellPolicy?: string;
}
