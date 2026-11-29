/**
 * The `listening.podcasts/now-playing` cell for web players (sessions §S12, docs/now-playing.md §10): the anchor and
 * its exact translation, and `NowPlayingSession`, which lets a player hand playback to another device of the same
 * account and take it back, at the exact position.
 */
export {
  clampClock, defaultMaximumProjectionMs, isValidText, LOCAL_CLOCK, MAXIMUM_BYTES, MAXIMUM_INTEGER, NOW_PLAYING_ERROR_ORDER, NowPlayingAnchor,
  NowPlayingCodingError, NowPlayingPresence,
  type NowPlayingAnchorFields, type NowPlayingClockOffset, type NowPlayingCodingErrorCode, type NowPlayingProjection,
} from './anchor.js';
export { NowPlayingSession, type NowPlayingCell, type NowPlayingOpenParams, type NowPlayingOpenWithParams, type NowPlayingStream } from './session.js';
export type {
  NowPlayingAvailability, NowPlayingEvent, NowPlayingHandoffPolicy, NowPlayingMember, NowPlayingOptions, NowPlayingPauseReason, NowPlayingPlayback,
  NowPlayingPositionProvider, NowPlayingPositionSource, NowPlayingRequestOutcome, NowPlayingStart, NowPlayingState, NowPlayingUnavailable,
} from './types.js';
export { attachNowPlayingLifecycle, type LifecycleTarget, type NowPlayingLifecycleOptions, type NowPlayingLifecycleStream } from './browser.js';
