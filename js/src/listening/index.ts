/**
 * The `listening.podcasts/now-playing` cell for web players (sessions §S12, docs/now-playing.md §10): an adapter over
 * the core's now-playing machine (`NowPlayingCore` in the wasm module, docs/now-playing-core.md) that lets a player
 * hand playback to another device of the same account and take it back, at the exact position.
 */
export {
  decodeNowPlayingAnchor, decodeNowPlayingPresence, defaultMaximumProjectionMs, LOCAL_CLOCK, NOW_PLAYING_ERROR_ORDER, NowPlayingCodingError,
  nowPlayingProjection, sameAnchor,
  type NowPlayingAnchor, type NowPlayingClockOffset, type NowPlayingCodingErrorCode, type NowPlayingPresence, type NowPlayingProjection,
} from './anchor.js';
export {
  NowPlayingSession, type NowPlayingCoreLike, type NowPlayingHost, type NowPlayingOpenParams, type NowPlayingOpenWithParams, type NowPlayingStream,
} from './session.js';
export type {
  NowPlayingAvailability, NowPlayingEvent, NowPlayingHandoffPolicy, NowPlayingLeaveResult, NowPlayingMember, NowPlayingOptions, NowPlayingPauseReason, NowPlayingPlayback,
  NowPlayingPositionProvider, NowPlayingPositionSource, NowPlayingRequestOutcome, NowPlayingStart, NowPlayingState, NowPlayingUnavailable,
} from './types.js';
export {
  attachNowPlayingLifecycle, NowPlayingTabLease, type LifecycleTarget, type NowPlayingLifecycleOptions, type NowPlayingLifecycleStream, type NowPlayingTabLeaseOptions,
  type TabChannel, type TabLockManager,
} from './browser.js';
