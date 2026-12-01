/**
 * The `reading.books/reading-now` cell for web reading apps (sessions §S13, docs/reading-now-cell.md): an adapter
 * over the core's reading-now machine (`ReadingNowCore` in the wasm module) that lets a reader open a book on another
 * device of the same account at the exact place, and take it back.
 */
export {
  decodeReadingNowAnchor, decodeReadingNowPresence, READING_NOW_ERROR_ORDER, ReadingNowCodingError, readingNowPositionFields, sameReadingNowAnchor,
  sameReadingNowPlace, seedReadingNowAnchor,
  type ReadingNowAnchor, type ReadingNowCodingErrorCode, type ReadingNowPresence, type ReadingNowRecord,
} from './anchor.js';
export {
  MAX_QUEUED_INPUTS, ReadingNowSession, type ReadingNowCoreLike, type ReadingNowHost, type ReadingNowOpenParams, type ReadingNowOpenWithParams, type ReadingNowStream,
} from './session.js';
export type {
  ReadingNowAvailability, ReadingNowEvent, ReadingNowHandoffPolicy, ReadingNowIntent, ReadingNowLeaveResult, ReadingNowMember, ReadingNowOptions, ReadingNowPlace,
  ReadingNowPositionFields, ReadingNowRequestOutcome, ReadingNowStart, ReadingNowState, ReadingNowStepBackReason, ReadingNowUnavailable,
} from './types.js';
export { attachReadingNowLifecycle, type ReadingNowLifecycleOptions, type ReadingNowLifecycleStream, type ReadingNowLifecycleTarget } from './browser.js';
