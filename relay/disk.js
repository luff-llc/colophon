// The free space of the file system a relay's data directory is on, and what a home does when it
// runs low. I/O only.
//
// A home refuses a write early and clearly when its disk is nearly full, before it has taken the
// slot's lock or committed anything: 507 `{"result":"refused:diskFull"}` with a `Retry-After`.
// Two levels:
//
// - data (records, live values, blob chunks, routes, join requests) is refused once the free space
//   is below the reserve (`limits.diskReserveBytes`, or a tenth of the file system if that is
//   smaller);
// - the account's history (authority uploads, pending objects, forwarded heads) is still taken
//   inside the reserve, which is kept for it and for what the home itself writes (its state, its
//   lease, its own heads and receipts), and refused only below a sixteenth of the reserve: then
//   nothing at all is stored, and the answer says so, so a revocation is sent again (here once
//   space is freed, or to another home of the account), never taken as delivered.
//
// An ENOSPC or EDQUOT anywhere in the write path gets the same answer (relay.js), after the home
// has made sure the state in memory and on disk agree (home.js, `storeUncertain`; relay.js,
// `Slot.owed`). The reading is cached for a few seconds, an ENOSPC marks the disk full at once,
// and the home recovers by itself once space is freed: the next reading admits writes again.
import { promises as fsp } from 'node:fs';

/** The default reserve: data writes stop while less than this is free. */
export const DISK_RESERVE_BYTES = 512 * 1024 * 1024;
/** How long a reading is used before the file system is asked again. */
export const DISK_CACHE_MS = 5000;
/** The `Retry-After` (seconds) of a refusal for a full disk. */
export const DISK_RETRY_AFTER_S = 60;
/** Free inodes below which the disk is full as well (a file system can run out of either). */
const LOW_INODES = 1024;

export const DISK_FULL = 'refused:diskFull';

/** Whether an error is the file system saying it has no room (space, inodes, or a quota). */
export function isDiskFull(error) {
  return error?.code === 'ENOSPC' || error?.code === 'EDQUOT';
}

export class DiskSpace {
  /** `dir`: the data directory. `reserveBytes`: 0 turns the checks off (an ENOSPC still answers
   * 507). `statfs` and `now` are for tests. `log` gets one line when the disk becomes low, full,
   * or has room again. */
  constructor(dir, { reserveBytes = DISK_RESERVE_BYTES, cacheMs = DISK_CACHE_MS, statfs = (d) => fsp.statfs(d), now = Date.now, log = (line) => console.error(line) } = {}) {
    if (!Number.isSafeInteger(reserveBytes) || reserveBytes < 0) throw new Error('limits.diskReserveBytes must be a whole number of bytes (0: no check)');
    Object.assign(this, { dir, reserveBytes, cacheMs, statfs, now, log });
    this.reading = null; // { at, freeBytes, totalBytes, freeInodes }
    this.asking = null;
    this.fullAt = null; // the time an ENOSPC was seen, until a reading after it
    this.level = 'ok';
    this.refused = { data: 0, history: 0, enospc: 0 };
  }

  /** The reserve in bytes for the file system as last read: the setting, or a tenth of it. */
  reserve() {
    const total = this.reading?.totalBytes ?? 0;
    return total > 0 ? Math.min(this.reserveBytes, Math.floor(total / 10)) : this.reserveBytes;
  }

  /** A fresh enough reading (asked at most once at a time). A failed reading is logged and
   * admits writes: the write path's own ENOSPC answer still holds. */
  async read() {
    const at = this.now();
    if (this.reading && at - this.reading.at < this.cacheMs && at >= this.reading.at) return this.reading;
    this.asking ??= (async () => {
      try {
        const s = await this.statfs(this.dir);
        const block = Number(s.bsize) || 4096;
        this.reading = { at: this.now(), freeBytes: Number(s.bavail) * block, totalBytes: Number(s.blocks) * block,
          freeInodes: Number(s.files) > 0 ? Number(s.ffree) : null };
        this.fullAt = null;
      } catch (error) {
        if (this.level !== 'unknown') this.log(`disk: the free space of ${this.dir} cannot be read: ${error.message}`);
        this.reading = { at: this.now(), freeBytes: null, totalBytes: null, freeInodes: null, error: error.message };
      } finally { this.asking = null; }
      this.judge();
      return this.reading;
    })();
    return this.asking;
  }

  /** Which level the last reading is at: `ok`, `low` (data refused), `full` (everything refused),
   * or `unknown` (the reading failed); logged when it changes. */
  judge() {
    const r = this.reading;
    let level;
    if (this.fullAt !== null) level = 'full';
    else if (!r || r.freeBytes === null) level = 'unknown';
    else if (this.reserveBytes === 0) level = 'ok';
    else if (r.freeBytes < this.reserve() / 16 || (r.freeInodes !== null && r.freeInodes < LOW_INODES)) level = 'full';
    else if (r.freeBytes < this.reserve()) level = 'low';
    else level = 'ok';
    if (level !== this.level) {
      const free = r?.freeBytes ?? null;
      const said = {
        ok: `disk: room again (${mib(free)} free); writes are taken`,
        low: `disk: low, ${mib(free)} free, under the reserve of ${mib(this.reserve())}: data writes are refused (507 ${DISK_FULL}); the account's history is still taken. Free space or grow the volume`,
        full: `disk: full${this.fullAt !== null ? ' (the file system refused a write: no space or quota left)' : `, ${mib(free)} free`}: every write is refused (507 ${DISK_FULL}), the account's history too. Free space or grow the volume now`,
        unknown: null,
      }[level];
      if (said) this.log(said);
      this.level = level;
    }
    return level;
  }

  /** The file system said ENOSPC or EDQUOT: full until the next reading. */
  sawFull() {
    this.refused.enospc += 1;
    // Kept as the reading for `cacheMs`: requests meanwhile are refused at once, without asking
    // the file system each time. The next reading after it decides again.
    this.fullAt = this.now();
    this.reading = { ...(this.reading ?? { freeBytes: null, totalBytes: null, freeInodes: null }), at: this.fullAt };
    this.judge();
  }

  /** Refuse a write of `kind` (`data` or `history`) when the disk is too low for it. */
  async refuse(kind, HttpError) {
    if (this.reserveBytes === 0 && this.fullAt === null) return;
    await this.read();
    const level = this.level;
    if (level === 'full' || (kind === 'data' && level === 'low')) {
      this.refused[kind] += 1;
      throw diskFullError(HttpError, kind === 'history' || level === 'full' ? 'all' : 'data');
    }
  }

  /** For `GET /metrics`. */
  stats() {
    const r = this.reading;
    return { level: this.level, freeBytes: r?.freeBytes ?? null, totalBytes: r?.totalBytes ?? null, freeInodes: r?.freeInodes ?? null,
      reserveBytes: this.reserveBytes === 0 ? 0 : this.reserve(), refusedData: this.refused.data, refusedHistory: this.refused.history, noSpace: this.refused.enospc };
  }

  /** For `GET /healthz`: a warning, not a failure (a restart frees no space). */
  warning() {
    return this.level === 'low' || this.level === 'full' ? `disk ${this.level}` : null;
  }
}

/** The answer to a write the disk has no room for. `how`: `all` (refused before anything was
 * stored, even the account's history), `data` (refused before anything was stored, the history
 * still taken), or `failed` (the file system ran out of room part way: the home kept its state
 * and files in agreement, but the write may or may not have taken effect, so read before
 * writing again). */
export function diskFullError(HttpError, how = 'failed') {
  const message = {
    all: "The home's disk is full: nothing was stored, not even the account's history (a revocation included). Send it again later, or to another home of the account",
    data: "The home's disk is nearly full: data writes are refused until space is freed. Nothing was stored; the account's history is still taken",
    failed: "The home's disk is full: this request did not finish and is not acknowledged. The home is consistent; read what is there before writing again, later",
  }[how];
  return new HttpError(507, message, { 'retry-after': String(DISK_RETRY_AFTER_S) }, { result: DISK_FULL, error: message });
}

function mib(bytes) { return bytes === null || bytes === undefined ? 'unknown' : `${Math.floor(bytes / (1024 * 1024))} MiB`; }
