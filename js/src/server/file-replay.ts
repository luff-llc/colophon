import * as fs from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { MemoryReplayStore, keyText, retained, type EffectRecord, type ReplayKey, type ReplayReservation, type ReplayRow, type Reservation } from './replay.js';

export interface FileReplayOptions {
  now?: () => number;
  /** Look up a committed effect from the application's durable records during open. */
  effectRecord?: (reservation: ReplayReservation) => EffectRecord | undefined;
}

const openPaths = new Set<string>();
const encoder = new TextEncoder();

/** Single process and one open instance per file. The parent directory must already exist. */
export class FileReplayStore extends MemoryReplayStore {
  private closed = false;
  private loading = true;
  private lines = 0;
  private pruned = false;

  private constructor(readonly path: string) { super(); }

  static open(path: string, options: FileReplayOptions = {}): FileReplayStore {
    const file = join(fs.realpathSync(dirname(path)), basename(path));
    if (openPaths.has(file)) throw new Error('This replay log is already open');
    openPaths.add(file);
    const store = new FileReplayStore(file);
    try {
      const now = (options.now ?? Date.now)();
      if (!Number.isSafeInteger(now)) throw new TypeError('The replay clock must return integer milliseconds');
      store.load();
      store.prune(now);
      for (const row of store.rows.values()) {
        if (row.state === 'pending') store.recover(row.key, options.effectRecord?.(structuredClone(row)));
      }
      store.compact();
      store.loading = false;
      return store;
    } catch (error) {
      store.close();
      throw error;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    openPaths.delete(this.path);
  }

  override lookup(key: ReplayKey, now: number): ReplayRow | undefined {
    this.assertOpen();
    return super.lookup(key, now);
  }

  override reserve(row: ReplayReservation): Reservation {
    this.assertOpen();
    return super.reserve(row);
  }

  protected override prune(now: number): boolean {
    const pruned = super.prune(now);
    this.pruned ||= pruned;
    return pruned;
  }

  protected override put(row: ReplayRow): void {
    this.assertOpen();
    if (!this.loading) {
      try {
        if (this.pruned || this.lines > 2 * this.rows.size + 1024) this.compact();
        writeSynced(this.path, 'a', JSON.stringify(row) + '\n');
        this.lines++;
      } catch (error) {
        // A write or fsync may have taken effect. Reopen and recover before serving again.
        this.close();
        throw error;
      }
    }
    super.put(row);
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('The replay log is closed');
  }

  private load(): void {
    let bytes: Uint8Array;
    try {
      if (!fs.lstatSync(this.path).isFile()) throw new Error('The replay log must be a regular file');
      bytes = fs.readFileSync(this.path);
    } catch (error) {
      if ((error as { code?: string }).code === 'ENOENT') return;
      throw error;
    }
    // An interrupted append can leave an unterminated last line. A bad complete row prevents recovery.
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, bytes.lastIndexOf(10) + 1));
    for (const line of text.split('\n').slice(0, -1)) {
      const row: unknown = JSON.parse(line);
      if (!isReplayRow(row)) throw new Error('Invalid replay log row');
      const existing = this.rows.get(keyText(row.key));
      if (existing && !(row.state === 'pending' && !retained(existing.at, row.at))
        && !(existing.state === 'pending' && row.state !== 'pending' && existing.at === row.at && existing.digest === row.digest)) {
        throw new Error('Invalid replay log transition');
      }
      super.put(row);
    }
  }

  private compact(): void {
    const temporary = this.path + '.compact';
    fs.rmSync(temporary, { force: true });
    try {
      writeSynced(temporary, 'wx', Array.from(this.rows.values(), row => JSON.stringify(row) + '\n').join(''));
      fs.renameSync(temporary, this.path);
      const dir = fs.openSync(dirname(this.path), 'r');
      try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
      this.lines = this.rows.size;
      this.pruned = false;
    } finally {
      fs.rmSync(temporary, { force: true });
    }
  }
}

function writeSynced(path: string, flags: 'a' | 'wx', text: string): void {
  const fd = fs.openSync(path, flags, 0o600);
  try {
    const bytes = encoder.encode(text);
    let at = 0;
    while (at < bytes.length) {
      const written = fs.writeSync(fd, bytes, at, bytes.length - at);
      if (written <= 0) throw new Error('The replay log write made no progress');
      at += written;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function isReplayRow(value: unknown): value is ReplayRow {
  if (typeof value !== 'object' || value === null) return false;
  const row = value as Partial<ReplayRow>;
  const key = row.key;
  if (!key || ![key.account, key.audience, key.actingKey, key.purpose, key.requestId].every(v => typeof v === 'string')
    || typeof row.digest !== 'string' || !Number.isSafeInteger(row.at)) return false;
  if (row.state === 'pending' || row.state === 'abandoned') return true;
  return row.state === 'completed' && typeof row.result === 'string'
    && (row.effect === undefined || (row.effect !== null && row.effect.callDigest === row.digest
      && typeof row.effect.effect === 'string' && typeof row.effect.result === 'string'));
}
