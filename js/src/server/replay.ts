// The reservation state machine in colophon_core::v05::replay (§12.4).
export const RETENTION_MS = 7_260_000;

export interface ReplayKey {
  readonly account: string;
  readonly audience: string;
  readonly actingKey: string;
  readonly purpose: string;
  readonly requestId: string;
}

export interface ReplayReservation {
  readonly key: ReplayKey;
  readonly digest: string;
  readonly at: number;
}

export interface EffectRecord {
  readonly callDigest: string;
  readonly effect: string;
  readonly result: string;
}

export type ReplayRow = ReplayReservation & (
  | { state: 'pending' }
  | { state: 'completed'; result: string; effect?: EffectRecord }
  | { state: 'abandoned' }
);
export type Reservation = 'reserved' | 'replay' | 'conflict';
type StoreResult<T> = T | Promise<T>;

/** Each operation is atomic. In particular reserve must compare and insert in one operation. */
export interface ReplayStore {
  lookup(key: ReplayKey, now: number): StoreResult<ReplayRow | undefined>;
  reserve(row: ReplayReservation): StoreResult<Reservation>;
  complete(key: ReplayKey, result: string, effect?: EffectRecord): StoreResult<void>;
  abandon(key: ReplayKey): StoreResult<void>;
}

export const keyText = (key: ReplayKey): string =>
  JSON.stringify([key.account, key.audience, key.actingKey, key.purpose, key.requestId]);
export const retained = (at: number, now: number): boolean => now - at <= RETENTION_MS;

export class MemoryReplayStore implements ReplayStore {
  protected readonly rows = new Map<string, ReplayRow>();
  private nextPrune = -Infinity;

  lookup(key: ReplayKey, now: number): ReplayRow | undefined {
    const row = this.rows.get(keyText(key));
    return row && retained(row.at, now) ? structuredClone(row) : undefined;
  }

  reserve(reservation: ReplayReservation): Reservation {
    if (!Number.isSafeInteger(reservation.at)) throw new TypeError('A replay timestamp must be an integer in milliseconds');
    this.prune(reservation.at);
    const existing = this.lookup(reservation.key, reservation.at);
    if (existing) return existing.digest === reservation.digest ? 'replay' : 'conflict';
    this.put({ ...structuredClone(reservation), state: 'pending' });
    return 'reserved';
  }

  complete(key: ReplayKey, result: string, effect?: EffectRecord): void {
    const row = this.pending(key);
    if (effect && effect.callDigest !== row.digest) throw new Error('Replay effect digest mismatch');
    this.put({ ...row, state: 'completed', result, ...(effect && { effect: structuredClone(effect) }) });
  }

  abandon(key: ReplayKey): void {
    this.put({ ...this.pending(key), state: 'abandoned' });
  }

  recover(key: ReplayKey, record?: EffectRecord): ReplayRow {
    if (record) this.complete(key, record.result, record);
    else this.abandon(key);
    return structuredClone(this.row(key));
  }

  protected prune(now: number): boolean {
    if (now < this.nextPrune) return false;
    this.nextPrune = now + 60_000;
    const before = this.rows.size;
    for (const [key, row] of this.rows) if (!retained(row.at, now)) this.rows.delete(key);
    return this.rows.size < before;
  }

  protected put(row: ReplayRow): void { this.rows.set(keyText(row.key), row); }

  private pending(key: ReplayKey): ReplayRow {
    const row = this.row(key);
    if (row.state !== 'pending') throw new Error('Replay reservation is already terminal');
    return row;
  }

  private row(key: ReplayKey): ReplayRow {
    const row = this.rows.get(keyText(key));
    if (!row) throw new Error('Missing replay reservation');
    return row;
  }
}
