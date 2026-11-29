// Fakes for the now-playing kit's unit tests that need no wasm module: a manual clock, and a scripted cell that records
// every command the kit admits and lets the test play the core's part (its events and its state).
import type { CellEvent, CellState, Claim } from '../src/hosts/cell.js';
import type { CellHostOptions } from '../src/hosts/cell-host.js';
import type { HostClock } from '../src/hosts/clock.js';
import type { StoredClaim } from '../src/hosts/claim-store.js';
import { NowPlayingSession, type NowPlayingCell, type NowPlayingEvent, type NowPlayingOptions } from '../src/listening/index.js';

/** Lets promise callbacks and queued microtasks run. */
export async function settle(rounds = 40): Promise<void> { for (let i = 0; i < rounds; i++) await Promise.resolve(); }

/** A clock the test moves. Timers fire, in due order, only inside `advance`; `throttled` holds them back (a hidden tab). */
export class ManualClock implements HostClock {
  mono = 10_000;
  wall = 1_800_000_000_000;
  throttled = false;
  private timers: { at: number; run: () => void; id: number }[] = [];
  private nextId = 0;
  monoMs(): number { return this.mono; }
  wallMs(): number { return this.wall; }
  setTimer(run: () => void, ms: number): () => void {
    const id = this.nextId++;
    this.timers.push({ at: this.mono + Math.max(0, ms), run, id });
    return () => { this.timers = this.timers.filter(t => t.id !== id); };
  }
  async advance(ms: number): Promise<void> {
    const end = this.mono + ms;
    for (;;) {
      this.timers.sort((a, b) => a.at - b.at || a.id - b.id);
      const t = this.timers[0];
      if (this.throttled || !t || t.at > end) break;
      this.timers.shift();
      this.wall += t.at - this.mono; this.mono = t.at;
      t.run();
      await settle();
    }
    this.wall += end - this.mono; this.mono = end;
    await settle();
  }
  get pending(): number { return this.timers.length; }
}

export interface Command { name: string; to?: string; payload?: Uint8Array; state?: Uint8Array; at: number }

/** A cell whose core the test plays. Commands resolve at once unless `refuse` names them. */
export class ScriptedCell implements NowPlayingCell {
  state: CellState = Object.freeze({ joined: true, isHolder: false, gated: false, seq: 0, entitled: true, canWrite: true });
  readonly commands: Command[] = [];
  refuse = new Map<string, Error>();
  closed = false;
  left = false;
  private readonly hostListeners = new Set<(event: { type: string; reason?: unknown }) => void>();
  private readonly eventListeners = new Set<(event: CellEvent) => void>();
  private readonly stateListeners = new Set<(state: CellState) => void>();
  constructor(private readonly clock: HostClock) {}
  readonly host = { on: (l: (event: { type: string; reason?: unknown }) => void) => { this.hostListeners.add(l); return () => { this.hostListeners.delete(l); }; } };
  events(l: (event: CellEvent) => void): () => void { this.eventListeners.add(l); return () => { this.eventListeners.delete(l); }; }
  subscribe(l: (state: CellState) => void): () => void { this.stateListeners.add(l); return () => { this.stateListeners.delete(l); }; }
  private run(command: Omit<Command, 'at'>): Promise<void> {
    this.commands.push({ ...command, at: this.clock.monoMs() });
    const refused = this.refuse.get(command.name);
    return refused ? Promise.reject(refused) : Promise.resolve();
  }
  take(state?: Uint8Array): Promise<void> { return this.run(state ? { name: 'take', state } : { name: 'take' }); }
  ask(): Promise<void> { return this.run({ name: 'ask' }); }
  pass(to: string, snapshot: Uint8Array): Promise<void> { return this.run({ name: 'pass', to, payload: snapshot }); }
  decline(to: string): Promise<void> { return this.run({ name: 'decline', to }); }
  async publish(payload: Uint8Array): Promise<unknown> { await this.run({ name: 'publish', payload }); return new Uint8Array(16); }
  presence(payload: Uint8Array): Promise<void> { return this.run({ name: 'presence', payload }); }
  ping(to: string): Promise<void> { return this.run({ name: 'ping', to }); }
  async leave(): Promise<void> { await this.run({ name: 'leave' }); this.left = true; this.close(); }
  close(): void { this.closed = true; }

  // The core's part
  set(change: Partial<CellState>): void {
    this.state = Object.freeze({ ...this.state, ...change });
    for (const l of [...this.stateListeners]) l(this.state);
  }
  emit(event: CellEvent): void { for (const l of [...this.eventListeners]) l(event); }
  hostEvent(event: { type: string; reason?: unknown }): void { for (const l of [...this.hostListeners]) l(event); }
  /** This member holds `claim` (its core says so) and the event says how it got there. */
  becomeHolder(claim: Claim, snapshot: Uint8Array, via: 'pass' | 'take' | 'renew'): void {
    this.set({ isHolder: true, holder: claim.holder, claim, state: snapshot });
    this.emit({ event: 'becameHolder', claim, snapshot, via });
  }
  /** Another member holds `claim` now. */
  follow(claim: Claim, state?: Uint8Array): void {
    this.set({ isHolder: false, holder: claim.holder, claim, ...(state ? { state } : {}) });
    this.emit({ event: 'holderChanged', claim });
  }
  named(name: string): Command[] { return this.commands.filter(c => c.name === name); }
  get published(): string[] { return this.named('publish').map(c => new TextDecoder().decode(c.payload)); }
}

/** One device under test: its session, its scripted cell, its events. */
export interface Rig { session: NowPlayingSession; cell: ScriptedCell; clock: ManualClock; events: NowPlayingEvent[]; pauses: NowPlayingEvent[] }

export const ME = 'a'.repeat(64);
export const OTHER = 'b'.repeat(64);
export const FAST = JSON.stringify({ beatMs: 400, holderTimeoutMs: 1_500, askTimeoutMs: 300, presenceTimeoutMs: 1_500 });

export async function rig(options: Partial<NowPlayingOptions> = {}, extra: { stored?: StoredClaim; joinError?: unknown; streamLive?: boolean; cellState?: Partial<CellState>; clock?: ManualClock; listen?: boolean } = {}): Promise<Rig> {
  const clock = extra.clock ?? new ManualClock();
  const cell = new ScriptedCell(clock);
  if (extra.cellState) cell.set(extra.cellState);
  const store = { load: async () => extra.stored, fence: async () => extra.stored?.fence, save: async () => 'stored' as const };
  const session = await NowPlayingSession.openWith({
    member: ME, clock, streamLive: extra.streamLive ?? true,
    options: { label: 'Kitchen iPad', cellPolicy: FAST, ...options },
    make: () => ({ store } as unknown as CellHostOptions),
    join: async () => { if (extra.joinError !== undefined) throw extra.joinError; return cell; },
  });
  const events: NowPlayingEvent[] = [];
  const pauses: NowPlayingEvent[] = [];
  if (extra.listen !== false) session.on(e => { events.push(e); if (e.type === 'pause') pauses.push(e); });
  await settle();
  return { session, cell, clock, events, pauses };
}

export const claim = (term: number, holder: string, via?: string): Claim => via ? { term, rank: 1, holder, via } : { term, rank: 0, holder };
export const text = (b: Uint8Array | undefined): string => new TextDecoder().decode(b);
