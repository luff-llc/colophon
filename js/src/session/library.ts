import { LibraryOutbox, type OutboxFate, type OutboxOptions, type OutboxTicket } from './outbox.js';
import type { DeviceSecretStore, PrivateStore } from './private.js';
import { closedReason, reasonFor, type LibraryReason } from './reasons.js';
import { attachPageEvents, LibraryScheduler, type LibraryJob, type PageEventsOptions } from './scheduler.js';
import type { ColophonSession } from './session.js';
import type { DomainCommand } from './types.js';

/** The open library, as an entry point uses it: reads go to `session`, writes through `Library.write`. */
export interface LibraryHandle { readonly session: ColophonSession; readonly libraryId: string }
/** The library can't be opened now. `reason` is absent while this browser waits to be let in, or has no library yet. */
export class LibraryUnavailable extends Error {
  constructor(readonly reason: LibraryReason | undefined, options?: ErrorOptions) { super(reason?.code ?? 'the library is not open here yet', options); this.name = 'LibraryUnavailable'; }
}
export interface LibraryOptions {
  privateStore: PrivateStore;
  deviceSecrets: DeviceSecretStore;
  /** The library this device belongs to, when the app knows it before anything opens. */
  libraryId?: string;
  /** Makes the page's one session, with this scheduler in its configuration. Called once, and again only after it failed. */
  open(scheduler: LibraryScheduler): Promise<ColophonSession>;
  page?: PageEventsOptions;
}
/** A write, with the longest to wait for it to be in the library. */
export interface LibraryWriteOptions extends OutboxOptions { waitAtMostMs?: number }

/**
 * The one library of a page (foundation entry `foundation.one-library`), the twin of the Swift and Kotlin `Library`. Make
 * it once and hand it to everything on the page: screens, a player, a service that answers messages. Each calls
 * `ready()`, which is single flight: callers at once share one open. Nothing else opens or replaces a session.
 *
 * Writes go through `write` into the outbox: they are kept on this device at once, before the library is open, offline,
 * or while another tab is using it. Background work is the scheduler's, which follows the page; say when something plays
 * while the page is hidden (`setPlaying`).
 */
export class Library {
  readonly scheduler = new LibraryScheduler();
  readonly outbox: LibraryOutbox;
  private opening: Promise<ColophonSession> | undefined;
  private open: ColophonSession | undefined;
  private stopFollowing: (() => void)[] = [];
  private readonly page: { update(): void; detach(): void };
  private readonly drainJob: LibraryJob;
  private playing = false;
  private closed = false;
  private static current: Library | undefined;

  /** The page's library: the last one made that is still open. */
  static get shared(): Library | undefined { return Library.current; }

  constructor(private readonly options: LibraryOptions) {
    this.outbox = new LibraryOutbox(options.privateStore, options.deviceSecrets);
    this.page = attachPageEvents(this.scheduler, { ...options.page, playing: () => this.playing || (options.page?.playing?.() ?? false) });
    this.drainJob = this.scheduler.register('outbox', ['foreground', 'networkChange', 'otherTab'], async () => { if (this.open) await this.outbox.drain(this.open); return undefined; });
    this.outbox.onAdded = () => this.scheduler.run(this.drainJob, 'otherTab');
    Library.current = this;
  }

  /** The session, once `ready` (or a write) opened one: for screens that show its state before it can be used. */
  get session(): ColophonSession | undefined { return this.open; }

  /** Opens the page's session and waits until it has looked at what this device holds, whatever it found. */
  async start(): Promise<ColophonSession> {
    if (this.closed) throw new LibraryUnavailable(undefined);
    const opening = this.opening ??= this.openWithOutbox();
    opening.catch(() => { if (this.opening === opening) this.opening = undefined; });
    const session = await opening;
    await session.restore();
    return session;
  }
  private async openWithOutbox(): Promise<ColophonSession> {
    // What is kept is read first, so the first exchange knows which changes it carries.
    const [session] = await Promise.all([this.options.open(this.scheduler), this.outbox.waitingCount().catch(() => { /* the pass says why */ })]);
    this.follow(session);
    return session;
  }
  /** The open library, opening it first if needed. Never asks the person anything; throws `LibraryUnavailable`, saying why. */
  async ready(): Promise<LibraryHandle> {
    let session: ColophonSession;
    try { session = await this.start(); } catch (error) { throw error instanceof LibraryUnavailable ? error : new LibraryUnavailable(reasonFor(error), { cause: error }); }
    if (!session.hasUsableContent || session.libraryId === undefined) throw new LibraryUnavailable(closedReason(session.state));
    return { session, libraryId: session.libraryId };
  }

  /**
   * Takes a change. It is kept on this device before this resolves and goes into the library in order, as soon as the
   * library can take it. With `waitAtMostMs` it also waits that long for the change to be in the library; past it the
   * ticket says `waiting`, and the change is applied later all the same.
   */
  async write(command: DomainCommand, options: LibraryWriteOptions = {}): Promise<OutboxTicket> {
    const ticket = await this.outbox.add(command, { ...options, library: options.library ?? this.open?.libraryId ?? this.options.libraryId });
    if (ticket.fate.kind !== 'waiting') return ticket;
    this.start().then(() => this.scheduler.run(this.drainJob, 'write'), () => { /* it waits; the next open applies it */ });
    if (options.waitAtMostMs === undefined) return ticket;
    const signal = AbortSignal.timeout(options.waitAtMostMs);
    return { id: ticket.id, fate: await this.outbox.settled(ticket.id, { signal }) ?? ticket.fate };
  }
  /** Writes `command` and waits until it is in the library: its fate is `applied`, or why it was not made. */
  async writeAndWait(command: DomainCommand, options: OutboxOptions = {}): Promise<OutboxFate> {
    const ticket = await this.write(command, options);
    return ticket.fate.kind === 'waiting' ? await this.outbox.settled(ticket.id) ?? ticket.fate : ticket.fate;
  }

  /** Something the person started plays, or stopped: hidden, background work keeps to the matching budget. */
  setPlaying(playing: boolean): void { this.playing = playing; this.page.update(); }

  /** Leaves the library on this device: what it holds stays with its homes and other devices; what waited here goes. */
  async leave(): Promise<void> { await (await this.start()).leave(); await this.outbox.removeAll(); }

  /** Ends the page's session and its background work. What waits in the outbox is kept for the next page. */
  close(): void {
    this.closed = true;
    for (const stop of this.stopFollowing.splice(0)) stop();
    this.open?.shutdown();
    this.page.detach(); this.outbox.close(); this.scheduler.stop();
    if (Library.current === this) Library.current = undefined;
  }

  private follow(session: ColophonSession): void {
    if (this.closed) { session.shutdown(); return; }
    this.open = session;
    let usable = false, library: string | undefined;
    const look = (): void => {
      const was = usable, before = library;
      usable = session.hasUsableContent; library = session.libraryId;
      if (usable && (!was || before !== library)) this.scheduler.run(this.drainJob, 'write');
    };
    this.stopFollowing.push(session.subscribe(look), session.observeExchanges(() => {
      const exchange = this.outbox.exchangeStarted(session);
      return why => {
        void this.outbox.exchangeFinished(exchange, why).catch(() => { /* still kept as applied: the next exchange says so again */ })
          // What an exchange brought (a key, a permission) may let the next change in.
          .then(() => { this.scheduler.run(this.drainJob, 'homeEvent'); });
      };
    }));
    look();
  }
}
