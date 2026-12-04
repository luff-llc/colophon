import { accountOf, HomeStreamHost, transportOf, webSocketFactory, type SocketFactory } from '../hosts/index.js';
import { glue, type ColophonSession } from '../session/index.js';
import { CliError } from './args.js';
import { idleIntervalMs, sync, type Configuration } from './state.js';

export interface WatchOptions {
  /** Called after every exchange that finished. Returns whether it brought something new. */
  pass: () => Promise<boolean>;
  /** One line about waiting for the home's call allowance. */
  waiting: (error: CliError) => void;
  /** Ends the watch. */
  signal?: AbortSignal;
  /** Opens the stream's WebSocket (tests reach a home on loopback with it). */
  socket?: SocketFactory;
  /** The first wait of the fallback poll, and the longest wait between exchanges (tests shorten them). */
  pollMs?: number;
  idleMs?: number;
  /** The allowance was used up before the watch began. */
  refused?: CliError;
}

const firstPollMs = 5_000;
/** The longest one wait for the allowance lasts before the home is asked again (the session asks nothing earlier). */
const longestAllowanceWaitMs = 900_000;

/**
 * Exchanges with the home when it has something new, and otherwise leaves it alone. Every signed call costs the member
 * one of the rows a home keeps for about two hours, so an idle watch must not poll.
 *
 * The home's stream says when a record changed: one signed call opens it, and its frames cost nothing. A change frame
 * runs one exchange, unless it is the home's own head, which a home renews every few minutes. The stream's other wakes
 * (a head frame, its safety poll) run none. Without a stream (an older
 * home, no WebSocket, a connection that keeps failing) the watch polls: after `pollMs`, then twice as long each time
 * nothing came, up to `idleMs`. With a stream, `idleMs` is the only timer.
 *
 * A used-up allowance (`429` with `Retry-After`) is waited out, never an error.
 */
export async function watch(session: ColophonSession, config: Configuration, options: WatchOptions): Promise<void> {
  const signal = options.signal;
  const idleMs = options.idleMs ?? idleIntervalMs(config.records.length);
  const pollMs = Math.min(options.pollMs ?? firstPollMs, idleMs);
  let interval = pollMs;
  let dirty = false;
  let lastPass = performance.now();
  /** While the allowance is used up: when the home is asked again. */
  let blockedUntil: number | undefined;
  let announced: number | undefined;
  let wake: (() => void) | undefined;
  let passed: ((ok: boolean) => void)[] = [];
  const poke = (): void => { wake?.(); };

  const block = (error: CliError): void => {
    if (error.retryAt !== announced) { announced = error.retryAt; options.waiting(error); }
    blockedUntil = performance.now() + Math.min(Math.max(1_000, error.retryAt! - Date.now()), longestAllowanceWaitMs);
  };
  if (options.refused) block(options.refused);

  /** Asks the loop for an exchange now; false when none ran (the allowance is used up, or the watch ended). */
  const requestPass = (): Promise<boolean> => {
    if (blockedUntil !== undefined || signal?.aborted) return Promise.resolve(false);
    dirty = true;
    const done = new Promise<boolean>(resolve => { passed.push(resolve); });
    poke();
    return done;
  };

  const stream = openStream(session, config, options.socket, {
    changed: () => { dirty = true; poke(); },
    status: poke,
    requestPass,
  });
  try {
    while (!signal?.aborted) {
      const live = stream?.live === true;
      const due = blockedUntil ?? lastPass + (live ? idleMs : interval);
      const now = performance.now();
      if (now < due && (blockedUntil !== undefined || !dirty)) {
        await new Promise<void>(resolve => {
          const timer = setTimeout(done, due - now);
          function done(): void { clearTimeout(timer); signal?.removeEventListener('abort', done); wake = undefined; resolve(); }
          wake = done;
          signal?.addEventListener('abort', done, { once: true });
        });
        continue;
      }
      dirty = false;
      const waiters = passed; passed = [];
      let ok = false;
      try {
        await sync(session, config.home, 3, signal);
        ok = true;
        blockedUntil = undefined; announced = undefined;
        lastPass = performance.now();
        interval = await options.pass() ? pollMs : Math.min(interval * 2, idleMs);
      } catch (error) {
        if (signal?.aborted) break;
        if (!(error instanceof CliError) || error.retryAt === undefined) throw error;
        block(error);
      } finally {
        for (const resolve of waiters) resolve(ok);
      }
      if (ok) stream?.historyChanged();
    }
  } finally {
    for (const resolve of passed) resolve(false);
    stream?.stop();
  }
}

/** The home's stream, as a hint only: it reports that something changed and asks for the exchanges it needs. */
function openStream(session: ColophonSession, config: Configuration, socket: SocketFactory | undefined,
  on: { changed: () => void; status: () => void; requestPass: () => Promise<boolean> }): HomeStreamHost | undefined {
  try {
    const home = session.homes.find(entry => entry.endpoints.some(url => url.replace(/\/+$/, '') === config.home));
    if (!home) return undefined;
    const account = accountOf(session);
    const transport = transportOf(session, home.id);
    const open = socket ?? webSocketFactory();
    const stream = new HomeStreamHost({
      account: {
        ...account,
        // A ticket call needs a fresh head of the home, which only an exchange brings: one is run when the call fails.
        streamCall: async (id, signal) => {
          try { return await account.streamCall(id, signal); }
          catch (error) {
            if (!await on.requestPass()) throw error;
            return account.streamCall(id, signal);
          }
        },
        // The stream's wakes run no exchange of their own: the loop runs one when a frame said that something changed.
        exchange: async () => {},
      },
      home: home.id,
      ...(transport ? { transport } : {}),
      // The frames are read here only to tell a change from the home's routine; the stream client reads them itself.
      socket: (url, handlers) => open(url, { ...handlers, message: text => { if (tellsOfChange(text)) on.changed(); handlers.message(text); } }),
      // Every connection costs a signed call, and a home decides when a connection drops.
      configure: c => { c.mint_budget = 2; c.max_mints_per_day = 12; c.retry_allowance = 0; },
    });
    const kinds = glue.StreamEventKind;
    stream.on(event => {
      if (event.type === 'status') on.status();
      // A notice, a gap the home could not replay, and the end of this member's access.
      if (event.type === 'event' && [kinds.Notice, kinds.Resync, kinds.Bye, kinds.Blocked].includes(event.event.kind)) on.changed();
    });
    stream.start();
    return stream;
  } catch {
    // No stream client can be made (the engine is not open): the watch polls.
    return undefined;
  }
}

/**
 * Whether a frame of the stream means that an exchange would bring something: a new connection (what was missed while
 * there was none), or a change-log entry that is not a home's head. A renewed head changes nothing a member reads, and
 * every exchange fetches the head anyway.
 */
function tellsOfChange(text: string): boolean {
  let frame: { type?: unknown; entry?: { path?: unknown } | null };
  try { frame = JSON.parse(text) as typeof frame; } catch { return false; }
  if (frame === null || typeof frame !== 'object') return false;
  if (frame.type === 'hello') return true;
  if (frame.type !== 'change') return false;
  const path = frame.entry?.path;
  return typeof path !== 'string' || !path.startsWith('heads/');
}
