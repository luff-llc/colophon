/**
 * One holder at a time for a name: across every tab of the origin where the browser has Web Locks, and across this
 * process everywhere else.
 */
interface LockOptions { mode: 'exclusive'; ifAvailable?: boolean }
interface WebLocks { request<T>(name: string, options: LockOptions, body: (lock: unknown) => Promise<T>): Promise<T> }
const webLocks = (): WebLocks | undefined => (globalThis as { navigator?: { locks?: WebLocks } }).navigator?.locks;

const held = new Map<string, Promise<void>>();
function hold<T>(name: string, body: () => Promise<T>): Promise<T> {
  const previous = held.get(name) ?? Promise.resolve();
  const run = previous.then(body, body);
  const settled = run.then(() => undefined, () => undefined);
  held.set(name, settled);
  void settled.then(() => { if (held.get(name) === settled) held.delete(name); });
  return run;
}

/** Runs `body` once nobody else holds `name`. */
export function withExclusiveLock<T>(name: string, body: () => Promise<T>): Promise<T> {
  return webLocks()?.request(name, { mode: 'exclusive' }, body) ?? hold(name, body);
}

/** Runs `body` if nobody holds `name` now. False: somebody does, and nothing ran. */
export async function tryExclusiveLock(name: string, body: () => Promise<void>): Promise<boolean> {
  const locks = webLocks();
  if (!locks) {
    if (held.has(name)) return false;
    await hold(name, body);
    return true;
  }
  return locks.request(name, { mode: 'exclusive', ifAvailable: true }, async lock => {
    if (lock === null) return false;
    await body();
    return true;
  });
}
