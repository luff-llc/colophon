// The cross-tab player lease with fake Web Locks and a fake channel bus: a newcomer asks, the holding tab pauses and
// lets go before the newcomer holds; a holder that does not answer (frozen) has its lock stolen after ackMs and pauses
// as soon as it runs again; without Web Locks the channel alone does the exchange.
import { describe, expect, test } from 'bun:test';
import { NowPlayingTabLease, type TabChannel, type TabLockManager } from '../src/listening/index.js';

const settle = async (n = 30): Promise<void> => { for (let i = 0; i < n; i++) await Promise.resolve(); };

/** One origin's locks: exclusive, queued, and stealable (the holder's request rejects with AbortError). */
class Locks {
  private holder: { release: () => void; fail: (e: unknown) => void } | undefined;
  private queue: (() => void)[] = [];
  readonly frozen = new Set<string>();
  manager(): TabLockManager {
    return {
      query: async () => ({ held: this.holder ? [{ name: 'lease' }] : [] }),
      request: (_name, options, callback) => new Promise<unknown>((resolve, reject) => {
        const grant = (): void => {
          let released = false;
          const release = (): void => { if (released) return; released = true; this.holder = undefined; resolve(undefined); const next = this.queue.shift(); next?.(); };
          this.holder = { release, fail: e => { released = true; reject(e); } };
          void Promise.resolve(callback({})).then(release, release);
        };
        if (!this.holder) { grant(); return; }
        if (options.steal) {
          const old = this.holder; this.holder = undefined;
          old.fail(Object.assign(new Error('stolen'), { name: 'AbortError' }));
          grant();
          return;
        }
        this.queue.push(grant);
      }),
    };
  }
}
/** A channel bus; a frozen tab's messages wait until it thaws. */
class Bus {
  private readonly tabs = new Map<string, { listeners: ((e: { data: unknown }) => void)[]; frozen: boolean; held: unknown[] }>();
  channel(tab: string): TabChannel {
    const me = { listeners: [] as ((e: { data: unknown }) => void)[], frozen: false, held: [] as unknown[] };
    this.tabs.set(tab, me);
    return {
      postMessage: data => { for (const [name, t] of this.tabs) if (name !== tab) queueMicrotask(() => { if (t.frozen) t.held.push(data); else for (const l of t.listeners) l({ data }); }); },
      addEventListener: (_type, l) => { me.listeners.push(l); },
      close: () => { this.tabs.delete(tab); },
    };
  }
  freeze(tab: string, frozen: boolean): void {
    const t = this.tabs.get(tab); if (!t) return;
    t.frozen = frozen;
    if (!frozen) for (const data of t.held.splice(0)) for (const l of t.listeners) l({ data });
  }
}
/** Timers the test fires. */
class Timers {
  private timers: { run: () => void; ms: number }[] = [];
  readonly set = (run: () => void, ms: number): () => void => { const t = { run, ms }; this.timers.push(t); return () => { this.timers = this.timers.filter(x => x !== t); }; };
  fire(): void { for (const t of this.timers.splice(0)) t.run(); }
}

describe('the cross-tab player lease', () => {
  test('the holding tab pauses and lets go before the newcomer holds', async () => {
    const locks = new Locks(); const bus = new Bus(); const timers = new Timers();
    const one = new NowPlayingTabLease({ name: 'lease', locks: locks.manager(), channel: bus.channel('one'), setTimer: timers.set });
    const two = new NowPlayingTabLease({ name: 'lease', locks: locks.manager(), channel: bus.channel('two'), setTimer: timers.set });
    await one.acquire();
    const order: string[] = [];
    one.onLost(() => order.push(`one paused (two holds: ${two.held})`));
    const taking = two.acquire().then(() => order.push('two holds'));
    await taking;
    expect(order).toEqual(['one paused (two holds: false)', 'two holds']);
    expect([one.held, two.held]).toEqual([false, true]);
  });

  test('a frozen holder does not answer: the newcomer takes after ackMs, and the old tab pauses as soon as it runs again', async () => {
    const locks = new Locks(); const bus = new Bus(); const timers = new Timers();
    const one = new NowPlayingTabLease({ name: 'lease', locks: locks.manager(), channel: bus.channel('one'), setTimer: timers.set });
    const two = new NowPlayingTabLease({ name: 'lease', locks: locks.manager(), channel: bus.channel('two'), setTimer: timers.set });
    await one.acquire();
    let lost = 0;
    one.onLost(() => { lost++; });
    bus.freeze('one', true);
    let holds = false;
    void two.acquire().then(() => { holds = true; });
    await settle();
    expect(holds).toBe(false);
    timers.fire();
    await settle();
    // The steal ends the frozen tab's lock; in a real page its rejection runs when the page runs again.
    expect([holds, one.held, lost]).toEqual([true, false, 1]);
    bus.freeze('one', false);
    await settle();
    expect(lost).toBe(1);
  });

  test('without Web Locks the channel alone hands over; with neither, one tab holds at once', async () => {
    const bus = new Bus(); const timers = new Timers();
    const one = new NowPlayingTabLease({ name: 'lease', locks: null, channel: bus.channel('one'), setTimer: timers.set });
    const two = new NowPlayingTabLease({ name: 'lease', locks: null, channel: bus.channel('two'), setTimer: timers.set });
    void one.acquire(); await settle(); timers.fire(); await settle();
    expect(one.held).toBe(true);
    let paused = false;
    one.onLost(() => { paused = true; });
    await two.acquire();
    expect([paused, one.held, two.held]).toEqual([true, false, true]);
    const alone = new NowPlayingTabLease({ name: 'lease', locks: null, channel: null });
    await alone.acquire();
    expect(alone.held).toBe(true);
  });

  test('a released lease is taken without asking anyone', async () => {
    const locks = new Locks(); const bus = new Bus(); const timers = new Timers();
    const one = new NowPlayingTabLease({ name: 'lease', locks: locks.manager(), channel: bus.channel('one'), setTimer: timers.set });
    const two = new NowPlayingTabLease({ name: 'lease', locks: locks.manager(), channel: bus.channel('two'), setTimer: timers.set });
    await one.acquire();
    one.release();
    await settle();
    await two.acquire();
    expect(two.held).toBe(true);
  });
});
