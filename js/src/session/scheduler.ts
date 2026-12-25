import { engineTime } from './engine.js';

/** What the page is doing, as far as background work is concerned. */
export type LibraryMode =
  | 'foreground'
  /** Hidden, with something the person started still running (audio). */
  | 'backgroundPlaying'
  /** Hidden, with nothing running for the person: nothing periodic runs. */
  | 'backgroundIdle';
/** The engine time (ms) library jobs may use per rolling minute before work nobody waits for is put off. */
export const libraryBudgetMs: Record<LibraryMode, number> = { foreground: 300, backgroundPlaying: 1000, backgroundIdle: 100 };

/** Why a job runs. Nothing runs on a fixed timer: something happened, or the job named a time itself. */
export type JobTrigger =
  /** Something was written on this device. */
  | 'write'
  /** The page is shown or focused again, or a job was started for a person who is looking at it. */
  | 'foreground'
  /** The page is being hidden: the last moment it is sure to run. */
  | 'leaving'
  /** A home said something changed. */
  | 'homeEvent'
  /** Another tab of the app changed the library. */
  | 'otherTab'
  | 'networkChange'
  /** A time the job itself named. */
  | 'time';
/** When a job wants to run again, besides its triggers: a time is dropped while the page is hidden unless `inBackground`. */
export type JobNext = { afterMs: number; inBackground?: boolean } | undefined;
export type JobRun = (trigger: JobTrigger) => Promise<JobNext> | JobNext;

const waitedOn = (trigger: JobTrigger): boolean => trigger === 'write' || trigger === 'foreground' || trigger === 'leaving';
/** The longest delay a timer keeps. */
const LONGEST_MS = 2_147_483_647;
const MINUTE_MS = 60_000;

/** One registered job. */
export class LibraryJob {
  /** @internal */ paused = false;
  /** @internal */ state: 'idle' | 'starting' | 'running' = 'idle';
  /** @internal */ again: JobTrigger | undefined;
  /** @internal */ putOff: JobTrigger | undefined;
  /** @internal */ timer: ReturnType<typeof setTimeout> | undefined;
  /** @internal */ dueMs = 0;
  /** @internal */ timerInBackground = false;
  /** @internal */ done: Promise<void> = Promise.resolve();
  /** @internal */
  constructor(readonly name: string, readonly triggers: ReadonlySet<JobTrigger>, readonly run: JobRun, readonly keepsProcess: boolean) {}
}

/**
 * The one owner of a page's background library work (foundation entry `foundation.scheduler`), the twin of the Swift and
 * Kotlin `LibraryScheduler`. The exchange with the homes, transitions coming due, saving what the next open resumes from
 * and applying the outbox are jobs here. A job never loops or sleeps: it runs for a trigger, or at a time its last run
 * named. A run never overlaps another of the same job: a trigger during a run asks for one more after it.
 *
 * Engine time is counted over a rolling minute. Past the mode's budget a run nobody waits for is put off until the minute
 * has room; a run for a write, a return to the page or its last moment always runs. In the foreground such runs also wait
 * for the browser to be idle (`requestIdleCallback`), where it has that. While the page is hidden there is no timer but
 * one a job asked to keep.
 */
export class LibraryScheduler {
  private current: LibraryMode = 'foreground';
  private readonly jobs = new Set<LibraryJob>();
  private spent: { at: number; ms: number }[] = [];
  private recheck: ReturnType<typeof setTimeout> | undefined;

  get mode(): LibraryMode { return this.current; }

  /** Registers a job. It is not run now: fire a trigger for that. `keepsProcess`: under Node and Bun its timer keeps the process alive. */
  register(name: string, triggers: readonly JobTrigger[], run: JobRun, options: { paused?: boolean; keepsProcess?: boolean } = {}): LibraryJob {
    const job = new LibraryJob(name, new Set(triggers), run, options.keepsProcess ?? false);
    job.paused = options.paused ?? false;
    this.jobs.add(job);
    return job;
  }
  /** Removes a job; a run in progress finishes. */
  remove(job: LibraryJob): void { this.pause(job); this.jobs.delete(job); }
  /** A paused job ignores triggers and drops its time. */
  pause(job: LibraryJob): void { job.paused = true; job.again = undefined; job.putOff = undefined; this.stopTimer(job); }
  /** Takes triggers again; it does not run the job. */
  resume(job: LibraryJob): void { job.paused = false; }

  /** Fires `trigger` for every job that listens to it. */
  fire(trigger: JobTrigger): void { for (const job of [...this.jobs]) if (job.triggers.has(trigger)) this.start(job, trigger); }
  /** Runs one job, whether or not it listens to `trigger`. */
  run(job: LibraryJob, trigger: JobTrigger): void { this.start(job, trigger); }
  /** Runs `job` once after `delayMs`, unless it is set to run sooner; its triggers still run it before. `as`: what the run counts as, when a person waits for it. */
  wake(job: LibraryJob, delayMs: number, options: { inBackground?: boolean; replace?: boolean; as?: JobTrigger } = {}): void {
    if (job.paused || !this.jobs.has(job) || (this.current !== 'foreground' && !options.inBackground)) return;
    if (job.timer !== undefined && !options.replace && job.dueMs <= performance.now() + delayMs) return;
    this.setTimer(job, delayMs, options.inBackground ?? false, options.as);
  }
  /** Waits until `job` has no run in progress or asked for. */
  async settled(job: LibraryJob): Promise<void> { while (job.state !== 'idle') await job.done; }
  /** The jobs with a time set (for tests and hosts: hidden, there are none but those that asked to be kept). */
  get timers(): string[] { return [...this.jobs].filter(j => j.timer !== undefined).map(j => j.name); }

  /** The page was hidden, shown, or started or stopped playing. A return to the foreground fires `foreground`, going away `leaving`. */
  setMode(mode: LibraryMode): void {
    if (mode === this.current) return;
    const before = this.current;
    this.current = mode;
    if (mode === 'foreground') { this.fire('foreground'); return; }
    for (const job of this.jobs) if (job.timer !== undefined && !job.timerInBackground) this.stopTimer(job);
    if (before === 'foreground') this.fire('leaving');
  }
  /** Removes every job and timer. */
  stop(): void { for (const job of [...this.jobs]) this.remove(job); clearTimeout(this.recheck); this.recheck = undefined; }

  private stopTimer(job: LibraryJob): void { clearTimeout(job.timer); job.timer = undefined; }
  private setTimer(job: LibraryJob, delayMs: number, inBackground: boolean, fires: JobTrigger = 'time'): void {
    this.stopTimer(job);
    const delay = Math.min(Math.max(0, delayMs), LONGEST_MS);
    job.dueMs = performance.now() + delay;
    job.timerInBackground = inBackground;
    job.timer = setTimeout(() => {
      job.timer = undefined;
      if (delayMs > LONGEST_MS) this.setTimer(job, delayMs - LONGEST_MS, inBackground, fires); else this.start(job, fires);
    }, delay);
    if (!job.keepsProcess) (job.timer as { unref?: () => void }).unref?.();
  }

  private start(job: LibraryJob, trigger: JobTrigger): void {
    if (job.paused || !this.jobs.has(job)) return;
    // Asked for but not begun: that run answers this trigger too.
    if (job.state === 'starting') return;
    if (job.state === 'running') { if (job.again === undefined || waitedOn(trigger)) job.again = trigger; return; }
    if (!waitedOn(trigger) && this.overBudget) { job.putOff = trigger; this.scheduleRecheck(); return; }
    job.putOff = undefined;
    this.stopTimer(job);
    job.state = 'starting';
    job.done = this.ready(trigger).then(() => this.perform(job, trigger));
  }
  private ready(trigger: JobTrigger): Promise<void> {
    const idle = (globalThis as { requestIdleCallback?: (body: () => void, options: { timeout: number }) => number }).requestIdleCallback;
    if (waitedOn(trigger) || this.current !== 'foreground' || !idle) return Promise.resolve();
    return new Promise(resolve => { idle(() => resolve(), { timeout: 2000 }); });
  }
  private async perform(job: LibraryJob, trigger: JobTrigger): Promise<void> {
    let next: JobNext;
    if (!job.paused) {
      job.state = 'running';
      const before = engineTime.ms;
      try { next = await job.run(trigger); } catch { /* a job reports its own failures */ }
      this.spent.push({ at: performance.now(), ms: engineTime.ms - before });
    }
    job.state = 'idle';
    const again = job.again;
    job.again = undefined;
    if (again !== undefined) { this.start(job, again); return; }
    if (next && !job.paused && this.jobs.has(job) && job.timer === undefined && (this.current === 'foreground' || next.inBackground)) this.setTimer(job, next.afterMs, next.inBackground ?? false);
  }

  private get overBudget(): boolean {
    const cutoff = performance.now() - MINUTE_MS;
    this.spent = this.spent.filter(s => s.at >= cutoff);
    return this.spent.reduce((sum, s) => sum + s.ms, 0) > libraryBudgetMs[this.current];
  }
  /** Runs put off start once the oldest counted run leaves the minute. */
  private scheduleRecheck(): void {
    const oldest = this.spent[0]?.at;
    if (this.recheck !== undefined || oldest === undefined) return;
    this.recheck = setTimeout(() => {
      this.recheck = undefined;
      for (const job of [...this.jobs]) { const trigger = job.putOff; if (trigger !== undefined) { job.putOff = undefined; this.start(job, trigger); } }
    }, Math.max(0, oldest + MINUTE_MS - performance.now()));
    (this.recheck as { unref?: () => void }).unref?.();
  }
}

interface EventTargetLike {
  addEventListener(type: string, listener: (event: Event) => void): void;
  removeEventListener(type: string, listener: (event: Event) => void): void;
}
export interface PageEventsOptions {
  /** Default: this page's document and window. Without a document (Node, Bun, a worker) there is nothing to follow. */
  document?: EventTargetLike & { visibilityState: string };
  window?: EventTargetLike;
  /** Whether something the person started is playing. */
  playing?: () => boolean;
}
/** Follows the page: shown, hidden, focused, back online. Returns `update` (playing changed) and `detach`. */
export function attachPageEvents(scheduler: LibraryScheduler, options: PageEventsOptions = {}): { update(): void; detach(): void } {
  const page = options.document ?? (globalThis as unknown as { document?: PageEventsOptions['document'] }).document;
  if (!page) return { update: () => {}, detach: () => {} };
  const window = options.window ?? (globalThis as unknown as EventTargetLike);
  const update = (): void => scheduler.setMode(page.visibilityState !== 'hidden' ? 'foreground' : options.playing?.() ? 'backgroundPlaying' : 'backgroundIdle');
  const shown = (): void => { update(); if (scheduler.mode === 'foreground') scheduler.fire('foreground'); };
  const online = (): void => scheduler.fire('networkChange');
  const leaving = (): void => scheduler.fire('leaving');
  const added: [EventTargetLike, string, () => void][] = [[page, 'visibilitychange', update], [page, 'resume', shown], [window, 'pageshow', shown], [window, 'focus', shown], [window, 'online', online], [window, 'pagehide', leaving]];
  for (const [target, type, listener] of added) target.addEventListener(type, listener);
  update();
  return { update, detach: () => { for (const [target, type, listener] of added) target.removeEventListener(type, listener); } };
}
