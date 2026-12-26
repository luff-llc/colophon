/**
 * What a person does with the open library besides using it, for an app that draws its own screens: state and actions,
 * no page. The twin of Swift's `DeviceLibraryFlow` for a browser (or a Bun or Node app) that holds a key of the library.
 * Nothing here decides who may do what: the engine and the homes do. The sentences are `LibraryFlowWords`.
 *
 * One step runs at a time; a second waits for the first. A step that fails leaves everything as it was, with a `notice`.
 */
import { ChangeRefused, HomeTransportError, KeyCustodyError, SessionError } from './errors.js';
import { HomeInboxError } from './home-inbox.js';
import { keyIdOf } from './keys.js';
import { LetIn, type DeviceAsking, type LetInProblem } from './let-in.js';
import { JoinRequestList, noJoinRequests, type JoinRequests } from './join-requests.js';
import { LibraryFlowWords } from './library-words.js';
import type { ColophonSession } from './session.js';
import { MeetingPlace } from './short-code.js';
import { FetchHomeTransport, type HomeTransport } from './transport.js';
import { ConfiguredHome } from './types.js';
import { glue } from './wasm.js';

export interface LibraryFlowOptions {
  /** The app's name, as the person knows it ("Sepia"). */
  appName: string;
  /** What the person calls what this runs on, after "this" (default "browser"). */
  device?: string;
  /**
   * The home whose meeting place takes short codes: the same address as `WebLibraryOptions.meetingHome` and the apps'
   * default home, whichever home keeps this library. Default: the library's first home.
   */
  meetingHome?: string;
  /** Reaches `meetingHome`. Default: the first home's transport, or `FetchHomeTransport` for another home. */
  transport?: HomeTransport;
}

/** Why a step did not finish, when the person can do something about it. */
export type LibraryFlowCause = 'libraryDidNotOpen' | 'changedMeanwhile' | 'homeUnreachable';
/** What a step did, or why it didn't: `LibraryFlowWords.notice` says it. */
export type LibraryFlowNotice =
  | { kind: 'couldNotFinish'; cause?: LibraryFlowCause }
  /** The passkey prompt was closed, or no passkey answered. */
  | { kind: 'passkeyCancelled' }
  /** This device can't change the library's keys, so it lets nobody in. */
  | { kind: 'cannotLetIn' }
  /** This device's own key is still being added: it can't let a device in before `dueMs`. */
  | { kind: 'waitsForKeyChange'; dueMs: number }
  | { kind: 'checkNotCompared'; name: string }
  | { kind: 'checkTooLate'; name: string }
  | { kind: 'checkDiffered'; name: string; asking: DeviceAsking['kind'] }
  | { kind: 'noServiceAllowed'; name: string }
  /** Let in, but not with everything it asked for. */
  | { kind: 'letInWithLess'; name: string; sent: boolean }
  /** Let in; the homes don't have it yet, so the other device keeps waiting. */
  | { kind: 'letInNotSent'; name: string };

export interface LibraryFlowState {
  /** A step is under way. */
  readonly working: boolean;
  readonly notice?: LibraryFlowNotice;
  /** Why the last code read is not a request this device can allow. */
  readonly letInProblem?: LetInProblem;
  /** Who waits at the library's home for an answer (`requests`). */
  readonly joinRequests: JoinRequests;
  /** While a short code was typed: what the device that showed it calls itself. Its request is on its way. */
  readonly awaitingCodeFrom?: string;
}

export class LibraryFlow {
  readonly words: LibraryFlowWords;
  /** Let a Device In. */
  readonly letIn: LetIn;
  /** The devices and apps asking to join, at the library's home. */
  readonly requests: JoinRequestList;
  private current: LibraryFlowState = Object.freeze({ working: false, joinRequests: noJoinRequests });
  private readonly listeners = new Set<(state: LibraryFlowState) => void>();
  private tail: Promise<unknown> = Promise.resolve();
  private steps = 0;
  private ownKeyId: string | undefined;

  /** `session` is the open library, and stays the app's: `close()` ends only what this object began. */
  constructor(readonly session: ColophonSession, private readonly options: LibraryFlowOptions) {
    this.words = new LibraryFlowWords(options.appName, options.device ?? 'browser');
    this.letIn = new LetIn(this);
    this.requests = new JoinRequestList(this);
    void this.ownKey().then(id => { if (id !== undefined) this.set({}); });
  }

  get state(): LibraryFlowState { return this.current; }
  /** Calls `listener` after every change of `state`. Returns the function that stops it. */
  subscribe(listener: (state: LibraryFlowState) => void): () => void { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; }
  dismissNotice(): void { this.set({ notice: undefined }); }
  /** Stops following the home's list and ends a review under way. */
  async close(): Promise<void> { this.requests.stop(); await this.letIn.end(); this.listeners.clear(); }

  /** This device holds a key that changes the library's keys, and it is in force. Only such a device lets others in. */
  get canChangeKeys(): boolean {
    return this.session.state.libraryKeys.some(k => k.id === this.ownKeyId && !k.suspended && !k.provisional && k.roles.includes(glue.ControllerRole.Control));
  }

  /** Where short codes meet, or undefined when the library has no home and none was named. @internal */
  get meetingPlace(): MeetingPlace | undefined {
    const [first] = this.session.worker.configuration.homes ?? [];
    const { meetingHome = first?.endpoint, transport } = this.options;
    if (meetingHome === undefined) return undefined;
    const sameHome = first !== undefined && new URL(first.endpoint).origin === new URL(meetingHome).origin;
    return new MeetingPlace(meetingHome, transport ?? (sameHome ? new ConfiguredHome(first).transport : new FetchHomeTransport()));
  }
  /** @internal */
  get now(): number { return (this.session.worker.configuration.now ?? Date.now)(); }
  /** The ID of the key this session signs the library's changes with. @internal */
  async ownKey(): Promise<string | undefined> {
    const controller = this.session.worker.configuration.ownerController;
    if (this.ownKeyId === undefined && controller) this.ownKeyId = await keyIdOf(controller).catch(() => undefined);
    return this.ownKeyId;
  }
  /** @internal */
  set(change: Partial<LibraryFlowState>): void {
    this.current = Object.freeze({ ...this.current, ...change });
    for (const listener of [...this.listeners]) { try { listener(this.current); } catch { /* a listener's failure is its own */ } }
  }
  /** Runs `body` once the steps before it are done. `undefined` when it failed: `notice` says why. @internal */
  step<T>(body: () => Promise<T>): Promise<T | undefined> {
    this.steps++;
    if (this.steps === 1) this.set({ working: true });
    const run = this.tail.then(async () => {
      this.set({ notice: undefined });
      try { return await body(); } catch (error) { this.set({ notice: noticeFor(error) }); return undefined; }
    }).finally(() => { this.steps--; if (this.steps === 0) this.set({ working: false }); });
    this.tail = run;
    return run;
  }
}

/** The notice for an error of a step. Its own text is never shown. */
function noticeFor(error: unknown): LibraryFlowNotice {
  if (error instanceof KeyCustodyError && (error.outcome === 'cancelled' || error.outcome === 'presenceFailed')) return { kind: 'passkeyCancelled' };
  if (error instanceof HomeTransportError || error instanceof HomeInboxError && (error.status === 429 || error.status >= 500)) return { kind: 'couldNotFinish', cause: 'homeUnreachable' };
  if (error instanceof ChangeRefused) return { kind: 'couldNotFinish', cause: 'changedMeanwhile' };
  if (error instanceof SessionError) {
    if (error.code === 'notReady') return { kind: 'couldNotFinish', cause: 'libraryDidNotOpen' };
    if (error.code === 'destinationChanged' || error.code === 'staleRevision') return { kind: 'couldNotFinish', cause: 'changedMeanwhile' };
  }
  return { kind: 'couldNotFinish' };
}
