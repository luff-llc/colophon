/**
 * What a person does with the open library besides using it, for an app that draws its own screens: state and actions,
 * no page. The twin of Swift's `DeviceLibraryFlow` for a browser (or a Bun or Node app) that holds a key of the library.
 * Nothing here decides who may do what: the engine and the homes do. The sentences are `LibraryFlowWords`.
 *
 * One step runs at a time; a second waits for the first. A step that fails leaves everything as it was, with a `notice`.
 */
import { ChangeRefused, HomeNeedsUpdateError, HomeTransportError, KeyCustodyError, LeavesBehindError, SessionError, type LeftBehind } from './errors.js';
import { HomeInboxError } from './home-inbox.js';
import { keyIdOf, type AsyncKeyProvider } from './keys.js';
import { LetIn, type DeviceAsking, type LetInProblem } from './let-in.js';
import { JoinRequestList, noJoinRequests, type JoinRequests } from './join-requests.js';
import { LibraryKeys, webPasskey, type LibraryKey } from './library-keys.js';
import { LibraryAccess } from './library-access.js';
import { LibraryDevices } from './library-devices.js';
import { LibraryPasskeys, registerWebPasskey } from './library-passkeys.js';
import { SuggestionList } from './library-suggestions.js';
import { LibraryFlowWords } from './library-words.js';
import type { PasskeyRegistration } from './passkey.js';
import type { CameSecond, KeyDescriptor } from './records.js';
import type { ColophonSession } from './session.js';
import { MeetingPlace } from './short-code.js';
import { librarySyncStatus, type LibrarySyncStatus } from './sync-status.js';
import { FetchHomeTransport, type HomeTransport } from './transport.js';
import { ConfiguredHome, type LeavingBehind } from './types.js';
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
  /** The site this app's passkeys are for (`rpId`): a WebAuthn key of another site is listed as a security key. */
  relyingParty?: string;
  /** Asks the person for one of the library's passkeys or security keys. Default: `PasskeyProvider`, this page's own prompt. */
  passkey?: (key: KeyDescriptor) => AsyncKeyProvider;
  /** Makes a passkey (`flow.passkeys.add`). Default: `PasskeyProvider.register`, this page's own prompt. */
  registerPasskey?: (registration: PasskeyRegistration) => Promise<AsyncKeyProvider>;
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
  /** This home (its name) can't read the change until it is updated: no choice of the person's passes that. */
  | { kind: 'homeNeedsUpdate'; home: string }
  /** Its own change isn't at the homes yet. */
  | { kind: 'notSyncing' }
  /** This device can't change the library's keys. */
  | { kind: 'cannotChangeKeys' }
  /** Only a device that can change the library's keys adds a passkey. */
  | { kind: 'ownerAddsPasskeys' }
  /** Nothing keeps the library outside this device, so a passkey could open it nowhere else. */
  | { kind: 'needsHomeFirst' }
  /** The passkey the person chose changes the library from here now. */
  | { kind: 'passkeyInUse' }
  /** The browser couldn't make a passkey that opens a library. */
  | { kind: 'passkeyNotMade' }
  /** A new passkey waits the library's delay. `dueMs`: absent while no home has recorded the change. */
  | { kind: 'keyWaiting'; name: string; dueMs?: number }
  /** The change that adds the passkey is due, but this browser didn't keep it as its own: read it whole and finish it (`keys.finish`), then finish adding. */
  | { kind: 'keyChangeUnread'; name: string }
  /** No other key could change the library. */
  | { kind: 'lastKey' }
  /** The device is out, but its key couldn't be removed with it. `wasChosen`: the key it may have held, which the person chose to remove too. */
  | { kind: 'deviceKeyStays'; key: LibraryKey; wasChosen?: true }
  /** The device is out. The key called `name` in Keys stays, because it can't be told whether this device held it. */
  | { kind: 'deviceMayHoldKey'; name?: string; /** An app or agent, not a device. */ isApp?: true }
  /** The library's rules make this change wait, `delayMs` from when it is proposed. */
  | { kind: 'changeNeedsProposal'; delayMs: number }
  /** More access waits the library's delay. `dueMs`: absent while no home has recorded the change. */
  | { kind: 'accessWaiting'; name: string; dueMs?: number }
  /** It may use a part of the library only in certain ways, and giving more would drop that limit. */
  | { kind: 'accessHasLimits'; name: string }
  /** The library has no operations there that an agent may be given, or the agent has a limit of its own there. */
  | { kind: 'notForAgents'; name: string; part: string }
  /** The library's rules end this access at `untilMs` at the latest. */
  | { kind: 'accessLimited'; name: string; untilMs: number }
  | { kind: 'keyRemovalWaiting'; key: LibraryKey; dueMs: number }
  /** Its removal is due, as part of a change that does more: read it whole and finish it (`keys.finish`). */
  | { kind: 'keyRemovedWithMore'; key: LibraryKey }
  /** `dueMs`: absent while no home has recorded the change. */
  | { kind: 'changeWaiting'; dueMs?: number }
  /**
   * Changes made here did not happen, or things written here wait since (`notices.cameSecond`). Shown by itself, until the person
   * dismisses it or has answered. `names`: what the person calls who is in still.
   */
  | { kind: 'changesLost'; second: CameSecond; names: Readonly<Record<string, string>> }
  | { kind: 'changeNoLongerWaits' | 'changeReadsDifferently' | 'waitingChanged' | 'changeNotFinishedHere' }
  /** Finished now, it would take back what someone wrote, or put out someone let in since. */
  | { kind: 'changeStaysWaiting' }
  /** The answer to a suggestion is saved here; whether it stands isn't known yet. */
  | { kind: 'suggestionUnconfirmed' }
  /** Another device answered first, the other way. */
  | { kind: 'suggestionChanged'; accepted: boolean }
  | { kind: 'appChoiceSplit'; detailsAccepted: boolean }
  | { kind: 'checkNotCompared'; name: string }
  | { kind: 'checkTooLate'; name: string }
  /** `homeNotTold`: the library's home couldn't be told, so the request may still wait there. */
  | { kind: 'checkDiffered'; name: string; asking: DeviceAsking['kind']; homeNotTold?: true }
  /** Turned down here, but the library's home couldn't be told. */
  | { kind: 'declineNotTold'; name: string }
  /** Nothing was declined: the home holds no request of that device or app any more. */
  | { kind: 'requestNoLongerWaits'; name: string }
  /** Nothing was declined: it asked anew since the person read its request. */
  | { kind: 'requestChanged'; name: string }
  | { kind: 'noServiceAllowed'; name: string }
  /** Let in, but not with everything it asked for. */
  | { kind: 'letInWithLess'; name: string; sent: boolean }
  /** Let in; the homes don't have it yet, so the other device keeps waiting. */
  | { kind: 'letInNotSent'; name: string };

export interface LibraryFlowState {
  /** A step is under way. */
  readonly working: boolean;
  readonly notice?: LibraryFlowNotice;
  /**
   * A change that waits for the person: these couldn't follow the library after it, or wouldn't show it. Nothing of it was
   * signed. Show `LibraryFlowWords.leavingBehind`, then `continueLeavingBehind` or `keepEveryone`.
   */
  readonly leavingBehind?: readonly LeftBehind[];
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
  /** The devices in the library, and removing one. */
  readonly devices: LibraryDevices;
  /** The apps and agents in the library, and what any member may do. */
  readonly access: LibraryAccess;
  /** The library's keys, and the changes that wait. */
  readonly keys: LibraryKeys;
  /** Adding a passkey from this browser, finishing one that had to wait, and changing the library with one it has. */
  readonly passkeys: LibraryPasskeys;
  /** What apps and agents suggested, for the person to answer. */
  readonly suggestions: SuggestionList;
  private readonly unfollow: () => void;
  private current: LibraryFlowState = Object.freeze({ working: false, joinRequests: noJoinRequests });
  private readonly listeners = new Set<(state: LibraryFlowState) => void>();
  private tail: Promise<unknown> = Promise.resolve();
  private steps = 0;
  private ownKeyId: string | undefined;
  /** The change `state.leavingBehind` asks about, to run again when the person goes ahead. */
  private held: { readonly context: string; readonly change: () => Promise<unknown> } | undefined;
  private agreed: LeavingBehind = {};
  /** What `changesLost` said when the person dismissed it. */
  private lostSeen: string | undefined;

  /** `session` is the open library, and stays the app's: `close()` ends only what this object began. */
  constructor(readonly session: ColophonSession, private readonly options: LibraryFlowOptions) {
    this.words = new LibraryFlowWords(options.appName, options.device ?? 'browser');
    this.letIn = new LetIn(this);
    this.requests = new JoinRequestList(this);
    this.keys = new LibraryKeys(this);
    this.devices = new LibraryDevices(this);
    this.access = new LibraryAccess(this);
    this.passkeys = new LibraryPasskeys(this);
    this.suggestions = new SuggestionList(this);
    // One subscription is enough for a screen: this object also says when the library changed.
    this.unfollow = session.subscribe(() => { this.tellOfLost(); this.set({}); void this.keys.refreshDates(); void this.devices.refresh(); void this.passkeys.settle().catch(() => { /* tried again at the next change */ }); });
    // The first step waits for this: until the own key is read, this device seems to hold none.
    this.tail = this.ownKey().then(() => this.passkeys.load()).catch(() => { /* tried again at the next change */ });
    void this.tail.then(() => { this.tellOfLost(); this.set({}); return Promise.all([this.keys.refreshDates(), this.devices.refresh()]); });
  }

  get state(): LibraryFlowState { return this.current; }
  /** Calls `listener` after every change of `state` or of the library (`session.state`). Returns the function that stops it. */
  subscribe(listener: (state: LibraryFlowState) => void): () => void { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; }
  dismissNotice(): void {
    if (this.current.notice?.kind === 'changesLost') this.lostSeen = lostOf(this.current.notice.second);
    this.set({ notice: undefined });
    this.tellOfLost();
  }
  /** Changes made here that did not happen are told without being asked for, once nothing else is being said. */
  private tellOfLost(): void {
    const { notice, working } = this.current, second = this.session.notices.cameSecond;
    if (working || (notice !== undefined && notice.kind !== 'changesLost')) return;
    if (!second || lostOf(second) === this.lostSeen) { if (notice) this.set({ notice: undefined }); return; }
    if (notice && lostOf(notice.second) === lostOf(second)) return;
    const members = this.session.members.filter(m => second.stillIn.includes(m.id));
    this.set({ notice: { kind: 'changesLost', second, names: Object.fromEntries(members.map(m => [m.id, m.label])) } });
  }
  /** The person was shown `state.leavingBehind` and goes ahead: the same change runs again. It asks again when someone else turned up. */
  async continueLeavingBehind(): Promise<void> {
    const { held, current: { leavingBehind: leaveBehind } } = this;
    this.keepEveryone();
    if (!held || !leaveBehind) return;
    await this.step(async () => {
      if (this.session.context !== held.context) throw new SessionError('destinationChanged');
      this.agreed = { leaveBehind };
      try { await held.change(); } finally { this.agreed = {}; }
    }, held.change);
  }
  /** The person keeps everyone: the change is dropped. */
  keepEveryone(): void { this.held = undefined; this.set({ leavingBehind: undefined }); }
  /** Who the person agreed to leave behind for the change under way: every change of the library is signed with it. @internal */
  get leaving(): LeavingBehind { return this.agreed; }
  /** Asks the person about `who`; `change` runs again when they go ahead. @internal */
  ask(who: readonly LeftBehind[], change: () => Promise<unknown>): void {
    this.held = { context: this.session.context, change };
    this.set({ leavingBehind: who });
  }

  /** Stops following the home's list and ends a review under way. */
  async close(): Promise<void> { this.unfollow(); this.requests.stop(); await this.letIn.end(); this.listeners.clear(); }

  /** This device holds a key that changes the library's keys, and it is in force. Only such a device lets others in. */
  get canChangeKeys(): boolean {
    return this.session.state.libraryKeys.some(k => k.id === this.ownKeyId && !k.suspended && !k.provisional && k.roles.includes(glue.ControllerRole.Control));
  }

  /** What the last exchange with the homes came to, and when one last worked. `words.syncLine` and `words.rowStatus` say it. */
  get syncStatus(): LibrarySyncStatus { return librarySyncStatus(this.session.state, this.session.homesConfigured); }
  /** The host that keeps the library, for `words.rowStatus`. Undefined while no home does. */
  get homeName(): string | undefined {
    const [first] = this.session.worker.configuration.homes ?? [];
    return first && new URL(first.endpoint).host;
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
  /** `ownKey`, once it was read. @internal */
  get ownKeyNow(): string | undefined { return this.ownKeyId; }
  /** @internal */
  get relyingParty(): string | undefined { return this.options.relyingParty; }
  /** @internal */
  passkey(key: KeyDescriptor): AsyncKeyProvider { return (this.options.passkey ?? webPasskey)(key); }
  /** @internal */
  registerPasskey(registration: PasskeyRegistration): Promise<AsyncKeyProvider> { return (this.options.registerPasskey ?? registerWebPasskey)(registration); }
  /** The ID of the key this session signs the library's changes with. @internal */
  async ownKey(): Promise<string | undefined> {
    const controller = this.session.worker.ownerController;
    if (this.ownKeyId === undefined && controller) this.ownKeyId = await keyIdOf(controller).catch(() => undefined);
    return this.ownKeyId;
  }
  /** Another key signs from now on, or the session's own again. @internal */
  async signWith(key: AsyncKeyProvider | undefined): Promise<void> {
    const { worker } = this.session, signer = key ?? worker.configuration.ownerController;
    const id = signer && await keyIdOf(signer).catch(() => undefined);
    worker.useLibraryOwner(key);
    this.ownKeyId = id;
  }
  /** @internal */
  set(change: Partial<LibraryFlowState>): void {
    this.current = Object.freeze({ ...this.current, ...change });
    for (const listener of [...this.listeners]) { try { listener(this.current); } catch { /* a listener's failure is its own */ } }
  }
  /** Puts a device, app or agent out and tells the homes. False when the library's rules make that wait: nothing is signed then. @internal */
  async putOut(member: string): Promise<boolean> {
    const { session } = this;
    if (session.homesConfigured && !await session.syncNow()) { this.set({ notice: { kind: 'couldNotFinish', cause: 'homeUnreachable' } }); return false; }
    if ((JSON.parse(session.worker.previewAct('device.remove', { key: member })) as { held?: unknown }).held !== false) {
      this.set({ notice: { kind: 'changeNeedsProposal', delayMs: await session.worker.lawDelayMs() } });
      return false;
    }
    await session.revoke(member, this.leaving);
    await this.send();
    return true;
  }
  /** What was just signed goes to the homes; a notice says when it didn't. @internal */
  async send(): Promise<void> {
    if (this.session.homesConfigured && !await this.session.syncNow()) this.set({ notice: { kind: 'notSyncing' } });
  }
  /** @internal */
  noticeFor(error: unknown): LibraryFlowNotice { return noticeFor(error); }
  /**
   * Runs `body` once the steps before it are done. `undefined` when it failed: `notice` says why, or `leavingBehind` asks
   * about it, and `change` is what runs again then. @internal
   */
  step<T>(body: () => Promise<T>, change: () => Promise<unknown> = body): Promise<T | undefined> {
    this.steps++;
    if (this.steps === 1) this.set({ working: true });
    const run = this.tail.then(async () => {
      this.set({ notice: undefined });
      try { return await body(); } catch (error) {
        if (error instanceof LeavesBehindError && error.who.length > 0) this.ask(error.who, change);
        else this.set({ notice: noticeFor(error) });
        return undefined;
      }
    }).finally(() => { this.steps--; if (this.steps === 0) { this.set({ working: false }); this.tellOfLost(); } });
    this.tail = run;
    return run;
  }
}

/** What makes one telling of what came second another than the last: which changes, who is in still, and whether something waits. */
const lostOf = (second: CameSecond): string => JSON.stringify([second.changes.map(c => c.id), second.stillIn, second.waiting > 0n]);

/** The notice for an error of a step. Its own text is never shown. */
function noticeFor(error: unknown): LibraryFlowNotice {
  if (error instanceof KeyCustodyError && (error.outcome === 'cancelled' || error.outcome === 'presenceFailed')) return { kind: 'passkeyCancelled' };
  if (error instanceof HomeTransportError || error instanceof HomeInboxError && (error.status === 429 || error.status >= 500)) return { kind: 'couldNotFinish', cause: 'homeUnreachable' };
  if (error instanceof HomeNeedsUpdateError) return { kind: 'homeNeedsUpdate', home: error.home };
  if (error instanceof ChangeRefused) return { kind: 'couldNotFinish', cause: 'changedMeanwhile' };
  if (error instanceof SessionError) {
    if (error.code === 'ownerRequired') return { kind: 'cannotChangeKeys' };
    if (error.code === 'notReady') return { kind: 'couldNotFinish', cause: 'libraryDidNotOpen' };
    if (error.code === 'destinationChanged' || error.code === 'staleRevision') return { kind: 'couldNotFinish', cause: 'changedMeanwhile' };
  }
  return { kind: 'couldNotFinish' };
}
