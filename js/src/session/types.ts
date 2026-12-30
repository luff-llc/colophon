import type { LibraryScheduler } from './scheduler.js';
import type { LeftBehind, SessionError } from './errors.js';
import type { AsyncKeyProvider } from './keys.js';
import type { RecordMedium } from './medium.js';
import type { DeviceSecretStore, PrivateStore } from './private.js';
import type { AccountMember, CameSecond, Controller, ExchangeFault, HeldBack, Home, LostChange, Notices, Owed, Pending, SeenActivation } from './records.js';
import type { LibraryReason } from './reasons.js';
import { FetchHomeTransport, HomeLimits, type HomeIssue, type HomeProblem, type HomeSyncState, type HomeTransport } from './transport.js';
import { glue } from './wasm.js';
import type { PushState } from './web-push.js';

/** Where the session stands. The engine decides every verdict; the session only chooses what to show. */
export type SessionPhase =
  | { kind: 'opening' } | { kind: 'noLibrary' } | { kind: 'creating' } | { kind: 'waitingForDownload' }
  /** This device asked to join and is not approved yet. It shows no code of its own: the six-digit code appears only while it pairs with the approving device (`ColophonSession.beginJoinPairing()`). */
  | { kind: 'waitingForApproval' }
  /** A revoked member, or a grant that no longer allows reading. */
  | { kind: 'denied' }
  | { kind: 'unavailable'; reason: string }
  /** Authenticated content of a newer format than this client evaluates. Nothing is changed or lost. */
    /**
   * New in 0.5 (freeze package): this account was moved to a newer format. A layout raise (spec §20) became final in the
   * history this device verified, so this app must be updated to continue with the account. A verified state, never a
   * home's word or a refusal. What the device holds stays readable (`hasUsableContent`), as of the stop; nothing is
   * written and no exchange runs; it persists across relaunch; lock and sign-out still work. `seq` is the raising
   * activation's, `layout` the one it names (absent: an entry of a newer format, not a raise).
   */
  | { kind: 'stopped'; seq: number; layout?: number }
| { kind: 'updateRequired' }
  | { kind: 'ready' }
  /** A refresh is in flight; previously verified content is still usable. */
  | { kind: 'refreshing' }
  /** The store on this device didn't answer; `full`: because it has no room. */
  | { kind: 'retry'; full?: true }
  /** `lock` ran: content is hidden and no secret is held. */
  | { kind: 'locked' }
  | { kind: 'failed'; failure: SessionFailure };

export type SessionFailure = { kind: 'keysUnavailable'; detail: string } | { kind: 'other'; detail: string };
export function failureMessage(f: SessionFailure): string {
  return f.kind === 'keysUnavailable' ? `Your identity keys are unavailable. Unlock this device or restore key access, then retry. ${f.detail}` : f.detail;
}
export const phaseUsable = (p: SessionPhase): boolean => p.kind === 'ready' || p.kind === 'refreshing' || p.kind === 'waitingForDownload' || p.kind === 'retry' || p.kind === 'stopped';
export const samePhase = (a: SessionPhase, b: SessionPhase): boolean => JSON.stringify(a) === JSON.stringify(b);

/** A command is bound to the context and revision observed before the person's action began. */
export interface ObservedRevision { context: string; revision: number }

/** One write: the namespace, the record kind and the JSON object payload, passed to the engine as written. */
export interface DomainCommand { namespace: string; kind: string; payloadJson: string }

/** A record someone suggested (`propose`), which waits until a person who may write there accepts or declines it (spec §11.6).
 * What it holds is the proposer's own words: show any name in it as someone else's, not as the library's. */
export interface Suggestion {
  id: string; namespace: string; kind: string; proposer: string; payloadJson: string;
  /** The chat app it was made for, when the suggestion says so. The name is the chat app's own claim, fit to be shown. */
  chatApp?: { id: string; callsItself: string };
}

export type WriteReceipt =
  /** The signed record is durable in this device's store. Homes receive it on the next exchange. */
  | { kind: 'saved'; operationId: string }
  | { kind: 'queued' };

/** An admitted operation that the namespace's kind fold rejected. */
export interface InvalidOperation {
  operation: string;
  record: string | null;
  author: string;
  kind: string;
  reason: { code: 'rule' | 'payload' | 'outdated'; detail: string } | { code: 'unknownKind' };
}

/** A delivery route a host registers with each home (§17.5: at least two, on different devices or services). */
export interface DeliveryRoute { kind: 'push' | 'email' | 'sms' | 'webhook' | 'other'; address: string; reaches: string }

/** A project member's link, verified against the person's signed home history. */
export interface LinkedPerson {
  account: string;
  home: string;
  controller: string;
}
/** A home the account names, as this host reaches it. */
export interface HomeConfiguration {
  /** The home's base URL, as the account names it (`Home.endpoints`). */
  endpoint: string;
  label?: string;
  /**
   * Asks the home service for its signed member request (§9.1) for a new account, to appoint it when this host creates
   * the account. The session calls it with the new account's ID. Absent: the home is not appointed here.
   */
  request?: (account: string) => Promise<Uint8Array>;
  /** Default: `FetchHomeTransport`. */
  transport?: HomeTransport;
  /** Testing option: allow a plain `http` endpoint on a loopback address. */
  allowsLoopbackHttp?: boolean;
  deliveryRoutes?: DeliveryRoute[];
  /** Registers routes with the home; false when it offers no registration. Absent: not offered. */
  registerRoutes?: (account: string, routes: DeliveryRoute[]) => Promise<boolean>;
}
/** A home configuration with its defaults filled in. */
export class ConfiguredHome {
  readonly endpoint: string; readonly label: string; readonly transport: HomeTransport; readonly allowsLoopbackHttp: boolean;
  readonly deliveryRoutes: DeliveryRoute[];
  constructor(readonly configuration: HomeConfiguration) {
    this.endpoint = configuration.endpoint; this.label = configuration.label ?? 'Home';
    this.allowsLoopbackHttp = configuration.allowsLoopbackHttp ?? false;
    this.transport = configuration.transport ?? new FetchHomeTransport({ allowingLoopbackHttp: this.allowsLoopbackHttp });
    this.deliveryRoutes = configuration.deliveryRoutes ?? [];
  }
  get isAllowed(): boolean { return HomeLimits.isAllowed(this.endpoint, this.allowsLoopbackHttp); }
}

/** One `services` entry of a member's terms (spec §10.1): an audience and the purposes (or `["*"]`) it may call there. */
export interface ServiceTerms { audience: string; purposes: string[] }

/**
 * What an approver grants of a request, narrowing it (spec §10.1, §10.3). `services` names the services given, each an
 * audience the request names with purposes it asks; absent: none. `records` names the namespaces given, at the level the
 * request asks; absent: the records as asked, or none once a service is named. `sessions: false` gives the services without
 * letting the member start sessions of its own there. `expires` (a §2.2 date) and `conditions`
 * (§10.4 predicates, such as `{"prefix":["args.slot","ci-"]}`) are added. Importing or serving the library is never given.
 * A grant wider than the request is `invalidCommand`, and nothing is signed.
 */
export interface ServiceGrant { services?: ServiceTerms[]; records?: string[]; sessions?: boolean; expires?: string; conditions?: unknown[] }

/** Who may read an account's history at its homes (`policy.history`, spec §13.4). */
export type HistoryAccess = 'public' | 'members';

/** A further controller the account is created with (spec §18). It signs its own possession proof at creation. */
export interface AdditionalController { provider: AsyncKeyProvider; label: string; roles?: glue.ControllerRole[] }

/** The session's configuration: one per page (or process) and account. */
export interface SessionConfiguration {
  memberLabel: string;
  /** Default: `App`. */
  memberKind?: glue.AccountMemberKind;
  namespaces: string[];
  /** Default: read and write. */
  access?: ('read' | 'write')[];
  /**
   * Services this member asks for (spec §10.1 `services`): each an audience and the purposes it may call there. Its
   * request's terms then carry them, beside `records` when `namespaces` is not empty (a member that only signs calls,
   * such as a test rig, asks for no namespace). `signCall` signs only for what is asked here. Default: none.
   */
  services?: ServiceTerms[];
  /** The namespaces the account is created with and the engine reads. Default: `namespaces`. */
  libraryNamespaces?: string[];
  /** The account's record store: `IndexedDBMedium` in a browser, `FileMedium` under Node or Bun, `MemoryMedium` in tests. */
  medium: RecordMedium;
  /** Private files for the session journal and the sealed saved state (never synchronised, never shared). */
  privateStore: PrivateStore;
  /** This app's content member key. Never reused as a controller. */
  keys: AsyncKeyProvider;
  /** The person's controller key (a passkey or an owner key). Omit for a member that performs no owner operations. */
  ownerController?: AsyncKeyProvider;
  /** An optional recovery kit controller (`recover` only, with its own slot). */
  recoveryKeys?: AsyncKeyProvider;
  /** Spec §18: a host creates every account with at least one home and warns when there is none. */
  homes?: HomeConfiguration[];
  /** Explicit opt-out of §18 (tests). The account then reports `noHome`. */
  createWithoutHome?: boolean;
  additionalControllers?: AdditionalController[];
  /** Where the 32-byte device key that seals saved state is kept. */
  deviceSecrets: DeviceSecretStore;
  /** `policy.recoveryDelay` (seconds) of a new account. */
  recoveryDelay?: number;
  /** `policy.history` of a new account. */
  history?: HistoryAccess;
  /** `policy.headQuorum` of a new account. */
  headQuorum?: number;
  /** The clock in milliseconds, for tests. Everything the engine judges by time uses it. */
  now?: () => number;
  /** The longest one exchange with one home may take (default `HomeLimits.exchangeTimeMs`). */
  exchangeTimeMs?: number;
  /** The staging home's address prefix (`COLOPHON_STAGING_PREFIX`): besides loopback, the only home that may keep a test library (`create({ expiresMs })`). */
  stagingPrefix?: string;
  /** Who runs this session's background work. Default: a scheduler of its own that follows the page. */
  scheduler?: LibraryScheduler;
  /** The app's name and version, told to the library's homes so the person can see which app to update. */
  appName?: string;
  appVersion?: string;
}

/** For a write that may leave someone behind. */
export interface LeavingBehind {
  /** The person was shown these (`LeavesBehindError.who`) and goes ahead. Someone who isn't among them still stops the change. */
  leaveBehind?: readonly LeftBehind[];
}
/** For a change a person makes to the library. */
export interface ChangeOptions extends LeavingBehind {
  /** The library's other passkeys, where the change removes a key: those the configuration doesn't name. */
  keeping?: readonly AsyncKeyProvider[];
  /** `enactChange`: go ahead as it was signed, without what was written or given since. */
  asSigned?: boolean;
  /** `cancelChanges`: only when these changes (IDs from `notices.waiting`) are all that waits. */
  only?: readonly string[];
}

/** One app of a device, app, agent or key, as the library's homes last heard from it. */
export interface LibraryReader {
  /** The key's ID: a member's, or with `key` one of the library's own keys. */
  id: string; key: boolean; label: string;
  /** The app that called and its version; empty when it did not say. */
  app: string; version: string;
  lastMs: number;
  /** How many of the library's changes it has not read, and when the first of them was made. */
  behind: number; sinceMs: number | null;
  /**
   * `away`: not here since the last change; nothing wrong is known, so say when it was last seen and never warn.
   * `stuck`: it keeps calling and gets no further. `needsUpdate`: what came after asks for a newer version.
   */
  follows: 'current' | 'away' | 'stuck' | 'needsUpdate';
}
/** How long this app may get no further before a person is told (the core's `STUCK_MS`): a home between two steps passes. */
export const CANNOT_FOLLOW_MS = 3_600_000;

/**
 * A member's request for access, as an approver sees it. It carries no code: approving it spends a confirmed pairing for
 * exactly its key (spec §9.1), from the six-digit code (`beginApproval`, `approvalCode`), from scanning the request on the
 * joining device's screen (`scanRequest`), or from comparing the check of a request that came any other way (`relayedRequest`).
 */
export interface AccessRequest {
  /** The member's key ID. */
  id: string;
  /** The member's own text, whoever signed it: it can hold line breaks and characters that hide or turn text, so clean and cut it before showing it, and never put it before a check. */
  label: string; kind: glue.AccountMemberKind; termsJson: string;
  /** The request exactly as signed (the canonical envelope); the joining device shows it as a QR code (`exportRequest()`). */
  record: Uint8Array;
  namespaces: string[];
  access: ('read' | 'write')[];
  /** The services the request asks for (spec §10.1), read from its terms. The session always fills it; absent: none. */
  services?: ServiceTerms[];
}
/** The approving device's half of the six-digit code (§7.3): the session it opened when the commitment arrived, and the nonce to send back. */
export interface ApprovalStart { pairing: glue.AccountPairing; nonce: Uint8Array }
/** A request scanned from the joining device's screen, with the confirmed pairing that scan made (§7.3, §9.1). Nothing is stored for it. */
export interface ScannedRequest { request: AccessRequest; pairing: glue.AccountPairing }
/**
 * A request that someone else carried (a home, a message, a link, a pasted line), with its `check`: twelve characters in
 * three groups that the joining device shows too (`requestCheck`). `approve` refuses `pairing` until `confirmPairing(pairing)`,
 * called only when the person says both screens show the same; otherwise `rejectPairing(pairing)`.
 */
export interface RelayedRequest extends ScannedRequest { check: string }

/** A change of law waiting out the library's delay. Whoever may cancel it can until it takes effect (`cancelChanges`). */
export interface WaitingChange {
  /** What `enactChange` takes once `dueMs` has passed. */
  id: string;
  /** The key that signed it. */
  by: string;
  issuedMs: bigint;
  /** A home recorded it, which is what its delay counts from: `dueMs` is exact. Before that it is the earliest it can be. */
  recorded: boolean;
  /** When it can take effect. */
  dueMs: bigint;
  /** A recovery: it waits the recovery delay. */
  recovery: boolean;
  /** The members it lets in. */
  admits: { id: string; label: string }[];
  /** The members whose access it ends. */
  removes: string[];
  /** It ends someone's writing, as far as this device can tell now. What they wrote since it was signed is not taken back unasked (`enactChange`). */
  endsWriting: boolean;
  /** The members it gives more. */
  widens: string[];
  /** The library's own keys it adds. */
  addsKeys: { id: string; label: string }[];
  /** Those of `addsKeys` that may change the library's rules; the others only let someone in. */
  addsOwners: string[];
  /** Those of `addsKeys` that may let others in only within limits of their own. */
  addsLimited: string[];
  /** The library's own keys it removes. */
  dropsKeys: string[];
  /** It takes that one key out and does nothing beside it. */
  removesKeyOnly: boolean;
  /** It changes which homes keep the library, or which one orders it. */
  homes: boolean;
  /** The addresses of the homes it lets in. */
  homeEndpoints: string[];
  /** What else it does to the library's rules, each in words: waits, who may change, cancel or recover, and what stays with other limits. */
  rules: string[];
}
/** `law_waiting_json`'s rows. */
export interface WaitingRow {
  id: string; by: string; issued_ms: number; recorded: boolean; due_ms: number; recovery: boolean; admits: [string, string][];
  removes: string[]; ends_writing: boolean; widens: string[]; adds_keys: [string, string][]; adds_owners: string[]; adds_limited: string[]; drops_keys: string[]; removes_key_only: boolean; homes: boolean; home_endpoints: string[]; rules: string[];
}
const named = (rows: [string, string][]): { id: string; label: string }[] => rows.map(([id, label]) => ({ id, label }));
export const waitingChange = (r: WaitingRow): WaitingChange => ({ id: r.id, by: r.by, issuedMs: BigInt(r.issued_ms), recorded: r.recorded, dueMs: BigInt(r.due_ms),
  recovery: r.recovery, admits: named(r.admits), removes: r.removes, endsWriting: r.ends_writing, widens: r.widens, addsKeys: named(r.adds_keys), addsOwners: r.adds_owners, addsLimited: r.adds_limited, dropsKeys: r.drops_keys, removesKeyOnly: r.removes_key_only, homes: r.homes, homeEndpoints: r.home_endpoints, rules: r.rules });

/** What a person may be shown about this account that is not content (§17.5, §18). */
export interface SessionNotices {
  /** Transitions still pending, with signers, first-seen seq, deadline and `vetoable`. */
  pending: Pending[];
  /** Changes of law waiting out the library's delay. */
  waiting: WaitingChange[];
  /** Changes to the library's keys, homes and recovery that no key on this device signed and the person has not seen. */
  unseenActivations: SeenActivation[];
  /** The account names no home: warn (spec §18). */
  noHome: boolean;
  owed: Owed[];
  controllersWithoutSlot: string[];
  vaultRetiring: boolean;
  /** Changes made on this device that lost to another device's, and what it wrote under them. */
  cameSecond?: CameSecond;
  /** Changes made on this device that wait for older ones no home has. Say so: until then nobody has them, this device neither. */
  heldBack: HeldBack[];
  /** Changes the homes refused (`ChangeRefused`) that were made after all. Nobody should make them again. Answered as `cameSecond` is. */
  madeAfterAll: LostChange[];
  /** The code with which the homes refused what this device does for the library by itself. It tries again a day later, when the library changes, or with `retryHeldOff`. */
  heldOff?: string;
}
export const emptyNotices: SessionNotices = { madeAfterAll: [], pending: [], waiting: [], unseenActivations: [], noHome: false, owed: [], controllersWithoutSlot: [], vaultRetiring: false, heldBack: [] };
export const noticesFrom = (n: Notices, waiting: WaitingChange[], madeAfterAll: LostChange[], heldOff?: string): SessionNotices => ({ madeAfterAll, ...(heldOff !== undefined ? { heldOff } : {}), pending: n.pending, waiting, unseenActivations: n.activations, noHome: n.noHome, owed: n.owed, controllersWithoutSlot: n.controllersWithoutSlot, vaultRetiring: n.vaultRetiring, heldBack: n.heldBack, ...(n.cameSecond ? { cameSecond: n.cameSecond } : {}) });

export interface RouteState { home: string; label: string; registered: boolean; detail: string }
/** The outcome of submitting a veto to every current home (§17.5). */
export interface Submission { object: string; kind: 'veto'; receipted: number; homes: number; finished: boolean }
/** The removal follow-up of one activation that removed controllers (§17.5), as the person is shown it. */
export interface RemovalCard { seq: bigint; removed: string[]; members: { id: string; label: string }[]; controllers: { id: string; label: string }[] }

/** What a host must do and say beyond the engine's notices (§17.5). */
export interface HostDuties {
  /** The account has one control key: a stolen sole device can't be vetoed. */
  soleDevice: boolean;
  routes: RouteState[];
  submissions: Submission[];
  removals: RemovalCard[];
  homeLabels: Record<string, string>;
  /** How often the session polls the homes: `recoveryDelay` / 6, or 15 s while something is pending. */
  pollIntervalMs: number;
}
export const noDuties: HostDuties = { soleDevice: false, routes: [], submissions: [], removals: [], homeLabels: {}, pollIntervalMs: 600_000 };

/** A fault a home raised that the engine did not follow, for the person (or the log) to see. */
export interface HomeFault { home: string; fault: ExchangeFault }

/** Options for an explicit, bounded `ColophonSession.syncNow` exchange. */
export interface SyncNowOptions {
  /** Maximum passes per home, a positive integer. The session's four-pass ceiling still applies. */
  maxPasses: number;
  /** Cancels the exchange, including a pass in flight. */
  signal?: AbortSignal;
}

export interface SyncNowResult {
  /** The same success status surfaced by `syncNow(signal?)`. See also the session's home issues and faults. */
  ok: boolean;
  /** At least one home reached the pass limit with a follow-up still possible. Survives a later failure or stop. */
  more: boolean;
}

/** What became of a record that `ColophonSession.sendOnly` was given. */
export interface RecordSend {
  /** Its operation ID. */
  id: string;
  /**
   * `sent`: the home took it. `alreadyThere`: the home had it. `sentWithoutEffect`: the home keeps it, and the library's
   * rules give it no effect. `refused`: the home didn't take it. `noAnswer`: it was sent and no answer came, so the home may
   * have it; sending it again does no harm. `notSent`: it can't go as things stand (`code`). `waiting`: the exchange didn't
   * get to it, or another listed record kept it here.
   */
  state: 'waiting' | 'notSent' | 'noAnswer' | 'sent' | 'sentWithoutEffect' | 'alreadyThere' | 'refused';
  /**
   * For `notSent`: `earlier` (records this device wrote before it in the section wait too, in `needs`), `clock` (records by
   * others that only this device has, in `needs`), `libraryChange` (it stands on a change of the library the home lacks),
   * `cameSecond` (it waits for the person's answer to such a change), `file` (the home may lack its file), `conflict` (the
   * home has other bytes in its place), `homeFull` (the home takes no more of this writer's today), `notAllowed`, `noEffect` or
   * `unreadable`. For `refused` and `sentWithoutEffect`: the home's code, or its HTTP status.
   */
  code?: string;
  /** The home's own words, not checked. */
  why?: string;
  /** The operation IDs of the records it can't go without. */
  needs: string[];
  /** The operation IDs of records it names that wait here and weren't listed: others may see no effect until those come. */
  names: string[];
  /** When the home said to ask again. */
  retryAfterSeconds?: number;
}
/** What one home got from `ColophonSession.sendOnly`. `problems` and `faults` read as `homeIssues` and `homeFaults` do. */
export interface HomeSend { home: string; records: RecordSend[]; problems: HomeProblem[]; faults: ExchangeFault[] }
/** What `ColophonSession.sendOnly` did, home by home. */
export interface SendOnlyResult {
  homes: HomeSend[];
  /** Why it ended before it was through, if it did. What `homes` says holds all the same. */
  ended?: LibraryReason;
}

/** Everything the session publishes, as one immutable value. */
export interface SessionState {
  phase: SessionPhase;
  revision: number;
  namespaceRevisions: Record<string, bigint>;
  libraryId?: string;
  memberId?: string;
  members: AccountMember[];
  /** The keys that may change this library, as this device knows them. Empty while it is not open. */
  libraryKeys: Controller[];
  /** Each lock that opens the library for a key that may change it, as the keys it takes together: usually one each. */
  libraryOwnerSlots: string[][];
  requests: AccessRequest[];
  lastError?: string;
  context: string;
  notices: SessionNotices;
  homes: Home[];
  duties: HostDuties;
  syncState: HomeSyncState;
  /** Time of the last sync with the homes. A bounded sync can update it while a follow-up is still possible. */
  lastSyncedMs?: number;
  /** `syncState`, but while an exchange is under way what the one before it came to. */
  settledSyncState: HomeSyncState;
  homeFaults: HomeFault[];
  homeIssues: HomeIssue[];
  /** This device created the account and its first setup was interrupted: `retry()` finishes it. */
  setupPending: boolean;
  /**
   * The signed end of a test library (`colophon create --expires`, a rehearsal copy), in milliseconds since the epoch;
   * absent for a lasting library. From the history this device verified, never from a home's word.
   */
  testLibraryEndsMs?: number;
  /** Notifications of changes that wait, in this browser (`keepPush`, `turnOnPush`). Absent until the app asks. */
  push?: PushState;
  /** Since when this app is too old for the newest changes a home has, by what the home handed over or lists. Say so only after `CANNOT_FOLLOW_MS`. */
  cannotFollowSinceMs?: number;
}

/** One grant as the law in force gives it. While its access is over, these are the rights a new end gives back. */
export interface LibraryRenewal {
  readonly account: string; readonly member: string; readonly name: string; readonly since: number;
  /** When it ends, and the latest end the library's own rules allow it. */
  readonly expires: number | null; readonly limit: number | null;
  readonly records: readonly RenewalRecord[];
  readonly services: readonly { readonly audience: string; readonly purposes?: readonly string[] | null }[];
  /** How many calls it may still sign, where that is limited. */
  readonly remaining: number | null;
  /** The operations each part can be opened for to an agent. */
  readonly agentOptions: readonly RenewalRecord[];
}
/** A part of the library to give a member, at a level it doesn't have there. */
export interface AddedRecord { readonly namespace: string; readonly access: 'read' | 'propose' | 'write'; readonly kinds?: readonly string[] }
export interface RenewalRecord { readonly namespace: string; readonly access: 'Read' | 'Propose' | 'Write'; readonly kinds?: readonly string[] | null }
/** What the worker hands the facade after each operation. */
export interface SessionSnapshot {
  phase: SessionPhase; revision: number; namespaceRevisions: Record<string, bigint>; libraryId?: string; memberId?: string;
  members: AccountMember[]; libraryKeys: Controller[]; libraryOwnerSlots: string[][]; requests: AccessRequest[]; notices: SessionNotices; homes: Home[]; duties: HostDuties; setupPending: boolean;
  testLibraryEndsMs?: number;
  /** Since when this app is too old for the newest changes a home has, by what the home handed over or lists. Say so only after `CANNOT_FOLLOW_MS`. */
  cannotFollowSinceMs?: number;
}
/** A refusal that carries the fresh snapshot so the facade shows what the person must now see. */
export class SessionRefusal extends Error {
  constructor(readonly snapshot: SessionSnapshot, readonly error: SessionError) { super(error.message); this.name = 'SessionRefusal'; }
}
