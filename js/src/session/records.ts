/**
 * The engine's records as plain values (see `plain` in `wasm.ts`): the names of docs/bindings-05.md §6 in camelCase.
 * Enums are the glue's numeric enums, re-exported from the package root.
 */
import type { glue } from './wasm.js';

export interface KeyDescriptor {
  form: glue.SignForm; signing: Uint8Array; agreement?: Uint8Array; rp?: string; credential?: Uint8Array;
  origins: string[]; authorityOrigins: string[];
}
export interface PublicKeys { signing: Uint8Array; agreement: Uint8Array }
export interface Store { path: string; bytes: Uint8Array }
export interface SigningStep {
  path: string; body: Uint8Array; signer: string; role: glue.StepRole; form: glue.SignForm; descriptor?: KeyDescriptor;
  signingKey: Uint8Array; challenge?: string; uv: boolean;
}
export interface PrfRequest { controller: string; rp: string; credential: Uint8Array; salt: Uint8Array; challenge: Uint8Array }
export interface UnlockInput { kind: glue.UnlockKind; controller: string; enc: Uint8Array; salt: Uint8Array }
export interface EpochAgreement { namespace: string; epoch: bigint; recipient: string; recipientPoint: Uint8Array; peer: Uint8Array }
export interface SlotController { id: string; label: string }
export interface SlotInfo { index: bigint; kind: glue.SlotKind; kindRaw?: string; label: string; controllers: SlotController[] }
export interface Status { seq: bigint; code: string; kind: glue.StatusKind; reason?: string; stopSeq?: bigint; detail?: string; rollback: boolean;
  /** Set when this reader is stopped for the account (§1 "A stop"): a verified state, not a fault. */
  stopped?: AccountStop }
/** Where a reader stopped: the raising activation's seq and the layout it names (none for an entry of a newer format). */
export interface AccountStop { seq: bigint; layout?: bigint }
export interface NamespaceRevision { namespace: string; revision: bigint }
export interface Changes {
  authorityFromSeq: bigint; authorityToSeq: bigint; namespaces: NamespaceRevision[]; membersAdded: string[]; membersRevoked: string[];
  vaultChanged: boolean; policyChanged: boolean; reorganized: boolean; pendingNow: string[]; status?: Status;
}
export interface Written { stores: Store[]; changes: Changes; artifact?: Uint8Array }
export interface Controller {
  id: string; label: string; roles: glue.ControllerRole[]; rolesRaw: string[]; key: KeyDescriptor; form: glue.SignForm; verification: boolean;
  holder?: string; hasSlot: boolean; provisional: boolean; suspended: boolean; addedSeq: bigint; addedBy: string[];
}
export interface AccountGrant { namespaces: string[]; declaredWritable: string[]; readable: string[]; writable: string[]; proposalOnly: string[]; expires?: string; writeBudget?: bigint; import: boolean;
  /** An owner lowered it on purpose: automatic setup never widens it. */
  limited: boolean }
export interface AccountMember {
  id: string; label: string; kind: glue.AccountMemberKind; kindRaw?: string; grant?: AccountGrant; since: bigint; revokedAt?: bigint;
  writes: bigint; expiresMs?: bigint; provisional: boolean; home: boolean; session: bigint; grantedBy: string[]; lastMs?: bigint;
}
export interface Standing { kind: glue.StandingKind; controller?: Controller; member?: AccountMember; unknownId?: string }
export interface Home { id: string; label: string; status: glue.HomeStatus; statusRaw?: string; endpoints: string[]; primary: boolean }
export interface Policy {
  threshold: bigint; recoverThreshold: bigint; addThreshold: bigint; countByHolders: boolean; callWindow: bigint; headMaxAge: bigint;
  headQuorum: bigint; linkMaxAge: bigint; memberRule: string; recoveryDelay: bigint; primaryHome?: string;
}
export interface Signer { id: string; label: string }
export interface Pending {
  digest: string; by: string; signers: Signer[]; issuedMs: bigint; anchorSeq: bigint; firstSeenSeq?: bigint; dueMs?: bigint;
  vetoDeadlineMs?: bigint; fullSet?: boolean; components: string[]; removes: string[]; adds: string[]; vetoes: string[]; vetoable: boolean;
}
export interface Receipted { home: string; receivedMs: bigint }
export interface SeenActivation { seq: bigint; transition: string; signers: string[]; components: string[]; receipted: Receipted[] }
export interface Owed { member: string; namespace: string; epoch: bigint; provisional: boolean; /** This device holds the epoch's key, and so can pass it on. */ held: boolean }
/**
 * One change of the library made here that did not happen: what it was (`revoked`, `granted`, `law`), and in words. `tooLate`: it was
 * made while the library's home couldn't be reached and came there too late. Else another device changed the library first.
 */
export interface LostChange { id: string; event: string; text: string; tooLate: boolean }
/** Changes made on this device that lost to another device's, or that came to the home too late. The person makes one again if they still want it. */
export interface CameSecond {
  /** The changes that did not happen and the person has not answered, oldest first. */
  changes: LostChange[];
  /** The devices and keys whose reading they ended, and who read on. */
  stillIn: string[];
  /** How many records this device wrote since for the sections those read. They go nowhere until the person ends that reading again or lets them stay. */
  held: bigint;
  /** How many records this device wrote under such a change that the library can't take. No other device reads them, and this one doesn't show them. */
  waiting: bigint;
  /** How many of those are left to write again (`writeAgain`), at the most: 0 when none can be now. Files are not among them, nor what the library refuses. */
  again: bigint;
}
export interface Notices {
  pending: Pending[]; activations: SeenActivation[]; owed: Owed[]; controllersWithoutSlot: string[]; vaultRetiring: boolean; noHome: boolean; cameSecond?: CameSecond; heldBack: HeldBack[];
}
/**
 * Changes this device made on top of records that no home has and that go nowhere unasked: the writer was removed, and the removal didn't keep
 * them. They have no effect, here or elsewhere, until those are there or the others have written enough.
 */
export interface HeldBack {
  namespace: string;
  /** How many changes of this device wait. */
  changes: bigint;
  /** What they wait for. One of an earlier key of this device is among its unsent changes, where the person can pick it. For another's only an owner's device that has it can help. */
  waitsFor: { author: string; operation: string }[];
}
export interface AccountDenial { reason: glue.AccountDenialReason; reasonRaw?: string; detail: string }
export interface RemovalFollowUp { seq: bigint; anchorSeq: bigint; removed: string[]; members: string[]; controllers: string[] }
export interface Header { name: string; value: string }
export interface HttpRequest { ticket: bigint; home: string; method: glue.HttpMethod; url: string; headers: Header[]; body: Uint8Array }
export interface CallNeed { ticket: bigint; home: string; audience: string; purpose: string; method: glue.HttpMethod; url: string; path: string; bodySha256: string }
export interface ExchangeStep { kind: glue.ExchangeStepKind; request?: HttpRequest; need?: CallNeed }
export interface ExchangeFault {
  kind: glue.ExchangeFaultKind; home: string; path?: string; feed?: string; code?: string; what?: string; why?: string;
  purpose?: string; audience?: string; endpoints: string[]; status?: number;
}
export interface Report { store: Store[]; changes: Changes; faults: ExchangeFault[] }
export interface RequestInfo { raw: Uint8Array; member: string; label: string; kind: glue.AccountMemberKind; kindRaw?: string; termsJson: string }
export interface BlobAvailability { state: glue.BlobState; present: bigint; total: bigint; detail?: string }
export interface BlobChunk { path: string; bytes: Uint8Array }
export interface Created { account: string; stores: Store[] }
export interface HistoryReport { code: string; kind: glue.StatusKind; reason?: string; seq: bigint; detail?: string; rollback: boolean; account?: string }
export interface SealedSeed { enc: Uint8Array; ciphertext: Uint8Array }
export interface SavedPart { namespace: string; bytes: Uint8Array }
