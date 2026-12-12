import { isAccountFault } from '../session/errors.js';
import { requestCallArgs, type RequestToSign } from '../session/request-args.js';
import { HomeAuthority, type AuthorityObjects } from './home-authority.js';
import { retained, type EffectRecord, type ReplayKey, type ReplayReservation, type ReplayStore } from './replay.js';

export { HomeAuthority, type HomeAuthorityOptions, type AuthorityObjects } from './home-authority.js';
export { MemoryReplayStore, type EffectRecord, type ReplayKey, type ReplayReservation, type ReplayRow, type ReplayStore, type Reservation } from './replay.js';

export type CallRequest = RequestToSign & {
  headers: Pick<Headers, 'get'> | Readonly<Record<string, string | readonly string[] | undefined>>
    | readonly { name: string; value: string }[];
};

export interface CallVerifierOptions {
  audiences: readonly string[];
  purposes: readonly string[];
  callOrigins?: Readonly<Record<string, readonly string[]>>;
  replayStore: ReplayStore;
  now?: () => number;
}

export type CallErrorCode = 'noCall' | 'malformed' | 'notMember' | 'notGranted' | 'expired'
  | 'revoked' | 'replayed' | 'wrongAudience' | 'stale' | 'badSignature' | 'conflict' | 'newerFormat' | 'unavailable'
  | 'requestMismatch';

export class CallVerificationError extends Error {
  constructor(readonly code: CallErrorCode, message: string = code, readonly protocolCode?: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'CallVerificationError';
  }
}

interface GrantScope {
  /** Purposes at the call's audience, including ["*"] for an unrestricted purpose. */
  readonly purposes: readonly string[] | null;
  readonly conditions: readonly unknown[];
  readonly depth: number;
}

export interface GrantTerms {
  readonly member: GrantScope;
  readonly links: readonly { scope: GrantScope; expiresAt: number }[];
  /** Expiry in milliseconds as applied to this call, including delegation if present. */
  readonly expiresAt: number | null;
}

export interface VerifiedCaller {
  readonly account: string;
  readonly audience: string;
  readonly kind: 'member' | 'controller';
  readonly id: string;
  readonly purpose: string;
  readonly requestId: string;
  readonly args: Readonly<Record<string, unknown>>;
  readonly grantTerms: GrantTerms | null;
  readonly replayKey: ReplayKey;
  readonly callDigest: string;
}

interface PreparedCall extends ReplayReservation {
  kind: VerifiedCaller['kind'];
  id: string;
  args: VerifiedCaller['args'];
  grantTerms: VerifiedCaller['grantTerms'];
}

export const MEMBERSHIP_PURPOSE = 'colophon.membership';

type VerifierGlue = Pick<typeof import('../../dist/verify-wasm/colophon_verify_wasm.js'),
  'server_call_key' | 'server_prepare_call' | 'server_prepare_membership'
  | 'ByteString' | 'AuthorityObjects' | 'CallOrigin' | 'CallTarget'>;

export class CallVerifier {
  private readonly audiences: string[];
  private readonly purposes: string[];
  private readonly origins: [string, string[]][];
  private readonly store: ReplayStore;
  private readonly clock: () => number;
  private readonly pending = new Map<VerifiedCaller, ReplayReservation>();
  private nextPrune = -Infinity;

  constructor(options: CallVerifierOptions, private readonly load: () => Promise<VerifierGlue>) {
    this.audiences = [...options.audiences];
    this.purposes = [...options.purposes];
    this.origins = Object.entries(options.callOrigins ?? {}).map(([rp, origins]) => [rp, [...origins]]);
    this.store = options.replayStore;
    this.clock = options.now ?? Date.now;
  }

  /** Verify the call against held history and fresh heads, bind it to the HTTP request, and reserve it. */
  async verify(request: CallRequest, authority: AuthorityObjects | HomeAuthority): Promise<VerifiedCaller> {
    return this.check(request, authority, false);
  }

  /**
   * Verify a membership proof: a call with the reserved purpose `colophon.membership`, made by a current member of the
   * library with its own key (no links), bound to this HTTP request. It needs no service grant: being a member now is
   * the whole claim. Any other purpose is refused, and `verify` refuses this one. Complete or abandon it as any call.
   */
  async verifyMembership(request: CallRequest, authority: AuthorityObjects | HomeAuthority): Promise<VerifiedCaller> {
    return this.check(request, authority, true);
  }

  private async check(request: CallRequest, authority: AuthorityObjects | HomeAuthority, membership: boolean): Promise<VerifiedCaller> {
    const envelope = callEnvelope(request.headers);
    const glue = await this.load();
    const key = wasmCall<ReplayKey>(() => glue.server_call_key(envelope, this.audiences));
    let held: AuthorityObjects;
    if (authority instanceof HomeAuthority) {
      if (key.account !== authority.account) throw new CallVerificationError('notGranted', 'Call names another account');
      try { held = await authority.load(); }
      catch (cause) { throw new CallVerificationError('unavailable', 'Could not load home authority', undefined, { cause }); }
    } else {
      held = authority;
    }
    const bound = await requestCallArgs(key.audience, request).catch(cause => {
      throw new CallVerificationError('requestMismatch', 'Could not bind the HTTP request', undefined, { cause });
    });
    const now = this.clock();
    if (!Number.isSafeInteger(now)) throw new TypeError('The verifier clock must return integer milliseconds');
    const existing = await this.replay(() => this.store.lookup(key, now));
    const blobs = (bytes: readonly Uint8Array[] = []) => bytes.map(b => new glue.ByteString(b));
    const prepare = membership ? glue.server_prepare_membership : glue.server_prepare_call;
    const call = wasmCall<PreparedCall>(() => prepare(
      envelope,
      new glue.AuthorityObjects(blobs(held.entries), blobs(held.pending), blobs(held.heads)),
      new glue.CallTarget(this.audiences, this.origins.map(([rp, origins]) => new glue.CallOrigin(rp, origins)), this.purposes, []),
      BigInt(now), existing?.digest, existing === undefined ? undefined : BigInt(existing.at),
    ));
    if (Object.keys(call.args).length !== 3 || call.args.method !== bound.method
      || call.args.path !== bound.path || call.args.body !== bound.body) {
      throw new CallVerificationError('requestMismatch', 'HTTP method, URL or body differs from the signed request');
    }
    const reservation = { key: call.key, digest: call.digest, at: call.at };
    const decision = await this.replay(() => this.store.reserve(reservation));
    if (decision === 'replay') throw new CallVerificationError('replayed', 'Call already reserved', 'refused:replay');
    if (decision === 'conflict') throw new CallVerificationError('conflict', 'Request ID already used for a different call', 'refused:conflict');
    if (decision !== 'reserved') throw new CallVerificationError('unavailable', 'Replay store returned an invalid reservation decision');
    if (now >= this.nextPrune) {
      for (const [caller, row] of this.pending) if (!retained(row.at, now)) this.pending.delete(caller);
      this.nextPrune = now + 60_000;
    }
    const caller: VerifiedCaller = {
      account: key.account, audience: key.audience, kind: call.kind, id: call.id, purpose: key.purpose,
      requestId: key.requestId, args: call.args, grantTerms: call.grantTerms,
      replayKey: { ...call.key }, callDigest: call.digest,
    };
    this.pending.set(caller, reservation);
    return caller;
  }

  /** A caller object also identifies its reservation when different callers use the same request ID. */
  async complete(requestId: string | VerifiedCaller, result: string, effect?: EffectRecord): Promise<void> {
    const [caller, reservation] = this.pendingCaller(requestId);
    await this.replay(() => this.store.complete(reservation.key, result, effect));
    this.pending.delete(caller);
  }

  /** End a reservation without a committed effect. A retry needs a fresh signed call. */
  async abandon(requestId: string | VerifiedCaller): Promise<void> {
    const [caller, reservation] = this.pendingCaller(requestId);
    await this.replay(() => this.store.abandon(reservation.key));
    this.pending.delete(caller);
  }

  private pendingCaller(id: string | VerifiedCaller): [VerifiedCaller, ReplayReservation] {
    const now = this.clock();
    if (typeof id !== 'string') {
      const row = this.pending.get(id);
      if (row && retained(row.at, now)) return [id, row];
      throw new Error('No pending reservation for this caller');
    }
    let found: [VerifiedCaller, ReplayReservation] | undefined;
    for (const [caller, row] of this.pending) {
      if (row.key.requestId !== id || !retained(row.at, now)) continue;
      if (found) throw new Error('Ambiguous request ID; pass the verified caller');
      found = [caller, row];
    }
    if (!found) throw new Error('No pending reservation for this request ID');
    return found;
  }

  private async replay<T>(operation: () => T | Promise<T>): Promise<T> {
    try { return await operation(); }
    catch (cause) { throw new CallVerificationError('unavailable', 'Replay store operation failed', undefined, { cause }); }
  }
}

function callEnvelope(headers: CallRequest['headers']): Uint8Array {
  const authorization = authorizationValues(headers);
  if (!authorization.some(value => /^Colophon(?:\s|,|$)/i.test(value))) throw new CallVerificationError('noCall');
  const value = authorization[0];
  // Base64url expansion of the core's maximum call envelope (CALL_BODY * 2 + CLIENT_DATA * 4).
  const match = authorization.length === 1 && value !== undefined && value.length <= 9 + 218_454
    && /^Colophon +([A-Za-z0-9_-]+)$/i.exec(value);
  const text = match && match[1];
  if (!text) throw new CallVerificationError('malformed');
  try { return Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
  catch { throw new CallVerificationError('malformed'); }
}

function authorizationValues(headers: CallRequest['headers']): readonly string[] {
  if ('get' in headers && typeof headers.get === 'function') {
    const value = headers.get('authorization');
    return value === null ? [] : [value];
  }
  if (Array.isArray(headers)) {
    return (headers as readonly { name: string; value: string }[])
      .filter(({ name }) => name.toLowerCase() === 'authorization').map(({ value }) => value);
  }
  const fields = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
  return Object.entries(fields).filter(([name]) => name.toLowerCase() === 'authorization').flatMap(([, value]) => value ?? []);
}

const faultCodes: Readonly<Partial<Record<string, CallErrorCode>>> = {
  malformed: 'malformed', badSignature: 'badSignature', bound: 'malformed',
  notMember: 'notMember', newerFormat: 'newerFormat', unavailable: 'stale',
  'refused:audience': 'wrongAudience', 'refused:window': 'stale', 'refused:fork': 'stale',
  'refused:replay': 'replayed', 'refused:conflict': 'conflict', 'refused:expired': 'expired',
  'refused:revoked': 'revoked', 'refused:ended': 'revoked',
};

function wasmCall<T>(call: () => string): T {
  try { return JSON.parse(call()) as T; }
  catch (error) {
    if (!isAccountFault(error)) throw error;
    const code = faultCodes[error.code] ?? (error.kind === 'Refused' ? 'notGranted' : 'unavailable');
    throw new CallVerificationError(code, error.detail, error.code === 'notMember' ? 'refused:revoked' : error.code);
  }
}
