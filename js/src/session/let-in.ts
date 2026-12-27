/**
 * Let a Device In: a request another device, app or agent made is read, checked and allowed or turned down. The twin of
 * Swift's `DeviceLibraryFlow+LetIn`. Whoever carried a request could have put another in its place, so one that this
 * app's own camera did not just read from the asking device's screen is let in only after the person said that both
 * devices show the same check (`confirm`).
 */
import { HomeTransportError, LeavesBehindError, SessionError } from './errors.js';
import { HomeInboxError, REQUEST_LIFETIME_MS } from './home-inbox.js';
import { base64url } from './keys.js';
import type { LibraryFlow } from './library-flow.js';
import type { RequestInfo } from './records.js';
import { MEETING_LIFETIME_MS, meetingId, type Meeting } from './short-code.js';
import type { AccessRequest, ServiceTerms } from './types.js';
import { glue, isAccountFault, plain } from './wasm.js';
import { canonicalJson, narrowedTerms, requestedServices } from './worker.js';

/**
 * Where a code came from. Say `camera` only for a code this app's own live camera has just read from the other device's
 * screen; a picture, a link, a file, a pasted line or a home's list is `relayed`.
 */
export type CodeSource = 'camera' | 'relayed';

/** Why a code is not a request this device can allow. */
export type LetInProblem =
  /** It is no request at all, or it could not be read. */
  | { kind: 'notARequest' }
  | { kind: 'otherLibrary' }
  /** This device's own request. */
  | { kind: 'thisDevice' }
  /** A request to become a key of the library, which the computer that made the library takes. */
  | { kind: 'keyRequest' }
  /** The request ended unanswered at `atMs`; the other device asks again. */
  | { kind: 'ended'; atMs: number }
  /** Another request is being compared in this app, such as in another tab. */
  | { kind: 'comparingAnother' }
  /** Five requests were read here within the hour and not confirmed. */
  | { kind: 'tooManyTries' }
  /** Its name or what it asks for holds characters that can change how the words beside them look. */
  | { kind: 'notPlain' }
  /** It holds a term this version doesn't know, which may be a limit. */
  | { kind: 'unknownTerms' }
  /** No device shows the short code now, or another device answered it. */
  | { kind: 'codeNotFound' }
  /** The home that short codes meet at didn't answer. */
  | { kind: 'cannotReachHome' };

/** What an agent's request may do in one part: its usual operations, and those outside them. */
export interface AskedOperations { readonly namespace: string; readonly suggests: boolean; readonly usual: readonly string[]; readonly extra: readonly string[] }

/** A request, read, for the person to allow or turn down. Change `allowedServices` and `endsMs` on a copy: `{ ...asking, endsMs }`. */
export interface DeviceAsking {
  /** This reading of the request. Reading another, also of the same device, replaces it. */
  readonly reviewId: string;
  /** The asking member's key ID. */
  readonly id: string;
  /** What it calls itself: its own claim, on one line. */
  readonly name: string;
  readonly kind: 'device' | 'app' | 'agent';
  readonly reads: readonly string[];
  readonly changes: readonly string[];
  /** The parts it may only suggest changes to. */
  readonly suggests: readonly string[];
  readonly operations: readonly AskedOperations[];
  /** The services it asks to sign for. */
  readonly services: readonly ServiceTerms[];
  /** It also asks for something never given here: sessions of its own that sign for its services, or bringing a library in. */
  readonly asksForMore: boolean;
  /** This library asks for a newer version of the asking app than the first ones, and its request doesn't say which it has. */
  readonly needsNewVersion: boolean;
  /** The end the request itself asked for. */
  readonly askedEndMs?: number;
  /** The check of a request that was relayed: twelve characters in three groups, which the asking device shows too. */
  readonly check?: string;
  /** The person hasn't said yet that both devices show the same `check`: `allow` refuses it. */
  readonly comparesCheck: boolean;
  /** The services Allow gives it: none until the screen sets those it shows. */
  allowedServices: readonly ServiceTerms[];
  /** The end of its access. The screen may set an earlier one than was asked for, never a later one. */
  endsMs?: number;
}

/** What Allow leaves out of the services it asks for. */
export function servicesLeftOut(asking: Pick<DeviceAsking, 'services' | 'allowedServices'>): ServiceTerms[] {
  return asking.services.flatMap(asked => {
    const given = asking.allowedServices.filter(s => s.audience === asked.audience).flatMap(s => s.purposes);
    const left = given.includes('*') ? [] : asked.purposes.filter(p => !given.includes(p));
    return left.length === 0 ? [] : [{ audience: asked.audience, purposes: left }];
  });
}

/** The core takes an approval for ten minutes after the request was read (`CONFIRMED_PAIRING_LIFETIME_MS`). */
const REVIEW_LASTS_MS = 10 * 60_000;

/** Both devices are in the person's hands, and the home takes thirty calls a minute from one address. */
const LOOK_AGAIN_MS = 3000;
const pause = (ms: number, signal: AbortSignal): Promise<void> => new Promise((resolve, reject) => {
  if (signal.aborted) return reject(signal.reason as Error);
  const stop = (): void => { clearTimeout(timer); reject(signal.reason as Error); };
  const timer = setTimeout(() => { signal.removeEventListener('abort', stop); resolve(); }, ms);
  signal.addEventListener('abort', stop, { once: true });
});

interface Review { asking: DeviceAsking; request: AccessRequest; pairing: glue.AccountPairing; context: string; startedMs: number }

export class LetIn {
  private review: Review | undefined;
  /** The review the person turned away: nothing lets it in from then on, also while another step runs. */
  private turnedAway: string | undefined;
  private readonly life = new AbortController();
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}

  /** This device can let others in (`LibraryFlow.canChangeKeys`). */
  get allowed(): boolean { return this.flow.canChangeKeys; }

  /**
   * Reads a request: the signed envelope as JSON (what a code carries) or as one base64url line. A request this device can
   * allow comes back for the person to look at; otherwise nothing does, and `state.letInProblem` says why.
   */
  read(code: string, source: CodeSource): Promise<DeviceAsking | undefined> {
    return this.flow.step(async () => {
      await this.drop();
      this.flow.set({ letInProblem: undefined });
      const outcome = await this.reading(code, source);
      if ('reviewId' in outcome) return outcome;
      this.flow.set({ letInProblem: outcome });
      return undefined;
    });
  }

  /**
   * Enter a Code: tells the device that shows `shortCode` which library this is, waits for its request
   * (`state.awaitingCodeFrom`) and reads it. It came through a home, so its check is compared. Abort `signal` to stop
   * waiting. Undefined: `state.letInProblem` or a notice says why, or it was stopped.
   */
  async enterCode(shortCode: string, signal?: AbortSignal): Promise<DeviceAsking | undefined> {
    const stopped = signal ? AbortSignal.any([signal, this.life.signal]) : this.life.signal;
    if (!await this.flow.step(() => this.mayLetIn())) return undefined;
    this.flow.set({ letInProblem: undefined });
    try {
      const request = await this.meet(shortCode, stopped);
      if (stopped.aborted) return undefined;
      if (request) return await this.read(base64url(request), 'relayed');
      this.flow.set({ letInProblem: { kind: 'codeNotFound' } });
    } catch (error) {
      if (stopped.aborted) return undefined;
      const missing = error instanceof HomeInboxError && (error.reason === 'notFound' || error.status === 409);
      this.flow.set({ letInProblem: { kind: missing ? 'codeNotFound' : 'cannotReachHome' } });
    } finally { this.flow.set({ awaitingCodeFrom: undefined }); }
    return undefined;
  }
  /** The request of the device that shows `shortCode`. Not a step: the person can stop it, or answer another meanwhile. */
  private async meet(shortCode: string, signal: AbortSignal): Promise<Uint8Array | undefined> {
    const { flow } = this, { session } = flow, { context, libraryId } = session;
    const id = await meetingId(shortCode), place = flow.meetingPlace, [home] = session.worker.configuration.homes ?? [];
    if (id === undefined || !place || !home || libraryId === undefined) return undefined;
    const latestMs = flow.now + MEETING_LIFETIME_MS;
    let meeting: Meeting = await place.answer(id, { account: libraryId, home: home.endpoint.replace(/\/+$/, '') }, session.worker.configuration.memberLabel, signal);
    try {
      flow.set({ awaitingCodeFrom: glue.account_shown_name(meeting.label) });
      const endsMs = Math.min(meeting.endsMs, latestMs);
      while (!meeting.request) {
        if (endsMs <= flow.now) return undefined;
        await pause(LOOK_AGAIN_MS, signal);
        try { meeting = await place.read(id, signal); } catch (error) {
          // A home that is busy or away for a moment is asked again until the code ends.
          if (signal.aborted || !(error instanceof HomeTransportError || error instanceof HomeInboxError && error.reason !== 'notFound')) throw error;
        }
      }
      return session.context === context ? meeting.request : undefined;
    } finally { void place.close(id); }
  }

  private async reading(code: string, source: CodeSource): Promise<DeviceAsking | LetInProblem> {
    const { session } = this.flow;
    const raw = requestEnvelope(code);
    if (!raw) return { kind: 'notARequest' };
    // The codes people mix up are told apart before the request is checked.
    const said = saidBy(raw);
    if (said.keyRequest) return { kind: 'keyRequest' };
    if (said.account !== undefined && said.account !== session.libraryId) return { kind: 'otherLibrary' };
    if (said.endsMs !== undefined && said.endsMs <= this.flow.now) return { kind: 'ended', atMs: said.endsMs };
    // Everything that can turn the request away is read first: reviewing one counts toward five an hour.
    let info: RequestInfo;
    try { info = plain<RequestInfo>(glue.account_request_info(raw)); } catch (error) {
      return { kind: isAccountFault(error) && error.kind === 'NewerFormat' ? 'unknownTerms' : 'notARequest' };
    }
    if (!glue.account_request_is_plain(raw)) {
      // One that isn't written the one way a request is has no check either: it stays "not a request".
      try { glue.account_request_check(raw); } catch { return { kind: 'notARequest' }; }
      return { kind: 'notPlain' };
    }
    if (info.member === session.memberId) return { kind: 'thisDevice' };
    const kind = askingKind(info.kind);
    if (!kind) return { kind: 'notARequest' };
    const asked = askedTerms(info.termsJson);
    if (!asked) return { kind: 'unknownTerms' };
    const operations = kind === 'agent' ? askedOperations(asked.records) : [];
    const { context } = session;
    const needsNewVersion = await session.libraryNeeds() > 0;
    const startedMs = this.flow.now;
    let request: AccessRequest, pairing: glue.AccountPairing, check: string | undefined;
    try {
      if (source === 'camera') ({ request, pairing } = await session.scanRequest(raw));
      else ({ request, pairing, check } = await session.relayedRequest(raw));
    } catch (error) {
      if (isAccountFault(error) && error.code === 'pairing:busy') return { kind: 'comparingAnother' };
      if (isAccountFault(error) && error.code === 'pairing:limit') return { kind: 'tooManyTries' };
      if (isAccountFault(error)) return { kind: 'notARequest' };
      throw error;
    }
    if (session.context !== context) {
      await session.abandonApproval(pairing).catch(() => {});
      throw new SessionError('destinationChanged');
    }
    const asking: DeviceAsking = Object.freeze({
      reviewId: crypto.randomUUID(), id: request.id, name: glue.account_shown_name(info.label), kind,
      reads: asked.records.map(r => r.namespace), changes: asked.records.filter(r => r.access === 'write').map(r => r.namespace),
      suggests: asked.records.filter(r => r.access === 'propose').map(r => r.namespace),
      operations, services: asked.services, asksForMore: asked.more, needsNewVersion, allowedServices: [],
      ...(asked.endsMs === undefined ? {} : { askedEndMs: asked.endsMs, endsMs: asked.endsMs }),
      ...(check === undefined ? {} : { check }), comparesCheck: source !== 'camera',
    });
    this.review = { asking, request, pairing, context, startedMs };
    return asking;
  }

  /**
   * They Match: the person says that the asking device shows the same `check`. Returns the request as it can be allowed
   * now, with the services and the end chosen on `asking`; nothing when it can't be any more (`notice` says why).
   */
  confirm(asking: DeviceAsking): Promise<DeviceAsking | undefined> {
    return this.flow.step(async () => {
      const review = this.held(asking);
      if (this.isTurnedAway(asking) || !await this.isInTime(review)) return undefined;
      if (review.asking.comparesCheck) {
        try { await this.flow.session.confirmPairing(review.pairing); } catch (error) {
          // The session holds it no more: it is read again.
          this.review = undefined;
          throw error;
        }
        if (this.review !== review) throw new SessionError('destinationChanged');
        review.asking = Object.freeze({ ...review.asking, comparesCheck: false });
      }
      // They Don't Match was chosen meanwhile: it ends the review as soon as this is done.
      if (this.isTurnedAway(asking)) return undefined;
      // What was read, not the caller's copy of it: only its choices are kept.
      return { ...review.asking, allowedServices: asking.allowedServices, ...(asking.endsMs === undefined ? {} : { endsMs: asking.endsMs }) };
    });
  }

  /** They Don't Match: the request is turned down here and counts toward the five an hour. Nothing is signed. */
  async differs(asking: DeviceAsking): Promise<void> {
    this.turnAway(asking);
    await this.flow.step(async () => {
      const review = this.held(asking);
      this.review = undefined;
      // The answer stands even when it can't be written down: nothing approves this request any more.
      await this.flow.session.rejectPairing(review.pairing).catch(() => {});
      // Told at the home too, when it waits there. When that fails its row stays, for Don't Allow, and the notice says so.
      const told = await this.tellHome(review);
      this.flow.set({ notice: { kind: 'checkDiffered', name: review.asking.name, asking: review.asking.kind, ...(told ? {} : { homeNotTold: true as const }) } });
    });
  }

  /** Don't Allow, for a request that was read. Nothing is signed. */
  async refuse(asking: DeviceAsking): Promise<void> {
    this.turnAway(asking);
    await this.flow.step(async () => {
      // Allowed or given up while this waited: there is nothing left to refuse.
      const { review } = this;
      if (review?.asking.reviewId !== asking.reviewId) return;
      await this.drop();
      // One that waits at the home is declined there, so the asking device hears the answer.
      if (!await this.tellHome(review)) this.flow.set({ notice: { kind: 'declineNotTold', name: asking.name } });
    });
  }

  /**
   * Allow: lets it in with what it asked for, less what the screen didn't give (`allowedServices`, an earlier `endsMs`).
   * What was read decides, never the caller's copy. True when it was let in; a `notice` says when it got less than it asked for
   * or the homes don't have it yet.
   */
  async allow(asking: DeviceAsking): Promise<boolean> {
    return await this.flow.step(async () => {
      const { flow } = this, { session } = flow;
      if (!await this.mayLetIn()) return false;
      const review = this.held(asking);
      if (this.isTurnedAway(asking) || !await this.isInTime(review)) return false;
      const { name, services, reads, askedEndMs, asksForMore, comparesCheck } = review.asking;
      if (comparesCheck) { flow.set({ notice: { kind: 'checkNotCompared', name } }); return false; }
      if (askedEndMs !== undefined && (asking.endsMs === undefined || asking.endsMs > askedEndMs)) throw new SessionError('invalidCommand');
      const { allowedServices } = asking;
      if (reads.length === 0 && allowedServices.length === 0 && services.length > 0) { flow.set({ notice: { kind: 'noServiceAllowed', name } }); return false; }
      // Refused before the review is spent, so the screen can still answer it. The terms are read from the request as it was signed.
      const terms = letInTerms(plain<RequestInfo>(glue.account_request_info(review.request.record)).termsJson, allowedServices,
        asking.endsMs === askedEndMs ? undefined : asking.endsMs);
      if (this.isTurnedAway(asking)) return false;
      try { await session.approve(review.request, review.pairing, terms, flow.leaving); } catch (error) {
        // The pairing is spent. The very same request pairs again, for when the person goes ahead: they compared it already.
        if (error instanceof LeavesBehindError) await this.pairAgain(review).catch(() => { this.review = undefined; });
        // Not let in. A prompt that was closed or a device that was busy can be tried again with the same review; a refusal
        // by the core stays one. The core takes a pairing for one approval only, so none is ever made twice.
        if (isAccountFault(error)) await this.drop();
        throw error;
      }
      this.review = undefined;
      flow.requests.answered(review.asking.id);
      // The other device reads its admission from the home: until the change is there, it keeps waiting.
      const sent = !session.homesConfigured || await session.syncNow() && session.homeFaults.length === 0;
      if (asksForMore || servicesLeftOut({ services, allowedServices }).length > 0) flow.set({ notice: { kind: 'letInWithLess', name, sent } });
      else if (!sent) flow.set({ notice: { kind: 'letInNotSent', name } });
      return true;
    }) ?? false;
  }

  /** A new pairing for the bytes that were read, in the way they came: by the camera, or with the check the person confirmed. */
  private async pairAgain(review: Review): Promise<void> {
    const { session } = this.flow, { request: { record }, asking: { check } } = review;
    if (check === undefined) { review.pairing = (await session.scanRequest(record)).pairing; return; }
    const again = await session.relayedRequest(record);
    if (again.check !== check) { await session.abandonApproval(again.pairing); throw new SessionError('destinationChanged'); }
    await session.confirmPairing(again.pairing);
    review.pairing = again.pairing;
  }

  /** Gives up the review under way, so that it doesn't keep another waiting, and the wait for a code's request. @internal */
  async end(): Promise<void> { this.life.abort(); await this.flow.step(() => this.drop()); }

  /** Don't Allow in the home's list, for whoever is under review here. @internal */
  turnAwayFrom(id: string): void { if (this.review?.asking.id === id) this.turnAway(this.review.asking); }
  /** @internal */
  async dropFrom(id: string): Promise<void> { if (this.review?.asking.id === id) await this.drop(); }
  /** False when the home couldn't be asked or told, so that request may still wait there. The review is over all the same. */
  private async tellHome({ asking, request }: Review): Promise<boolean> {
    try { await this.flow.requests.declineIfHeld(asking.id, base64url(request.record)); return true; } catch (error) {
      // A home that keeps no inbox has nothing waiting there.
      return error instanceof HomeInboxError && error.reason === 'notFound';
    }
  }

  /** Whether this device can let one in now; a notice says why not. @internal */
  async mayLetIn(): Promise<boolean> {
    const own = await this.flow.ownKey();
    const { libraryKeys, notices } = this.flow.session.state;
    // Its own key, still being added after the library's wait: until then it signs as a key it isn't yet.
    const adding = libraryKeys.some(k => k.id === own && !k.provisional) ? undefined : notices.waiting.find(w => w.addsKeys.some(k => k.id === own));
    if (adding) { this.flow.set({ notice: { kind: 'waitsForKeyChange', dueMs: Number(adding.dueMs) } }); return false; }
    if (!this.flow.canChangeKeys) { this.flow.set({ notice: { kind: 'cannotLetIn' } }); return false; }
    return true;
  }
  private turnAway(asking: DeviceAsking): void { if (this.review?.asking.reviewId === asking.reviewId) this.turnedAway = asking.reviewId; }
  private isTurnedAway(asking: DeviceAsking): boolean { return this.turnedAway === asking.reviewId; }
  /** The review `asking` was read for, when it is still the one under way. */
  private held(asking: DeviceAsking): Review {
    const { review } = this;
    if (!review || review.asking.reviewId !== asking.reviewId || review.context !== this.flow.session.context) throw new SessionError('destinationChanged');
    return review;
  }
  private async drop(): Promise<void> {
    const { review } = this;
    this.review = undefined;
    if (review) await this.flow.session.abandonApproval(review.pairing).catch(() => {});
  }
  private async isInTime(review: Review): Promise<boolean> {
    if (this.flow.now - review.startedMs < REVIEW_LASTS_MS) return true;
    await this.drop();
    this.flow.set({ notice: { kind: 'checkTooLate', name: review.asking.name } });
    return false;
  }
}

/** The signed request a code carries: the envelope's JSON, or the same bytes as one base64url line. */
export function requestEnvelope(code: string): Uint8Array | undefined {
  const text = code.trim();
  if (text === '' || text.length > 1 << 17) return undefined;
  if (text.startsWith('{')) { const bytes = new TextEncoder().encode(text); return bytes.length <= 1 << 16 ? bytes : undefined; }
  if (!/^[A-Za-z0-9_-]+$/.test(text)) return undefined;
  try {
    const bytes = Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
    return bytes.length <= 1 << 16 && bytes[0] === 0x7b ? bytes : undefined;
  } catch { return undefined; }
}

/** What a code says of itself, before anything in it is checked: enough to tell a person which code they picked up. */
/** @internal */
export function saidBy(raw: Uint8Array): { keyRequest: boolean; account?: string; endsMs?: number } {
  try {
    const outer = JSON.parse(new TextDecoder().decode(raw)) as { keyRequest?: unknown; body?: unknown };
    if (outer.keyRequest !== undefined) return { keyRequest: true };
    const body = JSON.parse(atob(String(outer.body))) as { account?: unknown; kind?: unknown; created?: unknown };
    const made = body.kind === 'device' && typeof body.created === 'string' ? Date.parse(body.created) : NaN;
    return { keyRequest: false, ...(typeof body.account === 'string' ? { account: body.account } : {}), ...(Number.isNaN(made) ? {} : { endsMs: made + REQUEST_LIFETIME_MS }) };
  } catch { return { keyRequest: false }; }
}

/** @internal */
export function askingKind(kind: glue.AccountMemberKind): DeviceAsking['kind'] | undefined {
  switch (kind) {
    case glue.AccountMemberKind.Device: return 'device';
    case glue.AccountMemberKind.App: return 'app';
    case glue.AccountMemberKind.Agent: return 'agent';
    default: return undefined;
  }
}

interface AskedRecord { namespace: string; access: 'read' | 'write' | 'propose'; kinds?: string[] }
/** What Let a Device In can give: what its screen says, and the limits a request puts on itself. */
const GIVEN = new Set(['records', 'services', 'expires', 'writes', 'conditions']);
/** What is never given here, and said to be left out. */
const WITHHELD = new Set(['depth', 'serves', 'import']);
const RECORD_FIELDS = new Set(['namespace', 'access', 'kinds']);
/**
 * What a request asks for, as its screen lists it. Nothing for terms this version doesn't know all of: one of them may be a
 * limit, and then leaving it out would give more than was asked.
 */
export function askedTerms(termsJson: string): { records: AskedRecord[]; services: ServiceTerms[]; more: boolean; endsMs?: number } | undefined {
  let terms: Record<string, unknown>;
  try { terms = JSON.parse(termsJson) as Record<string, unknown>; } catch { return undefined; }
  if (typeof terms !== 'object' || terms === null || !Object.keys(terms).every(k => GIVEN.has(k) || WITHHELD.has(k))) return undefined;
  const records = (terms.records ?? []) as AskedRecord[];
  if (!Array.isArray(records) || !records.every(r => typeof r === 'object' && r !== null && typeof r.namespace === 'string'
    && ['read', 'write', 'propose'].includes(r.access) && Object.keys(r).every(k => RECORD_FIELDS.has(k)))) return undefined;
  const services = requestedServices(termsJson);
  const ends = terms.expires === undefined ? undefined : Date.parse(String(terms.expires));
  if (Number.isNaN(ends)) return undefined;
  // Sessions sign only for services, so `depth` asks for nothing without them.
  const more = Object.entries(terms).some(([k, v]) => WITHHELD.has(k) && (k !== 'depth' || (v !== 0 && services.length > 0)));
  return { records, services, more, ...(ends === undefined ? {} : { endsMs: ends }) };
}

function askedOperations(records: readonly AskedRecord[]): AskedOperations[] {
  return records.filter(r => r.access !== 'read').map(r => {
    const defaults = glue.account_agent_default_kinds(r.namespace, r.access);
    const kinds = r.kinds ?? [];
    return { namespace: r.namespace, suggests: r.access === 'propose', usual: kinds.filter(k => defaults.includes(k)), extra: kinds.filter(k => !defaults.includes(k)) };
  });
}

/**
 * What Let a Device In grants: the request's records with their limits, of its services exactly `services`, and an end no
 * later than it asked for. Nothing else a request can ask for. One the request doesn't hold, or a grant of nothing, is
 * `invalidCommand`.
 */
export function letInTerms(requestTerms: string, services: readonly ServiceTerms[], endsMs?: number): string {
  const asked = askedTerms(requestTerms);
  if (!asked) throw new SessionError('invalidCommand');
  const given = Object.fromEntries(Object.entries(JSON.parse(requestTerms) as Record<string, unknown>).filter(([k]) => GIVEN.has(k)));
  return narrowedTerms(canonicalJson(given), {
    services: [...services], ...(asked.records.length === 0 ? {} : { records: asked.records.map(r => r.namespace) }),
    ...(endsMs === undefined ? {} : { expires: glue.account_format_date(BigInt(Math.floor(endsMs))) }),
  });
}
