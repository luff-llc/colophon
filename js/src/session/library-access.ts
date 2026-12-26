/**
 * What the apps and agents in the library may do, for the screens that list and change it (Swift's `access`,
 * `renewalReview`, `giveAccessAgain`, `changeAccess` and `removeAccess`). Access only grows here: to give less, remove it
 * and let it in again. Every change begins with `review`, and is signed only while the grant is still the one that was
 * reviewed: a new end gives back everything in it, what it signs for too, so the person has to have seen all of that.
 */
import { HomeTransportError, SessionError } from './errors.js';
import { NO_END_MS, type MemberAccess } from './library-devices.js';
import type { LibraryFlow } from './library-flow.js';
import type { AccountMember } from './records.js';
import type { LibraryRenewal } from './types.js';
import { glue } from './wasm.js';

export interface LibraryAppAccess extends MemberAccess {
  readonly isAgent: boolean;
  /** This app itself, in this browser. */
  readonly isThisDevice: boolean;
  /** Its access is over. It stays listed, so that the person sees when it ended and can give it again. */
  readonly hasEnded: boolean;
}
/** A new end, in milliseconds. `null`: until someone removes it. */
export type AccessEnd = number | null;
/**
 * `waiting`: signed, and in force once the library's own delay is over. `reviewAgain`: nothing was signed, read it again.
 * `unconfirmed`: it may have been signed, but whether it stands isn't known yet.
 */
export type RenewalResult = 'confirmed' | 'waiting' | 'reviewAgain' | 'unconfirmed';

export class LibraryAccess {
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}
  private get session() { return this.flow.session; }

  /** The apps and agents that were let in and not removed, those whose access ended too. */
  get rows(): LibraryAppAccess[] {
    const { flow, session } = this, { App, Agent } = glue.AccountMemberKind;
    return session.members.filter(m => (m.kind === App || m.kind === Agent) && m.revokedAt === undefined && !m.provisional).map((member): LibraryAppAccess => {
      const access = flow.devices.accessOf(member), hasEnded = access.endsMs !== undefined && access.endsMs < flow.now;
      // What it signs for is read from what a new end would give back: it signs for nothing now.
      return { ...access, ...(hasEnded ? { services: [] } : {}), isAgent: member.kind === Agent, isThisDevice: member.id === session.memberId, hasEnded };
    });
  }

  /**
   * The whole grant of a listed device, app or agent, to show before it is changed: while its access is over, what a new
   * end gives back. Undefined when the row isn't current any more, or when it has conditions that can't be shown here.
   */
  async review(shown: MemberAccess): Promise<LibraryRenewal | undefined> {
    const { session, flow } = this, { context } = session;
    if (!session.hasUsableContent) return undefined;
    const review = await session.worker.renewalReview(shown.id).catch(() => undefined);
    const member = this.member(shown.id);
    if (!review || !member || session.context !== context || review.account !== session.libraryId) return undefined;
    const now = flow.devices.accessOf(member);
    return String(review.since) === shown.since && now.since === shown.since && now.name === shown.name && now.endsMs === shown.endsMs && endOf(review.expires) === shown.endsMs ? review : undefined;
  }

  /** Give Access Again: `review` until `ends`, with everything in it. Only as reviewed: otherwise `reviewAgain`. */
  async giveAgain(review: LibraryRenewal, ends: AccessEnd): Promise<RenewalResult> {
    let outcome: RenewalResult = 'reviewAgain';
    await this.flow.step(async () => {
      const { flow, session } = this;
      await this.ready(review);
      if (review.records.length + review.services.length === 0) throw new SessionError('staleRevision');
      const expiresMs = this.newEnd(review, ends);
      if (expiresMs === undefined) return;
      outcome = 'unconfirmed';
      await session.changeAccess(review, { expiresMs });
      if (session.homesConfigured && !await session.syncNow()) return flow.set({ notice: { kind: 'notSyncing' } });
      if (this.sayWaiting(review)) { outcome = 'waiting'; return; }
      const now = await session.worker.renewalReview(review.member);
      if (!sameGrant(now, review) || Math.abs((now.expires ?? NO_END_MS) - expiresMs) >= 1000) throw new SessionError('staleRevision');
      outcome = 'confirmed';
    });
    return outcome;
  }

  /** Gives access that hasn't ended a later end. */
  async change(review: LibraryRenewal, { ends }: { ends?: AccessEnd }): Promise<void> {
    await this.flow.step(async () => {
      const { flow, session } = this;
      await this.ready(review);
      if (review.expires !== null && review.expires < flow.now) throw new SessionError('staleRevision');
      const keepsEnd = ends === undefined || (ends ?? undefined) === endOf(review.expires);
      if (keepsEnd) return;
      const expiresMs = this.newEnd(review, ends);
      if (expiresMs === undefined) return;
      await session.changeAccess(review, { expiresMs });
      await flow.send();
      this.sayWaiting(review);
    });
  }

  /** Removes an app or agent. It keeps what it already read. */
  async remove(shown: LibraryAppAccess): Promise<void> {
    await this.flow.step(async () => {
      const row = this.rows.find(r => r.id === shown.id);
      if (!row || row.isThisDevice) throw new SessionError('invalidCommand');
      if (!this.flow.canChangeKeys) return this.flow.set({ notice: { kind: 'cannotChangeKeys' } });
      if (row.since !== shown.since) throw new SessionError('staleRevision');
      await this.flow.putOut(row.id);
    });
  }

  private member(id: string): AccountMember | undefined { return this.session.members.find(m => m.id === id && m.revokedAt === undefined && !m.provisional && !m.home); }
  /** The library is current and the grant is still the reviewed one, or nothing goes on. */
  private async ready(review: LibraryRenewal): Promise<void> {
    const { flow, session } = this;
    if (!flow.canChangeKeys) throw new SessionError('ownerRequired');
    if (review.account !== session.libraryId || review.member === session.memberId || !this.member(review.member)) throw new SessionError('staleRevision');
    if (session.homesConfigured && !await session.syncNow()) throw new HomeTransportError('offline', 'the homes were not reached');
    if (JSON.stringify(await session.worker.renewalReview(review.member)) !== JSON.stringify(review)) throw new SessionError('staleRevision');
  }
  /** The end to sign, or undefined with a notice when the library's rules allow none so late. */
  private newEnd(review: LibraryRenewal, ends: AccessEnd): number | undefined {
    const expiresMs = ends ?? NO_END_MS;
    if (review.limit !== null && expiresMs > review.limit) { this.flow.set({ notice: { kind: 'accessLimited', name: nameOf(review), untilMs: review.limit } }); return undefined; }
    if (expiresMs <= this.flow.now || expiresMs <= (review.expires ?? NO_END_MS)) throw new SessionError('invalidCommand');
    return expiresMs;
  }
  private sayWaiting(review: LibraryRenewal): boolean {
    const change = this.session.notices.waiting.filter(w => w.widens.includes(review.member)).at(-1);
    if (change) this.flow.set({ notice: { kind: 'accessWaiting', name: nameOf(review), ...(change.recorded ? { dueMs: Number(change.dueMs) } : {}) } });
    return change !== undefined;
  }
}
const nameOf = (review: LibraryRenewal): string => (review.name ? glue.account_shown_name(review.name) : undefined) ?? 'a device, app or agent without a name';
const endOf = (ms: number | null): number | undefined => ms === null || ms >= NO_END_MS ? undefined : ms;
/** The same access, whatever its end: a new end moves that, and the library's own limit with it. */
const sameGrant = (a: LibraryRenewal, b: LibraryRenewal): boolean => {
  const grant = ({ account, member, name, since, records, services, remaining }: LibraryRenewal): string => JSON.stringify([account, member, name, since, records, services, remaining]);
  return grant(a) === grant(b);
};
