/**
 * The devices and apps that wait at the library's home for an answer, for the device that answers (Swift's
 * `refreshRequests` and `dontAllow`). Whatever the home says of a request is checked here again: signed by the key it
 * names, for this library, not ended, and fit to be shown. Allowing one goes through `LetIn` and its check, since the home
 * carried it.
 */
import { HomeInboxError, declineRequest, listRequests, requestEndsMs, REQUEST_LIFETIME_MS } from './home-inbox.js';
import { base64url } from './keys.js';
import { askedTerms, askingKind, saidBy } from './let-in.js';
import type { LibraryFlow } from './library-flow.js';
import type { RequestInfo } from './records.js';
import type { LibraryJob } from './scheduler.js';
import type { ServiceTerms } from './types.js';
import { glue, plain } from './wasm.js';

/** Someone who asks to join at the library's first home, as Let a Device In lists them. */
export interface JoinRequest {
  readonly id: string;
  /** What it calls itself: its own claim, on one line. */
  readonly name: string;
  readonly kind: 'device' | 'app';
  readonly reads: readonly string[]; readonly changes: readonly string[]; readonly suggests: readonly string[];
  readonly services: readonly ServiceTerms[];
  readonly asksForMore: boolean;
  /** When the request was made and when it ends, from its own signed date. */
  readonly askedMs: number; readonly endsMs: number;
  /** The signed request, for `letIn.read(code, 'relayed')`. */
  readonly code: string;
}
export interface JoinRequests {
  readonly rows: readonly JoinRequest[];
  /**
   * How the last read went. `unread`: none finished yet. `failed`: the home didn't answer, or not with a list; `rows` is
   * what was read before, and an empty list then says nothing. `noInbox`: this home keeps none, so requests come by code
   * only. `notAllowed`: the home shows the list to a device of the library only (`memberKind: Device`).
   */
  readonly read: 'unread' | 'current' | 'failed' | 'noInbox' | 'notAllowed';
}
export const noJoinRequests: JoinRequests = Object.freeze({ rows: Object.freeze([]), read: 'unread' });

/** Reads and answers at the library's first home only, as the apps do. A request that waits at another home comes by code. */
export class JoinRequestList {
  private job: LibraryJob | undefined;
  /** Counts the answers given here: a list asked for before one doesn't bring its row back. */
  private answers = 0;
  private lastContext: string | undefined;
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}

  private get rows(): readonly JoinRequest[] { return this.flow.state.joinRequests.rows; }

  /** Reads the list now. */
  async refresh(): Promise<void> {
    const { flow } = this, { session } = flow;
    const { context } = session, { answers } = this;
    let next: JoinRequests;
    try {
      if (!session.homesConfigured) next = { rows: [], read: 'noInbox' };
      else {
        const held = await listRequests(await session.inboxCall('GET', '/requests'));
        next = { rows: held.flatMap(entry => this.row(entry) ?? []).sort((a, b) => a.askedMs - b.askedMs), read: 'current' };
      }
    } catch (error) {
      if (error instanceof HomeInboxError && error.reason === 'notFound') next = { rows: [], read: 'noInbox' };
      else {
        const kept = this.lastContext === context ? this.rows.filter(r => r.endsMs > flow.now) : [];
        next = { rows: kept, read: error instanceof HomeInboxError && error.status === 403 ? 'notAllowed' : 'failed' };
      }
    }
    // Another library, or one of these was answered here meanwhile: this list is out of date.
    if (session.context !== context) return;
    if (this.answers !== answers) return this.refresh();
    this.lastContext = context;
    flow.set({ joinRequests: Object.freeze(next) });
  }

  /** Reads the list now, when the page is shown or back online, and every `everyMs` while it is shown. Returns the function that stops it. */
  watch(everyMs = 15_000): () => void {
    this.stop();
    const { scheduler } = this.flow.session;
    const job = this.job = scheduler.register('joinRequests', ['foreground', 'networkChange'], async () => { await this.refresh(); return { afterMs: everyMs }; });
    scheduler.run(job, 'foreground');
    return () => { if (this.job === job) this.stop(); };
  }
  /** @internal */
  stop(): void { if (this.job) this.flow.session.scheduler.remove(this.job); this.job = undefined; }

  /**
   * Don't Allow, for the request the person read. The asking device or app reads it at the home. Nothing is signed into the
   * library. Nothing is declined when that very request no longer waits: the list is read again and the notice says why.
   */
  async dontAllow(request: JoinRequest): Promise<void> {
    const listed = this.rows.some(r => r.id === request.id);
    // Counts from now on, also while its check is being confirmed.
    this.flow.letIn.turnAwayFrom(request.id);
    await this.flow.step(async () => {
      if (!await this.flow.letIn.mayLetIn()) return;
      await this.flow.letIn.dropFrom(request.id);
      // Allowed or answered while this waited: that answer stands.
      if (listed && !this.rows.some(r => r.id === request.id)) return;
      const waits = await this.held(request.id);
      const outcome = waits === undefined ? 'gone' : waits !== request.code ? 'changed' : await this.decline(request.id);
      if (outcome === 'declined') return;
      // Its row leaves the list, or shows the new request, only by what the home lists now.
      await this.refresh();
      this.flow.set({ notice: { kind: outcome === 'gone' ? 'requestNoLongerWaits' : 'requestChanged', name: request.name } });
    });
  }

  /** Tells the home that the request `code` was turned down, if that very request waits there: the same device may have asked anew. @internal */
  async declineIfHeld(id: string, code: string): Promise<void> {
    if (!this.flow.session.homesConfigured) return;
    if (await this.held(id) === code) await this.decline(id);
  }
  /** The request that waits at the home under `id`, as its code. */
  private async held(id: string): Promise<string | undefined> {
    const entry = (await listRequests(await this.flow.session.inboxCall('GET', '/requests'))).find(e => e.id === id);
    return entry && base64url(entry.request);
  }
  /** It was let in: the home forgets its request. @internal */
  answered(id: string): void {
    this.answers++;
    const { joinRequests } = this.flow.state;
    if (joinRequests.rows.some(r => r.id === id)) this.flow.set({ joinRequests: Object.freeze({ ...joinRequests, rows: joinRequests.rows.filter(r => r.id !== id) }) });
  }

  private async decline(id: string): Promise<'declined' | 'gone'> {
    try { await declineRequest(await this.flow.session.inboxCall('POST', `/requests/${id}/decline`), id); } catch (error) {
      // The home holds it no more: it ended, or another device let it in. That is not this answer.
      if (error instanceof HomeInboxError && error.reason === 'notFound') return 'gone';
      throw error;
    }
    this.answered(id);
    return 'declined';
  }

  private row({ id, request }: { id: string; request: Uint8Array }): JoinRequest | undefined {
    const { session, now } = this.flow;
    let info: RequestInfo;
    try { info = plain<RequestInfo>(glue.account_request_info(request)); } catch { return undefined; }
    const kind = askingKind(info.kind), asked = askedTerms(info.termsJson), endsMs = requestEndsMs(info.raw);
    if (info.member !== id || id === session.memberId || saidBy(info.raw).account !== session.libraryId || !asked || (kind !== 'device' && kind !== 'app')
      || endsMs === undefined || endsMs <= now || !glue.account_request_is_plain(request)) return undefined;
    const names = (access: string): string[] => asked.records.filter(r => r.access === access).map(r => r.namespace);
    return Object.freeze<JoinRequest>({ id, name: glue.account_shown_name(info.label), kind, reads: asked.records.map(r => r.namespace), changes: names('write'),
      suggests: names('propose'), services: asked.services, asksForMore: asked.more, askedMs: endsMs - REQUEST_LIFETIME_MS, endsMs, code: base64url(request) });
  }
}
