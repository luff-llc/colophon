/**
 * Bringing another library in, as one journey (`library.journey`), for a page that holds two libraries: `earlier`, where
 * the app's records are, and `kept`, the one this device belongs to. The twin of what the Swift and Kotlin
 * `DeviceLibraryFlow` do after a second library is found. The core decides the step (`device_journey_step`) from the kept
 * library's history and this device's recorded decisions; this drives the two sessions through it.
 *
 * The app keeps working on `earlier` until every record is in `kept`: read `working` for the session to use. Closing the
 * earlier library is done from an app or the command line.
 */
import { blobData, sealBlob } from './blobs.js';
import { keepPairDecisions, noDecisions, pairDecisions, workingSide, type LibraryPair, type PairDecisions } from './decisions.js';
import { HomeTransportError, SessionError } from './errors.js';
import { mergeOffer, type KeptBecause, type MergeOffer, type MergeSummary, type NamedLibrary } from './found.js';
import { base64url, keyIdOf, type AsyncKeyProvider } from './keys.js';
import type { PrivateStore } from './private.js';
import { reasonFor, type LibraryReason } from './reasons.js';
import type { AccountMember, Controller, RequestInfo } from './records.js';
import type { LibraryJob } from './scheduler.js';
import { ColophonSession } from './session.js';
import type { WaitingChange } from './types.js';
import { withEntropy } from './secrets.js';
import { glue, isAccountFault, plain } from './wasm.js';
import { canonicalJson } from './worker.js';

export type ApprovalRoute = { kind: 'thisDevice' | 'passkey' } | { kind: 'anotherDevice'; names: string[] };
/** Where the journey is, as the core says it. */
export type JourneyStep =
  | { kind: 'found' | 'notNow' | 'separate' | 'bringing' | 'broughtIn' }
  | { kind: 'approval'; route: ApprovalRoute; expired: boolean; finishing: boolean }
  /** Approved: the safety period runs until `dueMs`. `finishOn`: the devices that finish it, when this one can't. */
  | { kind: 'waiting'; dueMs: number; finishOn: string[] };
/** What would come in, as the core's preview counts it. */
export interface BringInPlan {
  /** Changes per collection. */
  counts: Record<string, number>;
  /** Things a person counts, per collection and category. */
  items: Record<string, Record<string, number>>;
  keptItems: Record<string, Record<string, number>>;
  itemsPresentInBoth: number;
  conflictsExpected?: number;
  /** How the things that both hold come together: the newest change of each stands. */
  merge?: MergeSummary;
  alreadyImported: number;
  everythingIn: boolean;
  canBringIn: boolean;
  /** Things that can't come along, per collection and kind. */
  leftBehind: { namespace: string; kind: string; count: number }[];
  /** Collections this device needs the kept library's permission to add to. */
  needsAccess: string[];
  blockers: string[];
  review?: string;
  /** The plan as the engine wrote it, which the core decides the step from. */
  engine: unknown;
}
export interface JourneyState {
  step: JourneyStep;
  plan?: BringInPlan;
  /** The library the app works on now. */
  working: 'earlier' | 'kept';
  /** What the key's device approves with: `colophon approve <code>`. */
  code?: string;
  /** The records are being taken out again and the kept library stays open until that is done. */
  returnPending: boolean;
  failure?: LibraryReason;
  busy: boolean;
}
/** What the app knows of the two libraries, for {@link LibraryJourney.offer}. */
export interface OfferNames {
  earlier: NamedLibrary;
  kept: NamedLibrary;
  /** Why the kept one stays, as `findLibraries` gave it. */
  because: KeptBecause;
  /** The apps here that go on with the kept one. */
  apps?: string[];
  /** The person came for this, from the page's settings: what they turned down before is offered again. */
  asked?: boolean;
  /** When a waiting one goes on, mid-sentence ("tomorrow at 9:14"). */
  when?: string;
}
export interface JourneyOptions {
  earlier: ColophonSession;
  /** This page's member here must be a device (`memberKind`), not an app: only a device may be given leave to bring records in. */
  kept: ColophonSession;
  /** The app's collections. */
  namespaces: string[];
  /** The key that adds the records, kept by the page under `scope` (`WebCryptoKeyProvider.openOrCreate`). It gets access for the bring-in only. */
  importKey(scope: string): Promise<AsyncKeyProvider>;
  /** What the kept library's keys see the request as ("Sepia on the web"). */
  label: string;
}
interface ImportRequest { state: 'pending' | 'needsOwner' | 'finishing' | 'ended'; dueMs: number | null }
interface Access { spaces: string[]; request?: ImportRequest; code?: string; importer?: ColophonSession }
/** The reviewed removal of what was brought in. */
export interface TakeOutPlan { counts: Record<string, number>; review: string }

const DAY_MS = 86_400_000;
const PASSES = 64;

class ReviewChanged extends Error {}
/** The home of one of the two libraries didn't answer. */
class HomeUnreachable extends Error { constructor(readonly side: 'earlier' | 'kept') { super(`the ${side} library's home did not answer`); } }

const total = (counts: Record<string, number>): number => Object.values(counts).reduce((sum, n) => sum + n, 0);

export class LibraryJourney {
  readonly pair: LibraryPair;
  private current: JourneyState = { step: { kind: 'found' }, working: 'earlier', returnPending: false, busy: false };
  private readonly listeners = new Set<(state: JourneyState) => void>();
  private held: PairDecisions | undefined;
  private tail: Promise<unknown> = Promise.resolve();
  private readonly job: LibraryJob;
  private readonly importers = new Map<string, ColophonSession>();

  constructor(private readonly options: JourneyOptions) {
    const source = options.earlier.libraryId, kept = options.kept.libraryId;
    if (source === undefined || kept === undefined || source === kept) throw new SessionError('notReady');
    this.pair = { source, kept };
    // A return to the page, the network, a home's word or the end of the safety period asks again: there is no poll.
    this.job = options.kept.scheduler.register('journey', ['foreground', 'networkChange', 'homeEvent'], async () => {
      if (this.current.step.kind === 'approval' || this.current.step.kind === 'waiting' || this.current.step.kind === 'bringing') await this.check().catch(() => {});
      return undefined;
    });
  }

  get state(): JourneyState { return this.current; }
  /** The session the app reads and writes. */
  get working(): ColophonSession { return this.current.working === 'kept' ? this.options.kept : this.options.earlier; }
  subscribe(listener: (state: JourneyState) => void): () => void { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; }
  /** Stops watching. The two sessions stay the app's. */
  close(): void {
    this.options.kept.scheduler.remove(this.job);
    for (const importer of this.importers.values()) importer.shutdown();
    this.importers.clear();
  }

  /** Reads both libraries again and moves to the step their history gives. Resumes a confirmed bring-in by itself. */
  check(): Promise<JourneyState> {
    return this.step(async () => {
      const { access, plan } = await this.look();
      if (this.current.step.kind !== 'bringing') return;
      // Nobody is looking: go on only where nothing the person was not told of would happen.
      // What both hold comes together by the rules they said yes to; only what stays behind may be news.
      if (plan.canBringIn && !this.decisions.bringing && (this.decisions.choice !== 'bringIn' || plan.leftBehind.length > 0)) return;
      await this.copy(plan, access);
    });
  }
  /** The one screen that asks about these two, with every word on it, or `undefined` before the first `check`. `form: 'quiet'`: show nothing. */
  offer(names: OfferNames): MergeOffer | undefined {
    const { plan } = this.current;
    return plan && mergeOffer({ ...names, apps: names.apps ?? [], plan: plan.engine, ...this.facts() });
  }
  /** Not Now: the app stays on its earlier library, writable. */
  notNow(): Promise<JourneyState> { return this.choose({ ...noDecisions, choice: 'notNow', working: 'earlier' }); }
  /** Keep Them Separate, and the library to work on. */
  keepSeparate(working: 'earlier' | 'kept'): Promise<JourneyState> { return this.choose({ ...noDecisions, choice: 'separate', working }); }
  /**
   * Bring Them In, after the person saw `reviewed` (`state.plan`): asks the kept library for permission where this device
   * needs it, and copies the records once it has it. Refused (`libraryChanged`) if what would happen is no longer that.
   */
  bringIn(reviewed: BringInPlan): Promise<JourneyState> {
    return this.step(async () => {
      let { access, plan } = await this.look();
      if (!sameReview(plan, reviewed)) throw new ReviewChanged();
      if (!plan.canBringIn && !this.canFinish(plan) && plan.needsAccess.length > 0) {
        await this.requestAccess(access);
        await this.keep({ ...this.decisions, choice: 'bringIn', working: 'earlier' });
        ({ access, plan } = await this.look());
        if (this.current.step.kind !== 'bringing') return;
      }
      await this.copy(plan, access);
    });
  }

  /** What Take Them Out Again would remove, for the person to confirm. */
  async takeOutPlan(): Promise<TakeOutPlan> {
    await this.sync('kept');
    return JSON.parse(this.options.kept.worker.requireEngine().run(e => e.take_back_plan_json(this.pair.source))) as TakeOutPlan;
  }
  /** Takes the brought-in records out of the kept library and returns to the earlier one, once that reached the home. */
  takeOut(reviewed: TakeOutPlan): Promise<JourneyState> {
    return this.step(async () => {
      const { kept } = this.options;
      await this.sync('earlier'); await this.sync('kept');
      const before = this.decisions;
      const read = (): TakeOutPlan => JSON.parse(kept.worker.requireEngine().run(e => e.take_back_plan_json(this.pair.source))) as TakeOutPlan;
      let plan = read();
      if (total(plan.counts) > 0) {
        if (plan.review !== reviewed.review) throw new ReviewChanged();
        if (!Object.keys(plan.counts).every(space => kept.worker.writes(space))) throw new SessionError('invalidCommand', { message: 'This app needs write access to all the items it would remove.' });
        // Still brought in until everything is out: a page that closes here opens the kept library and finishes.
        await this.keep({ choice: 'notNow', working: 'earlier', bringing: false, broughtIn: true });
        this.set({ returnPending: true });
        for (let space = Object.keys(plan.counts).sort()[0]; space !== undefined; space = Object.keys(plan.counts).sort()[0]) {
          const left = plan.counts[space]!, taking = space;
          await kept.worker.memberAction(e => withEntropy(32, entropy => e.begin_take_back(taking, this.pair.source, entropy)));
          plan = read();
          if ((plan.counts[taking] ?? 0) >= left) throw new SessionError('invalidCommand', { message: 'Some of the items could not be taken out.' });
        }
      } else if (!before.broughtIn || before.working !== 'earlier') throw new ReviewChanged();
      await kept.refresh();
      await this.sync('kept');
      await this.keep({ choice: 'notNow', working: 'earlier', bringing: false, broughtIn: false });
      this.set({ returnPending: false, working: 'earlier', step: { kind: 'notNow' } });
    });
  }

  // Reading

  private get decisions(): PairDecisions { return this.held ?? noDecisions; }
  private async keep(decisions: PairDecisions): Promise<void> {
    // A kept library that doesn't take them holds nothing of them: they last as long as this page.
    this.held = decisions;
    await keepPairDecisions(this.options.kept, this.pair, decisions);
  }
  private choose(decisions: PairDecisions): Promise<JourneyState> {
    return this.step(async () => { await this.keep(decisions); this.place(); });
  }

  private async look(): Promise<{ access: Access; plan: BringInPlan }> {
    await this.sync('earlier'); await this.sync('kept');
    this.held = await pairDecisions(this.options.kept, this.pair) ?? this.held;
    const access = await this.access();
    const plan = this.plan(access);
    this.set({ plan, code: access.code });
    this.place(access.request);
    return { access, plan };
  }
  /** Moves `state` to the step the core gives for what is known now. */
  private place(request?: ImportRequest): void {
    this.request = request;
    const { kept } = this.options;
    const { plan } = this.current;
    const decisions = this.decisions, facts = this.facts();
    const { step } = JSON.parse(glue.device_journey_step(JSON.stringify({ plan: plan?.engine ?? null, ...facts }))) as { step: JourneyStep };
    const returnPending = decisions.broughtIn && decisions.working === 'earlier';
    this.set({ step, returnPending, working: returnPending ? 'kept' : workingSide(decisions) });
    if (step.kind === 'waiting') kept.scheduler.wake(this.job, step.dueMs - facts.nowMs + 1000, { inBackground: true, replace: true });
  }
  private request: ImportRequest | undefined;
  /** What the core decides from, beside the plan. */
  private facts() {
    const keys = plain<Controller[]>(this.options.kept.worker.requireEngine().run(e => e.controllers())).filter(c => c.roles.includes(glue.ControllerRole.Control) && !c.suspended && !c.provisional);
    const own = this.controllerId;
    const thisDeviceIsKey = keys.some(k => k.id === own && k.hasSlot && k.form !== glue.SignForm.Webauthn), passkeyIsKey = keys.some(k => k.id === own && k.hasSlot && k.form === glue.SignForm.Webauthn);
    return {
      decisions: this.decisions, importRequest: this.request ?? null, needsCatalog: false, nowMs: this.now(),
      keys: { thisDeviceIsKey, passkeyIsKey, keyDevices: keys.filter(k => k.form !== glue.SignForm.Webauthn && k.id !== own).map(k => k.label) },
    };
  }
  private controllerId: string | undefined;

  private engines<T>(access: Access, body: (from: glue.AccountEngine, into: glue.AccountEngine) => T): T {
    const into = access.importer ?? this.options.kept;
    return this.options.earlier.worker.requireEngine().run(from => into.worker.requireEngine().run(kept => body(from, kept)));
  }
  private plan(access: Access): BringInPlan {
    return bringInPlan(this.engines(access, (from, into) => from.bring_in_plan_json(into, [...access.spaces])));
  }

  /** Exchanges until a pass ends without stopping short, as a large library needs. */
  private async sync(side: 'earlier' | 'kept', session = this.options[side]): Promise<void> {
    await session.restore();
    if (session.homesConfigured) {
      let result = await session.syncNow({ maxPasses: 4 });
      for (let n = 1; result.ok && result.more && n < PASSES; n++) result = await session.syncNow({ maxPasses: 4 });
      if (!result.ok || session.homeFaults.some(f => f.fault.kind !== glue.ExchangeFaultKind.More) || session.homeIssues.length > 0) throw new HomeUnreachable(side);
    }
    if (!session.hasUsableContent) throw new SessionError('notReady');
  }

  // Permission

  /** Whether this device may add the records now: by its own access, or by the key the kept library let in for this. */
  private async access(): Promise<Access> {
    const { kept } = this.options;
    const owner = kept.worker.ownerController;
    this.controllerId ??= owner ? await keyIdOf(owner) : undefined;
    const all: Access = { spaces: [...this.options.namespaces].sort() };
    const needed = this.plan(all).needsAccess;
    if (needed.length === 0) return all;
    const spaces = [...needed].sort();
    const key = await this.options.importKey(this.scope(spaces));
    const id = await keyIdOf(key);
    const raw = kept.worker.stored(requestPath(id));
    if (!raw) return all;
    if (this.checked(raw, spaces) !== id) throw new ReviewChanged();
    const member = kept.members.find(m => m.id === id);
    if (member && usable(member, this.now()) && !this.owed(id)) {
      const importer = await this.importer(id, key, spaces);
      if (importer.hasUsableContent) return { spaces, importer };
    }
    if (member && !usable(member, this.now())) return { ...all, request: { state: 'ended', dueMs: null } };
    const pending = waitingFor(kept, id);
    const own = this.canApprove();
    if (own && !pending && !member) return all;
    return { ...all, request: { state: pending ? 'pending' : member ? 'finishing' : 'needsOwner', dueMs: pending ? Number(pending.dueMs) : null },
      ...(own || kept.memberId === undefined ? {} : { code: base64url(new TextEncoder().encode(canonicalJson({ bringIn: 1, for: kept.memberId, request: base64url(raw) }))) }) };
  }
  private scope(spaces: string[]): string { return `bring-in.${this.pair.source}.${this.pair.kept}.${base64url(new TextEncoder().encode(spaces.join('\n')))}`; }
  /** A key this device holds, with a lock of its own in the kept library, can sign the permission. */
  private canApprove(): boolean {
    return this.controllerId !== undefined && plain<Controller[]>(this.options.kept.worker.requireEngine().run(e => e.controllers()))
      .some(c => c.id === this.controllerId && !c.suspended && !c.provisional && c.hasSlot && c.roles.includes(glue.ControllerRole.Control));
  }
  /** The importer's member is in, but the keys it reads with have not reached it. */
  private owed(id: string): boolean { return this.options.kept.notices.owed.some(o => o.member === id && !o.provisional); }
  /** The member a saved request asks for, checked to be exactly this bring-in's. */
  private checked(raw: Uint8Array, spaces: string[]): string {
    const info = plain<RequestInfo>(glue.account_request_info(raw));
    if (info.kind !== glue.AccountMemberKind.Device || info.termsJson !== importTerms(spaces)) throw new ReviewChanged();
    return info.member;
  }

  /** Saves this device's request once and, when a key here can approve it, signs it. */
  private async requestAccess(access: Access): Promise<void> {
    const { kept } = this.options;
    const spaces = [...this.plan({ spaces: access.spaces }).needsAccess].sort();
    // Already approved and waiting out its delay: nothing to sign again.
    if (access.request?.state === 'pending' && (access.request.dueMs ?? 0) > this.now()) return;
    const scope = new Set(kept.worker.requireEngine().run(e => e.combine_import_scope()));
    if (!spaces.every(space => scope.has(space))) throw new SessionError('invalidCommand', { message: 'The kept library can’t take some of these items.' });
    const key = await this.options.importKey(this.scope(spaces));
    const id = await keyIdOf(key);
    let raw = kept.worker.stored(requestPath(id));
    if (!raw) {
      raw = await this.signRequest(key, spaces);
      await kept.worker.storage.write([{ path: requestPath(id), bytes: raw }]);
    }
    if (this.checked(raw, spaces) !== id) throw new ReviewChanged();
    if (!this.canApprove() || access.request?.state === 'finishing') return;
    const pending = waitingFor(kept, id);
    if (pending) {
      if (pending.recorded && Number(pending.dueMs) <= this.now()) await kept.enactChange(pending.id);
    } else if (!kept.members.some(m => m.id === id)) {
      const delay = (JSON.parse(kept.worker.requireEngine().run(e => e.law_show_json())) as { law?: { amendDelay?: number } }).law?.amendDelay ?? 0;
      const terms = canonicalJson({ records: spaces.map(namespace => ({ namespace, access: 'write' })), import: true, expires: glue.account_format_date(BigInt(Math.floor(this.now() + delay * 1000 + 7 * DAY_MS))) });
      const scanned = await kept.scanRequest(raw);
      await kept.approve(scanned.request, scanned.pairing, terms);
    }
    await this.sync('kept');
  }
  private async signRequest(key: AsyncKeyProvider, spaces: string[]): Promise<Uint8Array> {
    const keys = await key.publicKeys();
    const request = glue.AccountRequest.prepare(new glue.RequestSpec(this.pair.kept, keys.signing, keys.agreement, this.options.label, glue.AccountMemberKind.Device,
      importTerms(spaces), glue.account_format_date(BigInt(Math.floor(this.now() - 1000))), undefined, undefined, []));
    try {
      const step = plain<{ body: Uint8Array }>(request.step());
      return plain<RequestInfo>(request.finish(new glue.Signature(await key.sign(step.body), undefined, undefined))).raw;
    } finally { try { request.free(); } catch { /* consumed */ } }
  }
  /** A session of the kept library under the key let in for this bring-in. */
  private async importer(id: string, key: AsyncKeyProvider, spaces: string[]): Promise<ColophonSession> {
    const base = this.options.kept.worker.configuration;
    let importer = this.importers.get(id);
    if (!importer) {
      importer = new ColophonSession({ memberLabel: this.options.label, memberKind: glue.AccountMemberKind.Device, namespaces: spaces, access: ['read', 'write'],
        medium: base.medium, privateStore: under(`bring-in-${id}-`, base.privateStore), keys: key, homes: base.homes, createWithoutHome: true, deviceSecrets: base.deviceSecrets,
        now: base.now, scheduler: base.scheduler ?? this.options.kept.scheduler });
      this.importers.set(id, importer);
      await importer.restore();
      importer.stopSync();
    } else await importer.refresh();
    return importer;
  }

  // Copying

  private canFinish(plan: BringInPlan): boolean { return this.decisions.choice === 'bringIn' && this.decisions.bringing && plan.alreadyImported > 0 && plan.everythingIn; }

  private async copy(reviewed: BringInPlan, access: Access): Promise<void> {
    if (!reviewed.canBringIn && !reviewed.everythingIn) throw new SessionError('invalidCommand', { message: 'Some of the items can’t be brought in.' });
    // Recorded before the first write: a copy that stops resumes on the library the app was using.
    await this.keep({ ...this.decisions, choice: 'bringIn', bringing: true, working: 'earlier' });
    this.set({ step: { kind: 'bringing' } });
    const { earlier, kept } = this.options;
    const target = access.importer ?? kept;
    // Records still arrive in the earlier library while the app uses it: copy what is new until nothing is.
    for (let round = 0; ; round++) {
      const plan = this.plan(access);
      if (!plan.canBringIn) {
        if (!plan.everythingIn) throw new SessionError('invalidCommand', { message: 'Some of the items can’t be brought in.' });
        break;
      }
      if (round > 16 || !mayContinue(plan, reviewed, round > 0)) throw new ReviewChanged();
      const batches = JSON.parse(this.engines(access, (from, into) => from.bring_in_batches_json(into, [...access.spaces]))) as [string, Batch][];
      await this.add(batches, target);
      // Before any of it is sent, so that no other device sees an older word come back.
      await this.settle(target);
      await this.sync('kept', target);
      await earlier.refresh(); await target.refresh();
    }
    // A copy that stopped right before this has it left.
    if (await this.settle(target)) await this.sync('kept', target);
    await this.keep({ choice: 'bringIn', bringing: false, broughtIn: true, working: 'kept' });
    await kept.refresh();
    await this.sync('kept');
    this.set({ step: { kind: 'broughtIn' }, working: 'kept' });
  }
  private async add(batches: [string, Batch][], target: ColophonSession): Promise<void> {
    for (const [space, batch] of batches) {
      const json = canonicalJson(await this.withFiles(batch, space, target));
      await target.worker.memberAction(e => withEntropy(32, entropy => e.begin_import(space, json, entropy)));
      if (!target.worker.requireEngine().run(e => e.has_import(space, json))) throw new SessionError('invalidCommand', { message: 'Some of the items can’t be brought in.' });
    }
  }
  /** Where both libraries say something about one thing, the newest change stands. Says whether that took anything. */
  private async settle(target: ColophonSession): Promise<boolean> {
    for (let round = 0; round < 8; round++) {
      const batches = JSON.parse(target.worker.requireEngine().run(e => e.to_settle_json(this.pair.source))) as [string, Batch][];
      if (batches.length === 0) return round > 0;
      await this.add(batches, target);
    }
    return true;
  }
  /** Files travel sealed for the kept library: each one a batch publishes is opened from the earlier library and sealed again. */
  private async withFiles(batch: Batch, space: string, target: ColophonSession): Promise<Batch> {
    const children = [];
    for (const child of batch.children) {
      const manifest = child.payload.manifest as { descriptor?: { digest: string; mediaType: string } } | undefined;
      if (child.kind !== 'colophon.blobPublish' || !manifest?.descriptor) { children.push(child); continue; }
      const { digest, mediaType } = manifest.descriptor;
      const data = await blobData(this.options.earlier, space, digest, Number.MAX_SAFE_INTEGER);
      children.push({ ...child, payload: { ...child.payload, manifest: JSON.parse(await sealBlob(target, data, space, mediaType)) as unknown } });
    }
    return { ...batch, children };
  }

  // One step at a time

  private now(): number { return (this.options.kept.worker.configuration.now ?? Date.now)(); }
  private set(change: Partial<JourneyState>): void {
    this.current = { ...this.current, ...change };
    for (const listener of [...this.listeners]) { try { listener(this.current); } catch { /* a listener's failure is its own */ } }
  }
  private step(body: () => Promise<void>): Promise<JourneyState> {
    const run = this.tail.then(async () => {
      this.set({ busy: true, failure: undefined });
      try { await body(); } catch (error) {
        if (error instanceof ReviewChanged && this.decisions.bringing) { await this.keep({ ...this.decisions, choice: 'notNow', bringing: false }); this.set({ step: { kind: 'notNow' } }); }
        this.set({ failure: journeyFailure(error) });
      } finally { this.set({ busy: false }); }
      return this.current;
    });
    this.tail = run.catch(() => {});
    return run;
  }
}

interface Batch { children: { kind: string; payload: Record<string, unknown> }[] }
const requestPath = (id: string): string => `requests/bring-in/${id}.json`;
const importTerms = (spaces: string[]): string => canonicalJson({ records: spaces.map(namespace => ({ namespace, access: 'write' })) });
const usable = (member: AccountMember, now: number): boolean => member.revokedAt === undefined && member.grant?.import === true && Number(member.expiresMs ?? 0) > now;
const waitingFor = (kept: ColophonSession, id: string): WaitingChange | undefined => kept.notices.waiting.find(change => change.admits.some(m => m.id === id));

function journeyFailure(error: unknown): LibraryReason {
  if (error instanceof HomeUnreachable) return { code: error.side === 'earlier' ? 'earlierHomeUnreachable' : 'keptHomeUnreachable' };
  if (error instanceof HomeTransportError) return { code: 'keptHomeUnreachable' };
  if (error instanceof ReviewChanged) return { code: 'libraryChanged' };
  if (isAccountFault(error) || error instanceof SessionError) return error instanceof SessionError && error.code === 'staleRevision' ? { code: 'libraryChanged' } : { code: 'bringInStopped' };
  return reasonFor(error);
}
/** What the person saw is still what would happen. */
const sameReview = (a: BringInPlan, b: BringInPlan): boolean => a.review === b.review || shown(a) === shown(b);
const shown = (p: BringInPlan): string => canonicalJson([p.counts, p.items, p.keptItems, p.itemsPresentInBoth, p.conflictsExpected ?? null, p.leftBehind, p.alreadyImported, p.canBringIn]);
/** More records may arrive during a copy, and it lowers what is left to match. It never goes on over a new warning. */
function mayContinue(plan: BringInPlan, reviewed: BringInPlan, copying: boolean): boolean {
  if (canonicalJson(plan.leftBehind) !== canonicalJson(reviewed.leftBehind)) return false;
  if (!copying) return plan.itemsPresentInBoth === reviewed.itemsPresentInBoth && plan.conflictsExpected === reviewed.conflictsExpected;
  return plan.itemsPresentInBoth <= reviewed.itemsPresentInBoth && (plan.conflictsExpected ?? 0) <= (reviewed.conflictsExpected ?? 0);
}

interface Issue { namespace: string; kind: string; count: number; reasons?: string[] }
function bringInPlan(json: string): BringInPlan {
  const p = JSON.parse(json) as { operations: Record<string, Record<string, number>>; items?: BringInPlan['items']; keptItems?: BringInPlan['items']; itemsPresentInBoth?: number; conflictsExpected?: number | null; merge?: MergeSummary;
    alreadyImported?: number; importAccessNamespaces?: string[]; blockers?: string[]; operationBlockers?: Issue[]; notices?: Issue[]; cantBringHere?: Record<string, Record<string, number>>; review?: string | null };
  const counts = Object.fromEntries(Object.entries(p.operations).map(([space, kinds]) => [space, total(kinds)] as const).filter(([, n]) => n > 0));
  const blockers = p.blockers ?? [], blocked = p.operationBlockers ?? [], alreadyImported = p.alreadyImported ?? 0;
  const excluded = (p.notices ?? []).filter(n => n.reasons?.some(r => r === 'declined proposal has no accepted result' || r === 'pending proposal has no accepted result'));
  const open = blockers.length === 0 && blocked.length === 0;
  return {
    engine: p, counts, items: p.items ?? {}, keptItems: p.keptItems ?? {}, itemsPresentInBoth: p.itemsPresentInBoth ?? 0, ...(typeof p.conflictsExpected === 'number' ? { conflictsExpected: p.conflictsExpected } : {}), ...(p.merge ? { merge: p.merge } : {}),
    alreadyImported, everythingIn: open && total(counts) <= alreadyImported, canBringIn: open && typeof p.review === 'string' && total(counts) > alreadyImported,
    leftBehind: [...Object.entries(p.cantBringHere ?? {}).flatMap(([namespace, kinds]) => Object.entries(kinds).map(([kind, count]) => ({ namespace, kind, count }))),
      ...[...blocked, ...excluded].map(({ namespace, kind, count }) => ({ namespace, kind, count }))],
    needsAccess: p.importAccessNamespaces ?? [], blockers, ...(typeof p.review === 'string' ? { review: p.review } : {}),
  };
}

/** The same store with every name under `prefix`: one importer's files never meet the library's own. */
function under(prefix: string, store: PrivateStore): PrivateStore {
  return { read: name => store.read(prefix + name), write: (name, bytes) => store.write(prefix + name, bytes), remove: name => store.remove(prefix + name),
    list: async start => (await store.list(prefix + start)).map(name => name.slice(prefix.length)) };
}
