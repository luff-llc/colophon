/**
 * This browser's passkey for the library: adding one, and finishing one whose addition had to wait (Swift's `addPasskey`
 * and `finishPendingKey`). A new passkey opens the library by itself once it has a lock of its own, which only it can
 * make, so the step is kept in this browser until that is done: a reload, a closed prompt or the library's own delay
 * never leaves a half-added passkey that nobody finishes.
 *
 * A browser that was only let in can change the library too, with a passkey that is a key of it already (`use`). Its own
 * stored key is never offered for that: any script of the page could use it with nobody there (docs/js-session.md).
 */
import { HomeTransportError, KeyCustodyError, SessionError, WouldTakeBack } from './errors.js';
import { base64url, descriptorView, keyDescriptorOf, type AsyncKeyProvider, type KeyAssertion } from './keys.js';
import type { LibraryFlow, LibraryFlowNotice } from './library-flow.js';
import { PasskeyProvider, type PasskeyRegistration } from './passkey.js';
import type { Controller, KeyDescriptor } from './records.js';
import { glue } from './wasm.js';

/** A passkey made here that does not open the library by itself yet. */
export interface PendingPasskey {
  readonly id: string;
  /** What the passkey is called in the browser's own list of passkeys. */
  readonly name: string;
  /** Until when the library's rules hold it. Absent while no home has recorded the change, or when nothing holds it. */
  readonly untilMs?: number;
  /**
   * Finish Adding (`finishAdding`) can go on now: it asks for the passkey once. False while a change that this browser didn't
   * keep as its own adds it: that one is read and finished in the waiting changes (`keys.finish`) first.
   */
  readonly canFinish: boolean;
}

interface Kept {
  account: string; id: string; name: string; key: KeyDescriptor;
  /** The library had it, as a key or in a change that waits. Gone after that, someone removed it or stopped the change. */
  asked: boolean;
  /** The waiting change this browser signed to add it: the only one Finish Adding finishes. */
  change?: string;
}
const FILE = 'pending-passkey.json';
/**
 * Which of the library's passkeys the person chose here: an ID, looked up in the verified history at every start. It is a
 * hint, and proves nothing: any script of this site can write it. It says only which passkey to ask for, so that the page
 * offers what that passkey can do. The passkey itself is asked for every change, and the library takes nothing without it.
 */
const CHOSEN = 'library-passkey.json';
const bytes = (text: string): Uint8Array => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
/** Public parts only: which passkey it is, never a secret. */
const encode = ({ key, ...note }: Kept): Uint8Array => new TextEncoder().encode(JSON.stringify({ ...note,
  signing: base64url(key.signing), credential: base64url(key.credential!), rp: key.rp, origins: key.origins, authorityOrigins: key.authorityOrigins }));
function decode(data: Uint8Array): Kept | undefined {
  try {
    const n = JSON.parse(new TextDecoder().decode(data)) as { account: string; name: string; asked?: boolean; change?: string; signing: string; credential: string; rp: string; origins: string[]; authorityOrigins: string[] };
    const key: KeyDescriptor = { form: glue.SignForm.Webauthn, signing: bytes(n.signing), rp: n.rp, credential: bytes(n.credential), origins: [...n.origins], authorityOrigins: [...n.authorityOrigins] };
    return { account: n.account, name: n.name, key, asked: n.asked === true, ...(typeof n.change === 'string' ? { change: n.change } : {}), id: glue.account_key_id(key.signing) };
  } catch { return undefined; }
}

/**
 * Whether `answer` was made by `key` for `question` alone, with its person verified, at an address the library takes that
 * key's word from: the core's own check, by the rule for a key that changes the library. Throws when it wasn't.
 */
function checkAnswer(key: KeyDescriptor, question: Uint8Array, { signature, authenticatorData, clientData }: KeyAssertion): void {
  const { CheckKind, AuthorityRuleKind } = glue;
  try {
    glue.account_webauthn_check(descriptorView(key), question, signature, authenticatorData, clientData,
      new glue.WebauthnMode(CheckKind.Authority, AuthorityRuleKind.Control, true, false, [], true)).free();
  } catch (cause) { throw new KeyCustodyError('presenceFailed', 'The answer is not this passkey’s', { cause }); }
}

export class LibraryPasskeys {
  private kept: Kept | undefined;
  private chosen: { account: string; id: string } | undefined;
  private inUse = false;
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}
  private get session() { return this.flow.session; }
  private get store() { return this.session.worker.configuration.privateStore; }

  /** The passkey still being added, for a row with Finish Adding. */
  get pending(): PendingPasskey | undefined {
    const { kept, session } = this;
    if (!kept || kept.account !== session.libraryId) return undefined;
    const change = session.notices.waiting.find(w => w.addsKeys.some(k => k.id === kept.id));
    return { id: kept.id, name: kept.name, ...(change?.recorded ? { untilMs: Number(change.dueMs) } : {}),
      canFinish: this.flow.canChangeKeys && (!change || change.id === kept.change && change.recorded && Number(change.dueMs) <= this.flow.now) };
  }

  /**
   * Add Passkey: the browser makes one and it becomes a key of the library, asked for once more to prove it. `waiting`:
   * the library's rules hold it, a notice says until when, and `finishAdding` goes on after that. While one is still
   * being added this finishes that one.
   */
  add(): Promise<'added' | 'waiting' | undefined> {
    return this.flow.step(async () => {
      const { flow, session } = this, account = session.libraryId;
      if (!flow.canChangeKeys) return this.say({ kind: 'ownerAddsPasskeys' });
      if (!session.homesConfigured) return this.say({ kind: 'needsHomeFirst' });
      if (account === undefined || !session.hasUsableContent) throw new SessionError('notReady');
      await this.load();
      if (this.pending) return this.go();
      const { relyingParty } = flow;
      if (relyingParty === undefined) return this.say({ kind: 'passkeyNotMade' });
      const { context } = session;
      const name = `LUFF library, made in ${flow.words.appName}, ${new Intl.DateTimeFormat('en', { month: 'long', year: 'numeric', timeZone: 'UTC' }).format(flow.now)}`;
      let key: KeyDescriptor;
      try {
        // This page's origin, and the one the person's phone uses the passkey from.
        const origins = [...new Set([...(globalThis.location ? [globalThis.location.origin] : []), `https://${relyingParty}`])];
        key = await keyDescriptorOf(await flow.registerPasskey({ rpId: relyingParty, rpName: flow.words.appName, account, userName: name, authorityOrigins: origins }));
      } catch (error) {
        if (flow.noticeFor(error).kind === 'passkeyCancelled') throw error;
        return this.say({ kind: 'passkeyNotMade' });
      }
      if (session.context !== context) throw new SessionError('destinationChanged');
      this.kept = { account, name, key, id: glue.account_key_id(key.signing), asked: false };
      await this.store.write(FILE, encode(this.kept));
      return this.go();
    });
  }

  /** Finish Adding: asks for the passkey once, and from then on it opens the library by itself. */
  finishAdding(): Promise<'added' | 'waiting' | undefined> {
    return this.flow.step(async () => {
      if (!this.flow.canChangeKeys) return this.say({ kind: 'ownerAddsPasskeys' });
      await this.load();
      return this.pending ? this.go() : undefined;
    });
  }

  private async go(): Promise<'added' | 'waiting' | undefined> {
    const { flow, session } = this, kept = this.kept!;
    let done: boolean;
    try {
      const appointed = await session.appointKey(flow.passkey(kept.key), kept.name, kept.change, flow.leaving);
      ({ done } = appointed);
      if (appointed.change !== undefined) { kept.change = appointed.change; await this.store.write(FILE, encode(kept)); }
    } catch (error) {
      const unsupported = error instanceof KeyCustodyError && error.outcome === 'unsupportedHere';
      // Nothing was signed for it: a prompt that was closed, or a passkey that can't open a library, leaves nothing to finish.
      if ((unsupported || flow.noticeFor(error).kind === 'passkeyCancelled') && !this.isKnown(kept.id)) await this.forget(kept);
      if (unsupported) return this.say({ kind: 'passkeyNotMade' });
      if (error instanceof WouldTakeBack) return this.say({ kind: 'changeStaysWaiting' });
      if (error instanceof HomeTransportError || error instanceof SessionError && error.code === 'notReady') return this.say({ kind: 'couldNotFinish', cause: 'homeUnreachable' });
      throw error;
    }
    const sent = await session.syncNow();
    if (done) {
      await this.settle();
      if (!sent) this.say({ kind: 'notSyncing' });
      return 'added';
    }
    const change = session.notices.waiting.find(w => w.addsKeys.some(k => k.id === kept.id));
    if (change?.recorded && Number(change.dueMs) <= flow.now && change.id !== kept.change) return this.say({ kind: 'keyChangeUnread', name: kept.name });
    const until = this.pending?.untilMs;
    this.say({ kind: 'keyWaiting', name: kept.name, ...(until === undefined ? {} : { dueMs: until }) });
    return 'waiting';
  }
  private say(notice: LibraryFlowNotice): undefined { this.flow.set({ notice }); return undefined; }
  private isKnown(id: string): boolean {
    return this.session.libraryKeys.some(k => k.id === id) || this.session.notices.waiting.some(w => w.addsKeys.some(k => k.id === id));
  }

  /**
   * The library's passkeys that can change it from this page, the newest first, while no key here can: each opens the
   * library by itself, is this app's, and may sign from this page's address.
   */
  get usable(): string[] {
    return this.flow.canChangeKeys ? [] : this.session.libraryKeys.filter(k => this.signsHere(k)).sort((a, b) => Number(b.addedSeq - a.addedSeq)).map(k => k.id);
  }
  /**
   * This browser changes the library with one of its passkeys from now on, without a reload. The passkey is asked for
   * once, and its answer checked against the library's own record of it, to know that the person has it here. It is asked
   * again for each change it signs.
   */
  use(id = this.usable[0]): Promise<true | undefined> {
    return this.flow.step(async () => {
      const { flow, session } = this, account = session.libraryId, { context } = session;
      const key = session.libraryKeys.find(k => k.id === id);
      if (account === undefined || !key || !this.usable.includes(key.id)) return this.say({ kind: 'cannotChangeKeys' });
      const passkey = flow.passkey(key.key);
      if (!passkey.assert) throw new KeyCustodyError('unsupportedHere', 'A passkey answers by assertion');
      const question = crypto.getRandomValues(new Uint8Array(32));
      const answer = await passkey.assert(base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', question))));
      answer.prf?.close();
      checkAnswer(key.key, question, answer);
      if (session.context !== context || !this.usable.includes(key.id)) throw new SessionError('destinationChanged');
      const chosen = { account, id: key.id };
      await this.store.write(CHOSEN, new TextEncoder().encode(JSON.stringify(chosen)));
      this.chosen = chosen;
      await this.adopt();
      this.flow.set({ notice: { kind: 'passkeyInUse' } });
      return true;
    });
  }
  private signsHere(k: Controller): boolean {
    const { rp, authorityOrigins } = k.key, page = globalThis.location?.origin;
    return k.form === glue.SignForm.Webauthn && rp !== undefined && rp === this.flow.relyingParty && k.roles.includes(glue.ControllerRole.Control) && !k.provisional && !k.suspended
      && this.session.state.libraryOwnerSlots.some(slot => slot.length === 1 && slot[0] === k.id)
      // The library takes a passkey's word only from the addresses in its history, whatever this browser would sign.
      && (page === undefined || (authorityOrigins.length > 0 ? authorityOrigins : [`https://${rp}`]).includes(page));
  }
  /**
   * Signs with the chosen passkey while it is a key of the library, and forgets it once it isn't. After a reload the choice is
   * only the hint that was kept (`CHOSEN`): nobody was asked yet, so `canChangeKeys` then says what this page may offer, not
   * that the person is here.
   */
  private async adopt(): Promise<void> {
    const { chosen, flow, session } = this;
    if (!chosen || session.libraryKeys.length === 0) return;
    const key = chosen.account === session.libraryId ? session.libraryKeys.find(k => k.id === chosen.id) : undefined;
    if (key && !this.inUse && this.usable.includes(key.id)) {
      this.inUse = true;
      await flow.signWith(flow.passkey(key.key));
    } else if (!key) {
      if (this.inUse) { this.inUse = false; await flow.signWith(undefined); }
      await this.store.remove(CHOSEN);
      if (this.chosen === chosen) this.chosen = undefined;
    } else return;
    flow.set({});
  }

  /** Reads the step this browser keeps. @internal */
  async load(): Promise<void> {
    if (!this.kept) {
      const data = await this.store.read(FILE).catch(() => undefined);
      this.kept ??= data && decode(data);
    }
    if (!this.chosen) {
      const data = await this.store.read(CHOSEN).catch(() => undefined);
      try { this.chosen ??= data && JSON.parse(new TextDecoder().decode(data)) as LibraryPasskeys['chosen']; } catch { /* unreadable: the person chooses again */ }
    }
    await this.settle();
  }
  /** Forgets the step once the passkey opens the library by itself, or was removed or its change stopped, wherever that was. @internal */
  async settle(): Promise<void> {
    await this.adopt();
    const { kept, session } = this;
    if (!kept || kept.account !== session.libraryId || session.libraryKeys.length === 0) return;
    const known = this.isKnown(kept.id);
    if (session.state.libraryOwnerSlots.some(slot => slot.length === 1 && slot[0] === kept.id) || kept.asked && !known) return this.forget(kept);
    if (known && !kept.asked) { kept.asked = true; await this.store.write(FILE, encode(kept)); }
  }
  private async forget(kept: Kept): Promise<void> {
    if (this.kept === kept) this.kept = undefined;
    await this.store.remove(FILE);
    this.flow.set({});
  }
}

/** @internal */
export const registerWebPasskey = (registration: PasskeyRegistration): Promise<AsyncKeyProvider> => PasskeyProvider.register(registration);
