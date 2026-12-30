/**
 * The library's own keys and what waits to change the library, for the screens that list them (Swift's
 * `DeviceLibraryFlow+Keys`): each key with its date, a removal that waits, and every waiting change whole, to finish once
 * it is due or to stop. A change is finished only as it was shown: if it does something else by then, nothing is signed.
 */
import { ChangeRefused, HomeTransportError, SessionError, WouldTakeBack } from './errors.js';
import type { AsyncKeyProvider } from './keys.js';
import type { LibraryFlow } from './library-flow.js';
import { PasskeyProvider } from './passkey.js';
import type { Controller } from './records.js';
import type { ColophonSession } from './session.js';
import type { WaitingChange } from './types.js';
import { glue } from './wasm.js';

export interface LibraryKey {
  readonly id: string;
  /** `waiting`: not a key yet, a change that adds it waits (`waitingUntilMs`). `securityKey`: a WebAuthn key of another site than this app's. */
  readonly kind: 'thisDevice' | 'passkey' | 'securityKey' | 'otherDevice' | 'waiting';
  /** A passkey or security key goes by its kind; another by its device's name, or its own label. */
  readonly name?: string;
  /** When it became a key, from the library's verified history. */
  readonly madeMs?: number;
  /** It can change the library's keys. */
  readonly changesKeys: boolean;
  /** No other key could open and change the library: it can't be removed. */
  readonly isLastOwner: boolean;
  /** When a key that waits becomes one, or is no more. Absent while no home has recorded the change: its wait counts from then. */
  readonly waitingUntilMs?: number;
  /** A change that removes it waits. */
  readonly isBeingRemoved: boolean;
  /** That change does more than remove it, so it is finished by itself, read whole. */
  readonly isRemovedWithMore: boolean;
  /** Added from this browser and not finished: it can't open the library by itself yet (`flow.passkeys.finishAdding`). */
  readonly isUnfinished?: true;
  /** A passkey this browser can change the library with, once the person chose it (`flow.passkeys.use`). */
  readonly canUseHere?: true;
  /** Who held it, or may have, was removed: whoever has that device can still use this key. Show `LibraryFlowWords.removedDeviceKey`. */
  readonly removedHolder?: RemovedHolder;
}
/** A device, app or agent that was removed and had a key of the library, for certain when the key names it. */
export interface RemovedHolder {
  readonly name?: string;
  readonly isCertain: boolean;
  /** Another one with its name, or one let in since, is in the library: it may be the same one, back, that still uses the key. */
  readonly mayBeBack: boolean;
}

/** A key, device, app or agent in a waiting change. No `name` when the library has none for it. */
export interface ChangeParty { readonly id: string; readonly name?: string; readonly isThisDevice: boolean; /** Tells one passkey from another. */ readonly madeMs?: number }
export interface ChangeEffects {
  readonly letsIn: readonly ChangeParty[]; readonly putsOut: readonly ChangeParty[]; readonly givesMore: readonly ChangeParty[];
  /** Someone can change less than now, as far as this device can tell. */
  readonly takesWriting: boolean;
  /** `changesRules`: it may change the library's keys and rules. Otherwise it only lets others in, `hasLimits`: within limits of its own. */
  readonly addsKeys: readonly { readonly key: ChangeParty; readonly changesRules: boolean; readonly hasLimits: boolean }[];
  readonly removesKeys: readonly ChangeParty[];
  readonly changesHomes: boolean;
  /** The hosts of the homes it lets in. */
  readonly newHomes: readonly string[];
  /** What it does to the library's rules beside that, each in words. */
  readonly rules: readonly string[];
  readonly isRecovery: boolean;
  /** Nothing proves that this is all: it may change other rules of the library too. */
  readonly mayDoMore: boolean;
}
export interface LibraryWaitingChange {
  readonly id: string;
  /** Whose key signed it. */
  readonly madeBy: ChangeParty;
  readonly does: ChangeEffects;
  /** A home recorded it, which its wait counts from. Before that `dueMs` is the earliest it can take effect. */
  readonly isRecorded: boolean;
  readonly dueMs: number;
  /** `now`: its wait is over and this device can finish it. `later`: it still waits. `elsewhere`: this device's key may not, or is removed by it. */
  readonly finish: 'now' | 'later' | 'elsewhere';
}

export class LibraryKeys {
  /** When each entry of the history was signed, by its number. */
  private dates: ReadonlyMap<bigint, number> = new Map();
  private datesHead: bigint | undefined;
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}
  private get session(): ColophonSession { return this.flow.session; }

  /** Every key of the library, the oldest first, and those that wait to become one. */
  get rows(): LibraryKey[] {
    const { flow } = this, { libraryKeys, libraryOwnerSlots, notices: { waiting } } = this.session.state, unfinished = flow.passkeys.pending?.id, usable = flow.passkeys.usable;
    const until = (change: WaitingChange): { waitingUntilMs?: number } =>
      // Until a home recorded it, it can't be finished, whatever the clock says.
      change.recorded || Number(change.dueMs) > flow.now ? { waitingUntilMs: Number(change.dueMs) } : {};
    const rows = libraryKeys.filter(k => !k.provisional).sort((a, b) => Number(a.addedSeq - b.addedSeq)).map((key): LibraryKey => {
      const removal = waiting.find(w => w.dropsKeys.includes(key.id)), madeMs = this.dates.get(key.addedSeq);
      const kind = this.kind(key), name = kind === 'otherDevice' ? this.nameOf(key.id) : undefined, removedHolder = flow.devices.removedHolderOf(key);
      return { id: key.id, kind, ...(name === undefined ? {} : { name }), ...(madeMs === undefined ? {} : { madeMs }),
        changesKeys: key.roles.includes(glue.ControllerRole.Control) && !key.suspended, isLastOwner: libraryOwnerSlots.every(slot => slot.includes(key.id)),
        ...(removal ? until(removal) : {}), isBeingRemoved: removal !== undefined, isRemovedWithMore: removal !== undefined && !removal.removesKeyOnly,
        ...(key.id === unfinished ? { isUnfinished: true } : {}), ...(usable.includes(key.id) ? { canUseHere: true } : {}),
        ...(removedHolder ? { removedHolder } : {}) };
    });
    for (const change of waiting) for (const { id, label } of change.addsKeys) {
      if (rows.some(r => r.id === id)) continue;
      const name = id === unfinished ? 'Passkey' : shown(label);
      rows.push({ id, kind: 'waiting', ...(name === undefined ? {} : { name }), changesKeys: false, isLastOwner: false, ...until(change), isBeingRemoved: false, isRemovedWithMore: false,
        ...(id === unfinished ? { isUnfinished: true } : {}) });
    }
    return rows;
  }

  /** The keys whose device was removed, or may have been: say each over the Library page until there is none. */
  get ofRemovedDevices(): LibraryKey[] { return this.rows.filter(key => key.removedHolder); }

  /** The changes that wait, each with everything it does. What can't be told from here is said, never left out (`mayDoMore`). */
  get waiting(): LibraryWaitingChange[] {
    const { flow } = this, own = flow.ownKeyNow;
    return this.session.state.notices.waiting.map(change => ({
      id: change.id, madeBy: this.party(change.by), isRecorded: change.recorded, dueMs: Number(change.dueMs),
      does: {
        letsIn: change.admits.map(p => this.party(p.id, p.label)), putsOut: change.removes.map(id => this.party(id)), givesMore: change.widens.map(id => this.party(id)),
        takesWriting: change.endsWriting,
        addsKeys: change.addsKeys.map(k => ({ key: this.party(k.id, k.label), changesRules: change.addsOwners.includes(k.id), hasLimits: change.addsLimited.includes(k.id) })),
        removesKeys: change.dropsKeys.map(id => this.party(id)), changesHomes: change.homes, newHomes: [...new Set(change.homeEndpoints.map(hostOf))],
        rules: change.rules, isRecovery: change.recovery,
        // The one proof the core gives that a change does nothing beside what its fields name.
        mayDoMore: !change.removesKeyOnly,
      },
      finish: !flow.canChangeKeys || own === undefined || change.dropsKeys.includes(own) ? 'elsewhere' : change.recorded && Number(change.dueMs) <= flow.now ? 'now' : 'later',
    }));
  }

  /**
   * Finishes the change the person read whole, once its wait is over. Every home is asked first. If it does something else by
   * then, would take back what someone wrote while it waited, or doesn't wait any more, nothing is signed and the notice
   * says so.
   */
  async finish(change: LibraryWaitingChange): Promise<void> {
    await this.flow.step(async () => {
      const { flow, session } = this;
      if (session.homesConfigured) await session.syncNow();
      const own = await flow.ownKey();
      const now = this.waiting.find(w => w.id === change.id);
      if (!now) return flow.set({ notice: { kind: 'changeNoLongerWaits' } });
      if (!sameEffects(now.does, change.does)) return flow.set({ notice: { kind: 'changeReadsDifferently' } });
      if (now.finish === 'elsewhere' || own === undefined) return flow.set({ notice: { kind: 'changeNotFinishedHere' } });
      if (now.finish === 'later') return flow.set({ notice: { kind: 'changeWaiting', ...(now.isRecorded ? { dueMs: now.dueMs } : {}) } });
      const removed = session.notices.waiting.find(w => w.id === change.id)?.dropsKeys ?? [];
      try { await session.enactChange(change.id, { keeping: this.staying(removed), ...flow.leaving }); } catch (error) {
        if (error instanceof WouldTakeBack) return flow.set({ notice: { kind: 'changeStaysWaiting' } });
        if (error instanceof ChangeRefused || error instanceof SessionError && error.code === 'staleRevision') return flow.set({ notice: { kind: 'changeReadsDifferently' } });
        if (error instanceof SessionError && error.code === 'invalidCommand') return flow.set({ notice: { kind: 'changeNotFinishedHere' } });
        if (error instanceof HomeTransportError || error instanceof SessionError && error.code === 'notReady') return flow.set({ notice: { kind: 'couldNotFinish', cause: 'homeUnreachable' } });
        throw error;
      }
      await this.flow.send();
    });
  }

  /**
   * Stops every change that waits, not one alone: ask first with `LibraryFlowWords.stopChange`. `shown` is all of `waiting` as
   * the person read it. When something else waits by then, nothing is stopped and the notice says so.
   */
  async stop(shown: readonly LibraryWaitingChange[]): Promise<void> {
    await this.flow.step(async () => {
      const { flow, session } = this;
      // Read from what this device holds: a sync first could put one in force that is due.
      const now = this.waiting;
      if (now.length === 0) return flow.set({ notice: { kind: 'changeNoLongerWaits' } });
      if (now.length !== shown.length || !now.every(w => shown.some(s => s.id === w.id && sameEffects(s.does, w.does)))) return flow.set({ notice: { kind: 'waitingChanged' } });
      try { await session.cancelChanges({ only: now.map(w => w.id), ...flow.leaving }); } catch (error) {
        if (error instanceof SessionError && error.code === 'staleRevision') return flow.set({ notice: { kind: 'waitingChanged' } });
        throw error;
      }
      await flow.passkeys.settle();
      await flow.send();
    });
  }

  /**
   * Removes a key, never the last that can change the library. Where the library's rules make it wait, a notice says until
   * when; removing it again after that finishes it.
   */
  async remove(id: string): Promise<void> {
    await this.flow.step(async () => {
      const { flow } = this, row = this.rows.find(r => r.id === id);
      if (!row || row.kind === 'waiting') throw new SessionError('invalidCommand');
      if (row.isLastOwner) return flow.set({ notice: { kind: 'lastKey' } });
      if (!flow.canChangeKeys) return flow.set({ notice: { kind: 'cannotChangeKeys' } });
      await this.takeOut(row);
    });
  }
  /** Signs a key's removal and says until when it waits, if it does. @internal */
  async takeOut(row: LibraryKey): Promise<void> {
    const { flow, session } = this, { id } = row;
    await session.removeLibraryKey(id, { keeping: this.staying([id]), ...flow.leaving });
    await flow.send();
    const removal = session.notices.waiting.find(w => w.dropsKeys.includes(id));
    if (!removal || !session.libraryKeys.some(k => k.id === id)) return;
    const dueMs = Number(removal.dueMs);
    flow.set({ notice: !removal.removesKeyOnly && removal.recorded && dueMs <= flow.now ? { kind: 'keyRemovedWithMore', key: row } : { kind: 'keyRemovalWaiting', key: row, dueMs } });
  }

  /** When an entry of the history was signed. @internal */
  dateOf(entry: bigint): number | undefined { return this.dates.get(entry); }

  /** Dates the history again after the library changed. @internal */
  async refreshDates(): Promise<void> {
    const head = this.session.state.namespaceRevisions['colophon.authority'];
    if (head === undefined || head === this.datesHead) return;
    const { context } = this.session;
    let lines: unknown;
    try { lines = JSON.parse(await this.session.ledger()); } catch { return; }
    // The history's own entries come in order; the other lines are about records. No dates rather than wrong ones.
    const entries = (Array.isArray(lines) ? lines as { at?: unknown; event?: unknown }[] : []).filter(l => !['wrote', 'held', 'refused'].includes(String(l.event)));
    if (this.session.context !== context || this.session.state.namespaceRevisions['colophon.authority'] !== head) return;
    this.datesHead = head;
    this.dates = new Map(entries.length !== Number(head) ? [] : entries.flatMap((l, i): [bigint, number][] => { const ms = Date.parse(String(l.at)); return Number.isNaN(ms) ? [] : [[BigInt(i + 1), ms]]; }));
    this.flow.set({});
  }

  /** The library's passkeys and security keys that stay when `leaving` go: their locks are made again, so each is asked. */
  private staying(leaving: readonly string[]): AsyncKeyProvider[] {
    return this.session.libraryKeys.filter(k => k.form === glue.SignForm.Webauthn && k.hasSlot && !leaving.includes(k.id)).map(k => this.flow.passkey(k.key));
  }
  private kind(key: Controller): Exclude<LibraryKey['kind'], 'waiting'> {
    if (key.form === glue.SignForm.Webauthn) return this.flow.relyingParty === undefined || key.key.rp === this.flow.relyingParty ? 'passkey' : 'securityKey';
    return key.id === this.flow.ownKeyNow ? 'thisDevice' : 'otherDevice';
  }
  private nameOf(id: string): string | undefined {
    const { members, libraryKeys } = this.session.state, key = libraryKeys.find(k => k.id === id);
    return shown(members.find(m => m.id === (key?.holder ?? id))?.label) ?? shown(key?.label);
  }
  private party(id: string, label?: string): ChangeParty {
    const key = this.session.libraryKeys.find(k => k.id === id), kind = key && this.kind(key);
    const madeMs = key && (kind === 'passkey' || kind === 'securityKey') ? this.dates.get(key.addedSeq) : undefined;
    const name = kind === 'passkey' ? 'Passkey' : kind === 'securityKey' ? 'Security key' : shown(label) ?? this.nameOf(id);
    return { id, ...(name === undefined ? {} : { name }), isThisDevice: id === this.session.memberId || kind === 'thisDevice', ...(madeMs === undefined ? {} : { madeMs }) };
  }
}
/** Dates only help tell keys apart, and can arrive after the screen was drawn. */
const sameEffects = (a: ChangeEffects, b: ChangeEffects): boolean => {
  const text = (does: ChangeEffects): string => JSON.stringify(does, (key, value: unknown) => key === 'madeMs' ? undefined : value);
  return text(a) === text(b);
};
/** A label as it may stand in a sentence, or undefined for none. */
const shown = (label: string | undefined): string | undefined => label ? glue.account_shown_name(label) : undefined;
const hostOf = (endpoint: string): string => { try { return new URL(endpoint).hostname; } catch { return endpoint; } };
/** @internal */
export const webPasskey = (key: ConstructorParameters<typeof PasskeyProvider>[0]): AsyncKeyProvider => new PasskeyProvider(key);
