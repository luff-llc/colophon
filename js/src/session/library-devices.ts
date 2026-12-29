/**
 * The devices that are in the library, each with what it may do, and removing one (Swift's `devices` and `removeDevice`).
 * A device that is also a key of the library loses its key with it, or a lost phone could still change the library.
 */
import { LeavesBehindError, SessionError } from './errors.js';
import type { LibraryFlow } from './library-flow.js';
import type { LibraryKey, RemovedHolder } from './library-keys.js';
import type { AccountMember, Controller } from './records.js';
import type { ServiceTerms } from './types.js';
import { glue } from './wasm.js';

/** What a device, app or agent may do. */
export interface MemberAccess {
  readonly id: string;
  /** What it calls itself. */
  readonly name?: string;
  readonly reads: readonly string[]; readonly changes: readonly string[]; readonly suggests: readonly string[];
  /** What it may sign for. Absent while that can't be listed here: say so (`flow.words`), it may be something. */
  readonly services?: readonly ServiceTerms[];
  /** When its access ends. Absent: when someone removes it. */
  readonly endsMs?: number;
  /** The entry of the library's history that let it in, which tells this access from a later one of the same device. */
  readonly since: string;
}
export interface LibraryDevice extends MemberAccess {
  readonly isThisDevice: boolean;
  /** When it was let in, from the library's verified history. */
  readonly addedMs?: number;
  /** The key of the library this device holds: it goes with the device. */
  readonly keyId?: string;
  /** That key is the last one that can change the library: it stays, and the person is told to add another first. */
  readonly keyIsLast?: true;
  /**
   * An older key, one that doesn't say which device holds it, has this device's name, or the library was made with it and
   * this is its first device. Removing the device leaves such a key: the person looks in Keys.
   */
  readonly mayHoldKey?: true;
  /**
   * That key, where it can be removed along with the device if the person says so (`remove(row, { alsoKey: true })`): only the
   * one the library was made with, for its first device. Not where it is the last that can change the library, this device's own
   * or a computer's, or where another device may still use it.
   */
  readonly offeredKey?: LibraryKey;
}

/** The protocol's last date (9999-12-31T23:59:59Z): an end there is no end. @internal */
export const NO_END_MS = 253_402_300_799_000;

export class LibraryDevices {
  private services: { head: bigint; of: Readonly<Record<string, ServiceTerms[]>> } | undefined;
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}
  private get session() { return this.flow.session; }

  /** Every device that is in the library now, this one too. */
  get rows(): LibraryDevice[] {
    const { session, flow } = this, members = session.members.filter(m => m.kind === glue.AccountMemberKind.Device && this.isIn(m));
    return members.map((member): LibraryDevice => {
      const { keyId, mayHoldKey } = this.keyOf(member), addedMs = flow.keys.dateOf(member.since), offeredKey = mayHoldKey && this.offered(member, keyId);
      const keyIsLast = keyId !== undefined && session.state.libraryOwnerSlots.every(slot => slot.includes(keyId));
      return { ...this.accessOf(member), isThisDevice: member.id === session.memberId, ...(addedMs === undefined ? {} : { addedMs }), ...(keyId === undefined ? {} : { keyId }), ...(keyIsLast ? { keyIsLast } : {}), ...(mayHoldKey ? { mayHoldKey } : {}),
        ...(offeredKey ? { offeredKey } : {}) };
    });
  }

  /**
   * Removes a device, and its key of the library with it. Pass the row the person saw: if the device holds a key by now
   * that the row doesn't have, nothing is done. A key that it only may hold stays, and the notice says to look in Keys,
   * unless the person chose to remove it too: `alsoKey`, a choice of its own that is off until they make it, offered only
   * while the row has an `offeredKey`.
   */
  async remove(shown: LibraryDevice, { alsoKey = false }: { alsoKey?: boolean } = {}): Promise<void> {
    // Two changes. When the second one asks about someone it leaves behind, going ahead does only that one.
    let left: LibraryKey[] = [];
    await this.flow.step(async () => {
      const { flow, session } = this;
      if (left.length > 0) return this.takeOutKeys(left, alsoKey ? shown.offeredKey?.id : undefined);
      const device = this.rows.find(d => d.id === shown.id);
      if (!device || device.isThisDevice) throw new SessionError('invalidCommand');
      if (!flow.canChangeKeys) return flow.set({ notice: { kind: 'cannotChangeKeys' } });
      if (device.keyId !== shown.keyId || device.mayHoldKey !== shown.mayHoldKey || device.since !== shown.since || alsoKey && (!shown.offeredKey || device.offeredKey?.id !== shown.offeredKey.id)) throw new SessionError('staleRevision');
      const key = flow.keys.rows.find(k => k.id === device.keyId), member = session.state.members.find(m => m.id === device.id && m.revokedAt === undefined);
      const possible = device.mayHoldKey && member ? flow.keys.rows.find(k => k.id === this.possibleKey(member, session.libraryKeys.find(c => c.id === key?.id))?.id) : undefined;
      if (!await flow.putOut(device.id)) return;
      left = [...(key ? [key] : []), ...(alsoKey && device.offeredKey ? [device.offeredKey] : [])];
      await this.takeOutKeys(left, alsoKey ? device.offeredKey?.id : undefined);
      // What went wrong with its own key is said first; Keys lists the other one all the same.
      if (device.mayHoldKey && !alsoKey && !flow.state.notice) flow.set({ notice: { kind: 'deviceMayHoldKey', ...(possible?.name === undefined ? {} : { name: possible.name }) } });
    });
  }
  /** One after the other, each as it is by then. `left` keeps what is still to do, for a step that asks about someone first. `chosen` is the one the person chose. */
  private async takeOutKeys(left: LibraryKey[], chosen?: string): Promise<void> {
    while (left.length > 0) {
      const now = this.flow.keys.rows.find(k => k.id === left[0]!.id);
      if (now) await this.takeOutKey(now, now.id === chosen);
      left.shift();
    }
  }
  private async takeOutKey(key: LibraryKey, wasChosen: boolean): Promise<void> {
    const { flow } = this;
    try {
      if (key.isLastOwner) throw new SessionError('invalidCommand');
      await flow.keys.takeOut(key);
    } catch (error) {
      // The device is out, its key is not: never "nothing changed".
      flow.set({ notice: { kind: 'deviceKeyStays', key, ...(wasChosen ? { wasChosen: true as const } : {}) } });
      if (error instanceof LeavesBehindError) throw error;
    }
  }

  /** @internal */
  isIn(member: AccountMember): boolean {
    return member.revokedAt === undefined && !member.provisional && (member.expiresMs === undefined || Number(member.expiresMs) >= this.flow.now);
  }
  /** @internal */
  accessOf(member: AccountMember): MemberAccess {
    const { grant } = member, name = member.label ? glue.account_shown_name(member.label) : undefined;
    // One that only brings another library in signs for nothing.
    const services = grant?.import ? [] : this.services?.of[member.id], endsMs = member.expiresMs === undefined ? NO_END_MS : Number(member.expiresMs);
    return { id: member.id, ...(name === undefined ? {} : { name }), reads: grant?.readable ?? [], changes: grant?.writable ?? [], suggests: grant?.proposalOnly ?? [],
      ...(services ? { services } : {}), ...(endsMs < NO_END_MS ? { endsMs } : {}), since: String(member.since) };
  }
  /**
   * The key a device holds: the one that names it as its holder. A key made before keys named their device is matched by
   * name, and a name proves nothing: it is only one that the device may hold, whatever else had that name. So is the key
   * the library was made with, for the first device let in, when it names no holder.
   */
  private keyOf(member: AccountMember): { keyId?: string; mayHoldKey?: true } {
    const own = this.flow.ownKeyNow, isThis = member.id === this.session.memberId;
    const keys = this.session.libraryKeys.filter(k => k.form === glue.SignForm.Raw && !k.provisional);
    const held = keys.find(k => isThis ? k.id === own : k.holder === member.id);
    return { ...(held ? { keyId: held.id } : {}), ...(this.possibleKey(member, held) ? { mayHoldKey: true } : {}) };
  }
  private possibleKey(member: AccountMember, held?: Controller): Controller | undefined {
    if (member.id === this.session.memberId) return undefined;
    const own = this.flow.ownKeyNow, keys = this.session.libraryKeys.filter(k => k.form === glue.SignForm.Raw && !k.provisional && k.holder === undefined && k.id !== own && k.id !== held?.id);
    return keys.find(k => this.makerOf(k)?.id === member.id)
      ?? (member.kind === glue.AccountMemberKind.Device && !held ? keys.find(k => k.label === member.label && !this.toolsDeviceOf(k)) : undefined);
  }
  /**
   * The computer that works with `key`, while it is in: the `colophon` tool calls the device it makes "<the key's name>'s device".
   * A computer can have come after another first device, one whose name the key has or not: it is this one's key all the same.
   */
  private toolsDeviceOf(key: Controller): AccountMember | undefined {
    if (key.holder !== undefined || key.form !== glue.SignForm.Raw) return undefined;
    const label = key.label.trim().toLowerCase(), names = [`${label}'s device`, `${label}’s device`];
    return this.session.state.members.find(m => m.kind === glue.AccountMemberKind.Device && m.revokedAt === undefined && !m.provisional && names.includes(m.label.trim().toLowerCase()));
  }
  /**
   * Who may hold `key` because they made the library with it: a computer called after the key, else the first device, app or
   * agent in it, removed or not. While another key that names no holder has the same name, a computer called after it may work
   * with that one, so it doesn't count. Only for a key that names no holder. Nothing in the library proves it, so such a key goes with them only when the person says so.
   */
  private makerOf(key: Controller): AccountMember | undefined {
    if (key.holder !== undefined || key.form !== glue.SignForm.Raw || key.provisional || key.addedSeq !== 1n || !key.roles.includes(glue.ControllerRole.Control)) return undefined;
    const name = (k: Controller): string => k.label.trim().toLowerCase();
    const isAlone = !this.session.libraryKeys.some(k => k.id !== key.id && k.holder === undefined && k.form === glue.SignForm.Raw && name(k) === name(key));
    const computer = isAlone ? this.toolsDeviceOf(key) : undefined;
    if (computer) return computer;
    const { members } = this.session.state, kinds: glue.AccountMemberKind[] = [glue.AccountMemberKind.Device, glue.AccountMemberKind.App, glue.AccountMemberKind.Agent];
    const first = members.filter(m => kinds.includes(m.kind) && !m.provisional).reduce<AccountMember | undefined>((a, m) => a && a.since <= m.since ? a : m, undefined);
    // Let in again under the same ID, it holds the key now.
    return first && (members.find(m => m.id === first.id && m.revokedAt === undefined) ?? first);
  }
  /** Whether an app or agent may hold a key, because it made the library. @internal */
  keyMadeBy(member: AccountMember): Controller | undefined { return this.possibleKey(member); }
  /** The key `member` may hold as the one that made the library, as a row, where it can be removed with it. A key that only has its name isn't offered. */
  private offered(member: AccountMember, keyId?: string): LibraryKey | undefined {
    const { flow, session } = this, held = session.libraryKeys.find(k => k.id === keyId), key = this.possibleKey(member, held);
    // The computer that made the library works with this key, and is no device with the app.
    if (!key || this.makerOf(key)?.id !== member.id || !flow.canChangeKeys || /['’]s device$/i.test(member.label.trim())) return undefined;
    // Another one with its name may be the one that uses it.
    if (session.members.some(m => m.id !== member.id && m.revokedAt === undefined && !m.provisional && m.label === member.label)) return undefined;
    const row = flow.keys.rows.find(k => k.id === key.id);
    return row && !row.isLastOwner && !row.isBeingRemoved ? row : undefined;
  }
  /** Whoever held `key`, or may have, when they were removed. @internal */
  removedHolderOf(key: Controller): RemovedHolder | undefined {
    if (key.form !== glue.SignForm.Raw || key.id === this.flow.ownKeyNow) return undefined;
    const { members } = this.session.state, isHere = (m: AccountMember): boolean => m.revokedAt === undefined && !m.provisional;
    // The same one can come back under any name.
    const cameLater = (o: AccountMember, m: AccountMember): boolean => (o.kind === glue.AccountMemberKind.Device || o.kind === glue.AccountMemberKind.App) && m.revokedAt !== undefined && o.since > m.revokedAt;
    const told = (m: AccountMember, isCertain: boolean): RemovedHolder => {
      const name = m.label ? glue.account_shown_name(m.label) : undefined;
      return { ...(name === undefined ? {} : { name }), isCertain, mayBeBack: !isCertain && members.some(o => isHere(o) && o.id !== this.session.memberId && (o.label === m.label || cameLater(o, m))) };
    };
    if (key.holder !== undefined) {
      const holder = members.some(m => m.id === key.holder && isHere(m)) ? undefined : members.filter(m => m.id === key.holder && m.revokedAt !== undefined).at(-1);
      return holder && told(holder, true);
    }
    const maker = this.makerOf(key);
    if (maker) return isHere(maker) ? undefined : told(maker, false);
    // A name proves nothing: while a device has it, the key is taken for that one's.
    if (this.toolsDeviceOf(key) || members.some(m => isHere(m) && m.label === key.label)) return undefined;
    const named = members.filter(m => m.kind === glue.AccountMemberKind.Device && m.revokedAt !== undefined && key.addedSeq < m.revokedAt && m.label === key.label).at(-1);
    return named && told(named, false);
  }

  /** Reads again what each member may sign for, after the library changed. @internal */
  async refresh(): Promise<void> {
    const { session } = this, head = session.state.namespaceRevisions['colophon.authority'], { context } = session;
    if (head === undefined || head === this.services?.head) return;
    let of: Record<string, ServiceTerms[]>;
    try { of = await session.worker.memberServices(); } catch { return; }
    if (session.context !== context || session.state.namespaceRevisions['colophon.authority'] !== head) return;
    this.services = { head, of };
    this.flow.set({});
  }
}

