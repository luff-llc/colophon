/**
 * The devices that are in the library, each with what it may do, and removing one (Swift's `devices` and `removeDevice`).
 * A device that is also a key of the library loses its key with it, or a lost phone could still change the library.
 */
import { LeavesBehindError, SessionError } from './errors.js';
import type { LibraryFlow } from './library-flow.js';
import type { LibraryKey } from './library-keys.js';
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
  /**
   * An older key, one that doesn't say which device holds it, has this device's name, or the library was made with it and
   * this is its first device. Removing the device leaves such a key: the person looks in Keys.
   */
  readonly mayHoldKey?: true;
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
      const { keyId, mayHoldKey } = this.keyOf(member), addedMs = flow.keys.dateOf(member.since);
      return { ...this.accessOf(member), isThisDevice: member.id === session.memberId, ...(addedMs === undefined ? {} : { addedMs }), ...(keyId === undefined ? {} : { keyId }), ...(mayHoldKey ? { mayHoldKey } : {}) };
    });
  }

  /**
   * Removes a device, and its key of the library with it. Pass the row the person saw: if the device holds a key by now
   * that the row doesn't have, nothing is done. A key that it only may hold stays, and the notice says to look in Keys.
   */
  async remove(shown: LibraryDevice): Promise<void> {
    // Two changes. When the second one asks about someone it leaves behind, going ahead does only that one.
    let left: LibraryKey | undefined;
    await this.flow.step(async () => {
      const { flow, session } = this;
      if (left) return this.takeOutKey(left);
      const device = this.rows.find(d => d.id === shown.id);
      if (!device || device.isThisDevice) throw new SessionError('invalidCommand');
      if (!flow.canChangeKeys) return flow.set({ notice: { kind: 'cannotChangeKeys' } });
      if (device.keyId !== shown.keyId || device.mayHoldKey !== shown.mayHoldKey || device.since !== shown.since) throw new SessionError('staleRevision');
      const key = flow.keys.rows.find(k => k.id === device.keyId), member = session.state.members.find(m => m.id === device.id && m.revokedAt === undefined);
      const possible = device.mayHoldKey && member ? flow.keys.rows.find(k => k.id === this.possibleKey(member, session.libraryKeys.find(c => c.id === key?.id))?.id) : undefined;
      if (!await flow.putOut(device.id)) return;
      if (key) { left = key; await this.takeOutKey(key); }
      // What went wrong with its own key is said first; Keys lists the other one all the same.
      if (device.mayHoldKey && !flow.state.notice) flow.set({ notice: { kind: 'deviceMayHoldKey', ...(possible?.name === undefined ? {} : { name: possible.name }) } });
    });
  }
  private async takeOutKey(key: LibraryKey): Promise<void> {
    const { flow } = this;
    try {
      if (key.isLastOwner) throw new SessionError('invalidCommand');
      await flow.keys.takeOut(key);
    } catch (error) {
      // The device is out, its key is not: never "nothing changed".
      flow.set({ notice: { kind: 'deviceKeyStays', key } });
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
    // Where an app or an agent came first, that made the library, and no device's name fits its key.
    const own = this.flow.ownKeyNow, kinds: glue.AccountMemberKind[] = [glue.AccountMemberKind.Device, glue.AccountMemberKind.App, glue.AccountMemberKind.Agent];
    const first = this.session.state.members.filter(m => kinds.includes(m.kind) && !m.provisional).reduce<AccountMember | undefined>((a, m) => a && a.since <= m.since ? a : m, undefined);
    return this.session.libraryKeys.find(k => k.form === glue.SignForm.Raw && !k.provisional && k.holder === undefined && k.id !== own && k.id !== held?.id &&
      (k.addedSeq === 1n && k.roles.includes(glue.ControllerRole.Control) && first?.kind === glue.AccountMemberKind.Device && first.id === member.id || !held && k.label === member.label));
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

