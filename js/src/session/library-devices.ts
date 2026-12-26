/**
 * The devices that are in the library, each with what it may do, and removing one (Swift's `devices` and `removeDevice`).
 * A device that is also a key of the library loses its key with it, or a lost phone could still change the library.
 */
import { SessionError } from './errors.js';
import type { LibraryFlow } from './library-flow.js';
import type { AccountMember } from './records.js';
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
      const keyId = this.keyOf(member, members), addedMs = flow.keys.dateOf(member.since);
      return { ...this.accessOf(member), isThisDevice: member.id === session.memberId, ...(addedMs === undefined ? {} : { addedMs }), ...(keyId === undefined ? {} : { keyId }) };
    });
  }

  /**
   * Removes a device, and its key of the library with it. Pass the row the person saw: if the device holds a key by now
   * that the row doesn't have, nothing is done.
   */
  async remove(shown: LibraryDevice): Promise<void> {
    await this.flow.step(async () => {
      const { flow, session } = this, device = this.rows.find(d => d.id === shown.id);
      if (!device || device.isThisDevice) throw new SessionError('invalidCommand');
      if (!flow.canChangeKeys) return flow.set({ notice: { kind: 'cannotChangeKeys' } });
      if (device.keyId !== shown.keyId || device.since !== shown.since) throw new SessionError('staleRevision');
      const key = flow.keys.rows.find(k => k.id === device.keyId);
      if (!await flow.putOut(device.id) || !key) return;
      try {
        if (key.isLastOwner) throw new SessionError('invalidCommand');
        await flow.keys.takeOut(key);
      } catch {
        // The device is out, its key is not: never "nothing changed".
        flow.set({ notice: { kind: 'deviceKeyStays', key } });
      }
    });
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
   * The key a device holds: the one that names it as its holder or, for a key made before keys named their device, the
   * one device key with its name while only one device has that name.
   */
  private keyOf(member: AccountMember, devices: readonly AccountMember[]): string | undefined {
    const own = this.flow.ownKeyNow, keys = this.session.libraryKeys.filter(k => k.form === glue.SignForm.Raw && !k.provisional);
    if (member.id === this.session.memberId) return keys.find(k => k.id === own)?.id;
    const held = keys.find(k => k.holder === member.id);
    if (held) return held.id;
    const named = keys.filter(k => k.label === member.label && k.holder === undefined && k.id !== own);
    return named.length === 1 && devices.filter(d => d.label === member.label).length === 1 ? named[0]!.id : undefined;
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

