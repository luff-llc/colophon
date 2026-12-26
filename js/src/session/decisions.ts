/**
 * What this device decided about a pair of libraries, kept as a record it signs in the kept library (`library.devices`,
 * kind `pair`), never in the browser's own files. The core gives the record's shape and reads it back, and only from
 * records this device signed.
 */
import { SessionError } from './errors.js';
import type { ColophonSession } from './session.js';
import { glue, isAccountFault } from './wasm.js';

export const deviceNamespace = 'library.devices';
/** `source` is the library the app's records came from; `kept` is the one this device belongs to. */
export interface LibraryPair { source: string; kept: string }
export interface PairDecisions {
  choice?: 'notNow' | 'separate' | 'bringIn' | null;
  /** The person confirmed Bring Them In and the copy started: it resumes. */
  bringing: boolean;
  broughtIn: boolean;
  /** The library the app works on. */
  working?: 'earlier' | 'kept' | null;
  closed?: string | null;
}
export const noDecisions: PairDecisions = { bringing: false, broughtIn: false };
/** The library a page opens for these decisions. */
export const workingSide = (d: PairDecisions): 'earlier' | 'kept' => d.working ?? (d.broughtIn || d.choice === 'separate' ? 'kept' : 'earlier');

/** This device's decisions for `pair`, read from `kept`. Undefined when none are recorded, or it can't read them. */
export async function pairDecisions(kept: ColophonSession, pair: LibraryPair): Promise<PairDecisions | undefined> {
  const member = kept.memberId;
  if (member === undefined) return undefined;
  const id = `pair:${member}:${pair.source}:${pair.kept}`;
  let found: { value?: unknown; updated?: { author?: string } } | null;
  try { found = JSON.parse(await kept.query(deviceNamespace, 'get', JSON.stringify({ kind: 'pair', id }))) as typeof found; } catch (error) {
    if (isAccountFault(error) || error instanceof SessionError) return undefined;
    throw error;
  }
  if (!found?.value || found.updated?.author === undefined) return undefined;
  const decisions = JSON.parse(glue.device_decisions(JSON.stringify({ member, earlier: pair.source, kept: pair.kept,
    records: [{ id, author: found.updated.author, fields: found.value }] }))) as PairDecisions;
  return decisions.choice || decisions.bringing || decisions.broughtIn ? decisions : undefined;
}

/** Records `decisions` in `kept`. False: this device can't write its decisions there, and the caller holds them for the page. */
export async function keepPairDecisions(kept: ColophonSession, pair: LibraryPair, decisions: PairDecisions): Promise<boolean> {
  const member = kept.memberId;
  if (member === undefined || !kept.worker.writes(deviceNamespace)) return false;
  const write = JSON.parse(glue.device_pair_write(JSON.stringify({ member, earlier: pair.source, kept: pair.kept, decisions }))) as { kind: string; id: string; fields: Record<string, unknown> };
  const command = { namespace: deviceNamespace, kind: write.kind, payloadJson: JSON.stringify({ ...write.fields, id: write.id }) };
  for (let tries = 0; ; tries++) {
    try { await kept.perform(command, kept.observedRevision); return true; } catch (error) {
      if (error instanceof SessionError && error.code === 'staleRevision' && tries < 3) continue;
      if (isAccountFault(error) || error instanceof SessionError) return false;
      throw error;
    }
  }
}
