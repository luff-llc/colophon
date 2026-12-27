// `access` in an entry of the law: more records or a later end for a member that is in.
import { WRITING, mayAt, memberGranted, readShares } from "../verifier/history.mjs";
import { need, own } from "../verifier/law.mjs";
import { ACCESS } from "../verifier/terms.mjs";
import { terms } from "./terms.mjs";

const rank = (access) => ACCESS.indexOf(access);

/** Does the member's new entry for a section give all the old one did, and something more? */
function widens(before, after) {
  const [had, has] = [before.kinds, after.kinds];
  need(rank(after.access) >= rank(before.access) && (!has || had?.every((k) => has.includes(k))), "less than it had");
  need(rank(after.access) > rank(before.access) || (had && (!has || has.length > had.length)), "nothing new");
}

/** The terms a member would have, for the grant it was let in under to be asked whether it covers them. */
function together(m, { records, ends = m.ends }) {
  const wider = (r) => records.find((x) => x.namespace === r.namespace && rank(x.access) >= rank(r.access)) ?? r;
  const all = [...m.reads.map(wider), ...records.filter((x) => m.reads.every((r) => r.namespace !== x.namespace))];
  const { services } = m.item.terms;
  return { ...(all.length > 0 ? { records: all } : {}), ...(services ? { services } : {}),
    ...(ends === undefined ? {} : { expires: new Date(ends).toISOString() }) };
}

/**
 * Give it. `handed` says under which grant a signer lets members in, and is there only where no
 * change of law does it; `world` are the laws after the change. */
function give(s, given, e, world, handed) {
  const at = handed ? e.asked.ms ?? e.asked : e.issued;
  for (const change of given) {
    const { member, ends, records, shares } = change;
    if (handed) need([...s.proposals.values()].every((p) => !p.given.includes(member)), "a change that waits gives it access");
    const m = s.members.get(member);
    need(m && memberGranted(s, world, member, at), "a member that is in");
    // An owner takes a member it renews over from who let it in.
    let via = ends === undefined ? m.via : undefined;
    if (handed) via = handed(together(m, change), m.via ?? {}) ?? via;
    const next = { ...m, via, reads: [...m.reads], widened: [...m.widened ?? []] };
    if (ends !== undefined) {
      need(ends > at && ends > m.ends, "a later end than the one it has");
      next.ends = ends;
    }
    const added = [];
    for (const entry of records) {
      need(!m.home, "a home has no records");
      need(next.ends === undefined || at <= next.ends, "a member whose time is over");
      need(own(s.epochs, entry.namespace), "a section that was not added");
      const place = next.reads.findIndex((r) => r.namespace === entry.namespace);
      const before = next.reads[place];
      if (before) {
        widens(before, entry);
        next.reads[place] = entry;
      } else {
        added.push(entry.namespace);
        next.reads.push(entry);
      }
      next.widened.push({ seq: e.body.seq, namespace: entry.namespace, before });
    }
    if (next.reads.some((r) => r.kinds) && !m.held) next.held = terms({});
    const sent = readShares(s, shares, member, next.reads);
    need(ends !== undefined || sent.every((x) => added.includes(x.namespace)), "a share of what it does not give");
    const has = new Set(s.sent.filter((x) => x.to === member).map((x) => `${x.namespace} ${x.epoch}`));
    if (handed) for (const x of sent) {
      need(!has.has(`${x.namespace} ${x.epoch}`), "a share it has already");
      has.add(`${x.namespace} ${x.epoch}`);
    }
    s = { ...s, members: new Map(s.members).set(member, next), sent: [...s.sent, ...sent] };
    if (ends !== undefined) s = { ...s, closed: [...s.closed, ...opened(s, world, next, e)] };
  }
  return s;
}

/** A later end opens again what an earlier entry had closed, where the law lets the member write. */
const opened = (s, world, m, e) => m.reads.flatMap(({ namespace, access }) =>
  WRITING.filter((level) => rank(level) >= 0 && rank(level) <= rank(access)).flatMap((level) => {
    const last = s.closed.findLast((c) => !c.stays && c.member === m.id && c.namespace === namespace && c.level === level);
    return last && !last.opens && mayAt(s, world, m, namespace, level, e.issued)
      ? [{ member: m.id, namespace, level, seq: e.body.seq, at: e.issued, opens: true }] : [];
  }));

export const access = () => ({ give });
