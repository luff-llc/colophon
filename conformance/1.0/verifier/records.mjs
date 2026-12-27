// The records of a section with declared kinds: what each is, and what they make together, in
// whatever order they arrive.
//
// What is not read here is in `NOT_READ` (history.mjs).
import { createDecipheriv } from "node:crypto";
import { openEpoch, isNamespace } from "./epochs.mjs";
import { MORE, NotRead, bytes, memberGranted, outputID, more, ownersAt, readsAt, readBody, readBatch, readFile, sha, signed, mayWrite } from "./history.mjs";
import { KIND, SUGGESTION, foldGroups, hasShape, kindAt, kindsNow, readSuggestion } from "./kinds.mjs";
import { Refused, canonical, closed, isObject, isShallow, need, own } from "./law.mjs";
import { ACCESS, date } from "./terms.mjs";

/** What a record's signed header, its `live` stamp and its plaintext hold, and the kinds that are
 *  the engine's own, each with its fields. */
export const RECORD = {
  protocol: "colophon/operation/5", id: "colophon/operation-id/3",
  header: ["protocol", "account", "namespace", "author", "epoch", "id", "clock", "authority", "created", "level", "previous", "nonce", "ciphertext"],
  headerOptional: ["live"], live: ["account", "slot", "generation", "operationID"],
  plaintext: ["id", "kind", "v", "clock", "authority", "created", "payload"], version: 1,
  kinds: {
    "colophon.accept": ["proposals"], "colophon.decline": ["proposals"],
    "colophon.takeBack": ["sourceLibrary", "publications"],
    "colophon.suggest": ["children", "from?", "list?"],
    "colophon.importBatch": ["key", "evidence", "children"],
    "colophon.blobPublish": ["reference", "manifest", "required?"],
    "colophon.blobReference": ["reference", "digest", "retain", "required?"],
  },
  mostAnswered: 64, mostTakenBack: 256, clockAhead: 1024, largest: 16_777_216,
};
/** For the alternatives of an older import, which a 1.0 library has none of. */
const RETIRED = "colophon.resolveHistorical";
const LARGEST_ENVELOPE = RECORD.largest * 2 + 4096;

const isHex = (v, length) => typeof v === "string" && v.length === length && /^[0-9a-f]+$/.test(v);
const count = (v, least = 0) => need(Number.isSafeInteger(v) && v >= least, "a whole number") ?? v;

function readHeader(env) {
  need(canonical(env).length <= LARGEST_ENVELOPE, "too long");
  closed(env, ["body", "signature"]);
  const raw = bytes(env.body);
  const h = readBody(raw, RECORD.largest);
  const signature = bytes(env.signature);
  for (const f of RECORD.header) need(Object.hasOwn(h, f), `${f} is missing`);
  need(h.protocol === RECORD.protocol && isHex(h.account, 64) && isNamespace(h.namespace), "a record");
  need(isHex(h.author, 32) && isHex(h.id, 32), "its author and ID");
  for (const f of ["epoch", "clock", "authority"]) count(h[f], 1);
  date(h.created);
  need(["write", "propose"].includes(h.level), "level");
  need(h.previous === null || isHex(h.previous, 64), "previous");
  const [nonce, ciphertext] = [bytes(h.nonce), bytes(h.ciphertext)];
  need(nonce.length === 12 && ciphertext.length >= 16, "nonce and ciphertext");
  if (Object.hasOwn(h, "live")) {
    need(isObject(h.live) && RECORD.live.every((f) => Object.hasOwn(h.live, f)), "live");
    need(isHex(h.live.account, 64) && typeof h.live.slot === "string" && h.live.slot !== "", "live's slot");
    count(h.live.generation);
    need(isHex(h.live.operationID, 32) && h.level === "write" && h.previous === null, "live's operation");
  }
  const later = [...Object.keys(h).filter((f) => ![...RECORD.header, ...RECORD.headerOptional].includes(f)),
    ...Object.keys(h.live ?? {}).filter((f) => !RECORD.live.includes(f))];
  return { h, raw, signature, nonce, ciphertext, digest: sha(raw), later };
}

/** The plaintext: canonical bytes, in which every number is a double as JavaScript writes it. */
function open({ h, nonce, ciphertext }, key) {
  const { live: _, nonce: __, ciphertext: ___, ...rest } = h;
  const aad = Object.fromEntries(RECORD.header.filter((f) => Object.hasOwn(rest, f)).map((f) => [f, rest[f]]));
  const aead = createDecipheriv("aes-256-gcm", key, nonce);
  aead.setAAD(Buffer.from(canonical(aad)));
  aead.setAuthTag(ciphertext.subarray(-16));
  let raw;
  let plain;
  try {
    raw = Buffer.concat([aead.update(ciphertext.subarray(0, -16)), aead.final()]);
    plain = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw));
  } catch {
    need(false, "it does not open");
  }
  need(isShallow(plain, 64) && Buffer.from(canonical(plain)).equals(raw), "not canonical");
  closed(plain, RECORD.plaintext);
  count(plain.v);
  need(typeof plain.kind === "string" && ["id", "clock", "authority", "created"].every((f) => plain[f] === h[f]), "another header's");
  const over = canonical({ purpose: RECORD.id, namespace: h.namespace, author: h.author, epoch: h.epoch,
    nonce: [...nonce], operation: { ...plain, id: "" } });
  need(sha(over).slice(0, 32) === h.id, "its ID");
  return plain;
}

/** Check a payload of the engine's own kinds. `undefined` for one this version does not have. */
function readOwnKind({ h }, { kind, payload }, declared) {
  if (kind === RETIRED) need(false, "a kind a 1.0 library does not have");
  if (!Object.hasOwn(RECORD.kinds, kind)) return kind.startsWith("colophon.") ? undefined : true;
  if (kind === "colophon.accept" || kind === "colophon.decline") {
    const { proposals } = closed(payload, RECORD.kinds[kind]);
    need(Array.isArray(proposals) && proposals.length >= 1 && proposals.length <= RECORD.mostAnswered &&
      proposals.every((id) => isHex(id, 32)), "the suggestions it answers");
  } else if (kind === "colophon.takeBack") {
    const { sourceLibrary, publications } = closed(payload, RECORD.kinds[kind]);
    need(isHex(sourceLibrary, 64) && Array.isArray(publications) && publications.length >= 1 &&
      publications.length <= RECORD.mostTakenBack && publications.every((d) => isHex(d, 64)), "what it takes back");
  } else if (kind === SUGGESTION.kind) {
    need(h.level === "propose", "a suggestion is not a write");
    readSuggestion(payload, declared);
  } else if (kind === "colophon.importBatch") {
    readBatch(payload, { namespace: h.namespace, suggested: h.level === "propose" });
  } else readFile(kind, payload);
  return true;
}

/** What an entry that closed some writing kept of it: what it lists, and what its heads reach back
 *  to, over the headers held. `missing`: a header on the way is not held. A chain is of one author
 *  in one section, and of no live value: at any other header it ends. */
function keptBy({ digests, heads, member, namespace }, held) {
  const kept = new Set(digests);
  let missing = false;
  for (const head of heads)
    for (let at = head; at !== null; ) {
      const op = held.get(at);
      missing ||= op === undefined;
      if (!op || op.h.author !== member || op.h.namespace !== namespace || op.h.live) break;
      kept.add(at);
      at = op.h.previous;
    }
  return { kept, missing };
}

/** What becomes of a record by who was put out later: undefined if it is kept. */
function afterIt({ id, kept, heads }, { digest }, held) {
  const walks = heads.map((h) => keptBy({ digests: [], heads: [h.digest], member: id, namespace: h.namespace }, held));
  if (kept.includes(digest) || walks.some((w) => w.kept.has(digest))) return undefined;
  return walks.some((w) => w.missing) ? "held:unavailable" : "held:revokedBackdated";
}

/** What the law and its rules say of a member's writing at a time. */
const mayAt = ({ s, world }, id, namespace, level, ms) =>
  memberGranted(s, world, id, ms) ? mayWrite(s, world, id, namespace, level, ms) : "no";

/** What a later entry said of a record: "kept", "lost", "unavailable" while a header between a
 *  head and it may be missing, "in time" where the permission only ran out; undefined for nothing.
 *  "maybe kept": such a header is missing, and the permission stayed, so today's law may say yes.
 *  `asked`: the library before that entry, where what it keeps is only what the law then allowed. */
function closedSince(s, op, held) {
  const seen = { maybe: false };
  const said = boundary(s, op, held, seen);
  const since = !seen.maybe || op.h.live ? said : said === undefined ? "maybe kept" : said === "lost" ? "unavailable" : said;
  return { since, asked: seen.asked };
}
function boundary(s, { h, digest, member }, held, seen) {
  const created = date(h.created);
  let [closed, inTime] = [false, false];
  for (const c of s.closed.filter((c) => c.member === h.author && c.namespace === h.namespace && c.level === h.level)) {
    if (c.stays) {
      if (c.seq <= h.authority || closed || member.seq > h.authority || created > c.at) continue;
      const { kept, missing } = keptBy(c, held);
      if (kept.has(digest)) {
        seen.asked = undefined;
        return "kept";
      }
      seen.maybe ||= missing;
      continue;
    }
    if (c.seq > h.authority) {
      if (c.opens && c.until !== undefined && !closed && created <= c.until) {
        inTime = true;
        seen.asked ??= c.asked;
      }
      if (c.opens && inTime) continue;
      if (closed || member.seq > h.authority || created > (c.until ?? c.at) || c.opens) return "lost";
      const { kept, missing } = keptBy(c, held);
      seen.asked = c.asked && (seen.asked ?? c.asked);
      return kept.has(digest) ? "kept" : missing && !h.live ? "unavailable" : "lost";
    }
    closed = !c.opens;
  }
  return inTime ? "in time" : closed ? "lost" : undefined;
}

/** Does a record count as from one of the owner's devices? Its author was one at the entry it
 *  cites, and the entry after which it was one no longer, if there is one, keeps it. */
function isOwners(s, { h, digest }, held) {
  const close = s.closed.find((c) => c.seq > h.authority && c.member === h.author && c.namespace === h.namespace && c.level === "owner");
  return ownersAt(s, h.author, h.authority) && (!close || keptBy(close, held).kept.has(digest));
}
const IMPORTED = "colophon.importBatch";
const written = (op) => ([SUGGESTION.kind, IMPORTED].includes(op.plain.kind) ? op.plain.payload.children : [op.plain]);

/** Whether an answer counts: where a rule says who may write a field, only they settle a suggestion
 *  with it. A yes stands for who suggested and who says so, a no for who says so alone. */
function maySettle(s, proposal, answer, yes) {
  const { h } = answer;
  const by = yes ? [proposal.h.author, h.author] : [h.author];
  return written(proposal).every(({ kind, payload }) => {
    const document = kindAt(s.kinds[h.namespace] ?? [], kind, h.authority);
    return Object.entries(document?.rules?.writers ?? {}).every(([field, who]) =>
      (document.merge !== "replace" && !Object.hasOwn(payload, field)) ||
      who.some((w) => w === "any" || w === "maker" || by.includes(w) || (w === "controllers" && answer.owners)));
  });
}

/** What became of every suggestion. The answers are asked in the order of the fold, clock, author,
 *  ID, digest, whichever came first: the first that may settle it stands. Who suggested may take
 *  it back until then. An answer that does not come after what it answers counts for nothing. */
function answered(s, ops) {
  const proposals = new Map(ops.filter((op) => op.h.level === "propose").map((op) => [op.h.id, { op, state: "pending" }]));
  for (const op of ops.filter(({ h, plain }) => h.level === "write" && ["colophon.accept", "colophon.decline"].includes(plain.kind))) {
    const yes = op.plain.kind === "colophon.accept";
    for (const id of new Set(op.plain.payload.proposals)) {
      const p = proposals.get(id);
      if (!p || op.h.clock <= p.op.h.clock || op.member.held?.answers(p.op.plain, readsAt(op.member, op.h.namespace, op.h.authority), yes) === false) continue;
      const settles = maySettle(s, p.op, op, yes);
      const takesBack = !settles && !yes && op.h.author === p.op.h.author && p.state === "pending";
      if (!(settles || takesBack) || (p.state !== "pending" && !p.takenBack)) continue;
      Object.assign(p, { state: yes ? "accepted" : "declined", takenBack: takesBack, by: op });
    }
  }
  return proposals;
}

/** The order of the fold. The parts are hex digits and numbers, and each comparison is by them. */
const inOrder = (a, b) => {
  const at = a.findIndex((x, i) => x !== b[i]);
  return at < 0 ? 0 : a[at] < b[at] ? -1 : 1;
};
const isFile = (op) => op.plain.payload.children[0].kind.startsWith("colophon.blob");
const place = ({ h, digest }) => [h.clock, h.author, h.id, digest];

/** What a record can be, as the format lists it. */
export const RESULTS = ["admitted", "malformed", "badSignature", "newerFormat", ...["notGranted", "expired", "revoked", "wrongEpoch", "clockJump",
  "invalidPayload", "duplicateID"].map((why) => `refused:${why}`), ...["unavailable", "authorityBehind", "revokedBackdated"].map((why) => `held:${why}`)];

/** `world`: the laws as they stand, without the grants that ended. */
export function readRecords(s, world, { records, reader }) {
  const verdicts = records.map(() => undefined);
  const say = (at, verdict) => {
    if (!RESULTS.includes(verdict) && !MORE.terms?.results.includes(verdict)) throw new Error(`${verdict} is no result of a record`);
    verdicts[at] = verdict;
  };
  const read = [];
  const spent = new Map();
  records.forEach((env, at) => {
    try {
      const op = { ...readHeader(env), at };
      need(op.h.account === s.library, "another library's");
      const member = s.members.get(op.h.author) ?? s.left.get(op.h.author);
      need(member !== undefined, "nobody of this library", "notGranted");
      need(signed(member.point, op.raw, op.signature, "ieee-p1363"), "signature", "badSignature");
      read.push({ ...op, member });
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      say(at, error.code === "notGranted" ? "refused:notGranted" : error.code);
    }
  });
  read.sort((a, b) => inOrder(place(a), place(b)));
  const held = new Map(read.map((op) => [op.digest, op]));
  // `writes` counts in all sections together, and they are read here one after the other.
  if (new Set(read.filter((op) => op.member.held?.writes !== undefined).map((op) => op.h.namespace)).size > 1) throw new NotRead("terms");
  const sections = [...new Set(read.map((op) => op.h.namespace))].sort();
  const out = Object.fromEntries(sections.map((name) => [name, readSection(s, world, name, read.filter((op) => op.h.namespace === name), held, reader, say, spent)]));
  return { verdicts, sections: out };
}

function readSection(s, world, name, read, held, reader, say, spent) {
  const documents = own(s.kinds, name);
  if (!documents) throw new NotRead("sectionsWithoutKinds");
  const keys = s.epochs[name].map((_, i) => openEpoch(s, { ...reader, namespace: name, epoch: i + 1 }));
  const seen = new Set();
  // What a clock is measured from.
  let highest = 0;
  const ops = [];
  for (const op of read) {
    const { h, member } = op;
    // It counts from the entry that let its writer in, whatever else is said of it.
    const tooFar = h.clock > highest + RECORD.clockAhead;
    if (!tooFar && h.authority >= member.seq) highest = h.clock;
    const created = date(h.created);
    const { since, asked } = closedSince(s, op, held);
    if (since === "unavailable") {
      say(op.at, "held:unavailable");
      continue;
    }
    const settled = since !== undefined && since !== "maybe kept";
    // Only a change of law keeps what the law and its rules refused.
    // Of several entries that ask, the first: what it was written under.
    const then = since === "kept" || member.out === undefined ? asked : member.asked && (asked ?? member.asked);
    const says = since === "lost" ? "no" : then ? mayAt(then, member.id, name, h.level, created)
      : settled || member.out !== undefined ? "yes" : mayAt({ s, world }, member.id, name, h.level, created);
    if (says !== "yes" && (since === "maybe kept" || says === "unknown")) {
      say(op.at, since === "maybe kept" ? "held:unavailable" : "newerFormat");
      continue;
    }
    const given = readsAt(member, name, h.authority);
    const access = given?.access;
    if (says !== "yes" || member.seq > h.authority || ACCESS.indexOf(access) < ACCESS.indexOf(h.level)) {
      say(op.at, "refused:notGranted");
      continue;
    }
    if (created > member.ends) {
      say(op.at, "refused:expired");
      continue;
    }
    // Whoever is out wrote what the entry that put them out keeps, and nothing that cites it.
    const lost = member.out === undefined ? undefined : h.authority >= member.out ? "refused:revoked" : afterIt(member, op, held);
    if (lost) {
      say(op.at, lost);
      continue;
    }
    if (h.authority > s.branch.length) {
      say(op.at, "held:authorityBehind");
      continue;
    }
    // The epoch is the newest at the entry the record cites.
    if (h.epoch !== s.made[name].filter((seq) => seq <= h.authority).length) {
      say(op.at, "refused:wrongEpoch");
      continue;
    }
    op.owners = isOwners(s, op, held);
    if (tooFar) {
      say(op.at, "refused:clockJump");
      continue;
    }
    // Each ID its writer uses counts once, whatever the record turns out to hold.
    const used = spent.get(h.author) ?? new Set();
    if (used.size >= member.held?.writes && !used.has(h.id)) {
      say(op.at, "refused:budgetSpent");
      continue;
    }
    spent.set(h.author, used.add(h.id));
    const key = keys[h.epoch - 1];
    if (!key) {
      say(op.at, "held:unavailable");
      continue;
    }
    const { live } = h;
    try {
      need(!live || (live.account === s.library && live.generation === h.clock && live.operationID === h.id), "a stamp of another record");
      op.plain = open(op, key);
      // Said before anything about what the record holds: a later version may hold something else.
      const known = op.later.length > 0 || op.plain.v !== RECORD.version ? undefined : readOwnKind(op, op.plain, true);
      need(known === undefined || !live, "a section with kinds has no live values");
      need(member.held?.lets(op.plain, given) ?? true, "more than its terms let it", "outOfScope");
      const kinds = known ? written(op).map((r) => kindAt(documents, r.kind, h.authority)) : [];
      need(known && kinds.every((kind) => (kind?.language ?? 1) <= KIND.language), "something this version does not have", "newerFormat");
      if (op.plain.kind === IMPORTED) {
        need(member.imports && !member.held?.conditions, "an import by who may not import", "notGranted");
        need(kinds[0] ? hasShape(kinds[0], op.plain.payload.children[0].payload) : isFile(op), "a record its kind does not have");
      }
      need(!seen.has(`${h.author} ${h.id}`), "an ID used twice", "duplicateID");
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      say(op.at, { malformed: "refused:invalidPayload", notGranted: "refused:notGranted", duplicateID: "refused:duplicateID", outOfScope: "refused:outOfScope" }[error.code] ?? error.code);
      continue;
    }
    seen.add(`${h.author} ${h.id}`);
    say(op.at, "admitted");
    ops.push(op);
  }
  const requests = ops.filter((op) => op.plain.kind === "colophon.takeBack");
  const gone = new Set(requests.length > 0 ? more("takeBack", requests, ops.filter((op) => op.plain.kind === IMPORTED), documents) : []);
  const proposals = answered(s, ops);
  const writes = [];
  const bound = new Set();
  for (const op of ops.filter((op) => !gone.has(op))) {
    const { h, plain } = op;
    if (plain.kind === IMPORTED) {
      const { key, evidence, children: [child] } = plain.payload;
      // The first batch with a key has it. The same again does nothing, and neither does another.
      if (bound.has(key)) continue;
      bound.add(key);
      // It is made by who wrote it first, at the importer's place, and counts as an owner's
      // device's if the importer is one.
      if (!isFile(op)) writes.push({ id: outputID(s.library, name, key, child.key), kind: child.kind,
        author: evidence.written?.author ?? h.author, controller: op.owners, authority: h.authority, payload: child.payload, place: place(op) });
      continue;
    }
    if (plain.kind.startsWith("colophon.") && plain.kind !== SUGGESTION.kind) continue;
    const p = proposals.get(h.id);
    if (h.level === "propose" && p.state !== "accepted") continue;
    // A suggestion is made by who suggested it, and takes effect where the yes to it stands.
    const by = h.level === "propose" ? p.by : undefined;
    const controller = op.owners || by?.owners === true;
    writes.push({ id: h.id, kind: plain.kind, author: h.author, accepter: by?.h.author, controller, authority: h.authority,
      payload: plain.payload, place: [...place(by ?? op).slice(0, 3), op.digest] });
  }
  writes.sort((a, b) => inOrder(a.place, b.place));
  const { records, refused } = foldGroups(kindsNow(documents), writes, (kind, op) => kindAt(documents, kind, op.authority));
  return {
    records: Object.fromEntries(Object.entries(records).filter(([, all]) => all.length > 0)),
    proposals: Object.fromEntries([...proposals].map(([id, p]) => [id, p.state])),
    withoutEffect: Object.keys(refused).length,
  };
}
