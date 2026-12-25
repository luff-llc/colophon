// The records of a section with declared kinds: what each is, and what they make together, in
// whatever order they arrive.
//
// Not read here: sections whose module reads the records itself, live values, imports and what
// takes them back, a writer whose access ended, and a section with more than one epoch.
import { createDecipheriv } from "node:crypto";
import { openEpoch, isNamespace } from "./epochs.mjs";
import { NotRead, bytes, memberGranted, readBody, readBatch, readFile, sha, signed } from "./history.mjs";
import { KIND, SUGGESTION, foldGroups, kindAt, kindsNow, readSuggestion } from "./kinds.mjs";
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

/** Is the member linked as one of the owner's at that entry of the history? */
const controls = (s, id, seq) => {
  const link = s.links.get(id);
  return link !== undefined && link.person === s.library && link.since <= seq;
};
const written = (op) => (op.plain.kind === SUGGESTION.kind ? op.plain.payload.children : [op.plain]);

/** Whether an answer counts: where a rule says who may write a field, only they settle a suggestion
 *  with it. A yes stands for who suggested and who says so, a no for who says so alone. */
function maySettle(s, proposal, answer, yes) {
  const { h } = answer;
  const by = yes ? [proposal.h.author, h.author] : [h.author];
  return written(proposal).every(({ kind, payload }) => {
    const document = kindAt(s.kinds[h.namespace] ?? [], kind, h.authority);
    return Object.entries(document?.rules?.writers ?? {}).every(([field, who]) =>
      (document.merge !== "replace" && !Object.hasOwn(payload, field)) ||
      who.some((w) => w === "any" || w === "maker" || by.includes(w) || (w === "controllers" && controls(s, h.author, h.authority))));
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
      if (!p || op.h.clock <= p.op.h.clock) continue;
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
const place = ({ h, digest }) => [h.clock, h.author, h.id, digest];

export function readRecords(s, { records, reader }) {
  const verdicts = records.map(() => undefined);
  const say = (at, verdict) => {
    verdicts[at] = verdict;
  };
  const read = [];
  records.forEach((env, at) => {
    try {
      const op = { ...readHeader(env), at };
      need(op.h.account === s.library, "another library's");
      const member = s.members.get(op.h.author);
      if (member === undefined) throw new NotRead("a record by who is not in");
      need(signed(member.point, op.raw, op.signature, "ieee-p1363"), "signature", "badSignature");
      read.push({ ...op, member });
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      say(at, error.code);
    }
  });
  read.sort((a, b) => inOrder(place(a), place(b)));
  const sections = [...new Set(read.map((op) => op.h.namespace))].sort();
  const out = Object.fromEntries(sections.map((name) => [name, readSection(s, name, read.filter((op) => op.h.namespace === name), reader, say)]));
  return { verdicts, sections: out };
}

function readSection(s, name, read, reader, say) {
  const documents = own(s.kinds, name);
  if (!documents || s.epochs[name].length !== 1) throw new NotRead("a section without kinds, or with several epochs");
  const key = openEpoch(s, { ...reader, namespace: name, epoch: 1 });
  const world = { [s.library]: s.law, ...s.owned };
  const seen = new Set();
  let highest = 0;
  const ops = [];
  for (const op of read) {
    const { h, member } = op;
    if (h.epoch !== 1 || h.authority > s.branch.length || !memberGranted(s, world, member.id, date(h.created)))
      throw new NotRead("a record under an authority that is not in force");
    const access = member.reads.find((r) => r.namespace === name)?.access;
    if (ACCESS.indexOf(access) < ACCESS.indexOf(h.level)) {
      say(op.at, "refused:notGranted");
      continue;
    }
    if (h.clock > highest + RECORD.clockAhead) {
      say(op.at, "refused:clockJump");
      continue;
    }
    highest = Math.max(highest, h.clock);
    const { live } = h;
    try {
      need(!live || (live.account === s.library && live.generation === h.clock && live.operationID === h.id), "a stamp of another record");
      op.plain = open(op, key);
      // Said before anything about what the record holds: a later version may hold something else.
      const known = op.later.length > 0 || op.plain.v !== RECORD.version ? undefined : readOwnKind(op, op.plain, true);
      need(known === undefined || !live, "a section with kinds has no live values");
      const kinds = known ? written(op).map((r) => kindAt(documents, r.kind, h.authority)) : [];
      need(known && kinds.every((kind) => (kind?.language ?? 1) <= KIND.language), "something this version does not have", "newerFormat");
      need(!seen.has(`${h.author} ${h.id}`), "an ID used twice", "duplicateID");
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      say(op.at, { malformed: "refused:invalidPayload", duplicateID: "refused:duplicateID" }[error.code] ?? error.code);
      continue;
    }
    seen.add(`${h.author} ${h.id}`);
    say(op.at, "admitted");
    if (["colophon.takeBack", "colophon.importBatch"].includes(op.plain.kind)) throw new NotRead("imports");
    ops.push(op);
  }
  const proposals = answered(s, ops);
  const writes = [];
  for (const op of ops) {
    const { h, plain } = op;
    if (plain.kind.startsWith("colophon.") && plain.kind !== SUGGESTION.kind) continue;
    const p = proposals.get(h.id);
    if (h.level === "propose" && p.state !== "accepted") continue;
    // A suggestion is made by who suggested it, and takes effect where the yes to it stands.
    const by = h.level === "propose" ? p.by : undefined;
    const controller = controls(s, h.author, h.authority) || (by !== undefined && controls(s, by.h.author, by.h.authority));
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
