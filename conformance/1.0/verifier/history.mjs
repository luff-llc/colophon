// A second reader of a library's law history, written from the rules and sharing no code with
// the Rust core. It reads a genesis, law entries, receipts and heads.
//
// Not read here: vault slots, epochs and shares (`access` and `retained` in a law entry), forks,
// and every entry kind that leaves with the old approvals, except the one way a home is
// appointed today. A history that needs any of these throws `NotRead`: it is never guessed at.
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import {
  Refused, accountsOf, byCodePoint, canonical, closed, install, keysOf, levelOf, need, permits, readLaw,
  readStatement, same, seenHolds, speaks, visible, RULES,
} from "./law.mjs";

export class NotRead extends Error {}
class Held extends Error {}

const DOMAIN = "colophon-law/v1";
const KEY_DOMAIN = "colophon-law/key/v1";
const MARKER = "colophon/authority/6";
const KEY_ID = /^[0-9a-f]{32}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const WINDOW = 300_000;
const LEAD = 60_000;
export const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const keyId = (point) => sha(point).slice(0, 32);

function bytes(text, code = "malformed") {
  need(typeof text === "string", "expected base64");
  const out = Buffer.from(text, "base64");
  need(out.toString("base64") === text, "not padded base64", code);
  return out;
}
function date(text) {
  need(typeof text === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3})?Z$/.test(text), "date");
  const ms = Date.parse(text);
  need(!Number.isNaN(ms), "date");
  return ms;
}
const seconds = (ms) => Math.floor(ms / 1000);

/** The value of canonical JSON bytes: anything written another way is malformed. */
function readBody(raw, bound) {
  need(raw.length <= bound, "too long");
  let value;
  try {
    value = JSON.parse(raw.toString("utf8"));
  } catch {
    need(false, "not JSON");
  }
  need(Buffer.from(canonical(value)).equals(raw), "not canonical");
  return value;
}

// ---- signatures -------------------------------------------------------------------------------

function publicKey(point) {
  need(point.length === 65 && point[0] === 4, "a 65-byte point");
  const part = (from) => point.subarray(from, from + 32).toString("base64url");
  try {
    return createPublicKey({ format: "jwk", key: { kty: "EC", crv: "P-256", x: part(1), y: part(33) } });
  } catch {
    return need(false, "not a point of P-256");
  }
}
const signed = (point, message, signature, dsaEncoding) =>
  verifySignature("sha256", message, { key: publicKey(point), dsaEncoding }, signature);

/**
 * One signature by a controller; a passkey's needs its user present, and verified unless
 * being `present` will do and the key itself does not ask for more. */
function checkSignature(controller, message, signature, assertion, present = false) {
  const bad = (ok, why) => need(ok, why, "badSignature");
  const { key } = controller;
  const point = bytes(key.signing);
  bad((key.form === "webauthn") === (assertion !== undefined), "an assertion exactly from a passkey");
  if (!assertion) {
    bad(signature.length === 64 && signed(point, message, signature, "ieee-p1363"), "signature");
    return;
  }
  let client;
  try {
    client = JSON.parse(assertion.clientData.toString("utf8"));
  } catch {
    bad(false, "clientData");
  }
  const data = assertion.authenticatorData;
  bad(client.type === "webauthn.get" && (client.crossOrigin ?? false) === false, "clientData");
  bad(client.challenge === createHash("sha256").update(message).digest("base64url"), "challenge");
  bad(client.origin === `https://${key.rp}`, "origin");
  bad(data.length >= 37 && data.subarray(0, 32).equals(createHash("sha256").update(key.rp).digest()), "rp");
  const flags = present && controller.verification !== true ? 0x01 : 0x05;
  bad((data[32] & flags) === flags, "user present and verified");
  const over = Buffer.concat([data, createHash("sha256").update(assertion.clientData).digest()]);
  bad(signed(point, over, signature, "der"), "signature");
}

function readAssertion(a) {
  if (a === undefined) return undefined;
  closed(a, ["authenticatorData", "clientData"]);
  return { authenticatorData: bytes(a.authenticatorData), clientData: bytes(a.clientData) };
}

function readController(c) {
  closed(c, ["key", "label", "roles"], ["holder", "verification", "audiences"]);
  const raw = c.key?.form === "raw";
  need(raw || c.key?.form === "webauthn", "key form");
  closed(c.key, raw ? ["form", "signing"] : ["form", "signing", "rp", "credential"],
    raw ? ["agreement"] : ["origins", "authorityOrigins"]);
  const points = [bytes(c.key.signing), ...(c.key.agreement ? [bytes(c.key.agreement)] : [])];
  points.forEach(publicKey);
  need(typeof c.label === "string" && Array.isArray(c.roles), "a controller");
  return { id: keyId(points[0]), points, value: c };
}

// ---- envelopes and entries --------------------------------------------------------------------

function readEnvelope(env) {
  closed(env, ["body"], ["signature", "assertion", "cosignatures", "additions"]);
  const raw = bytes(env.body);
  const body = readBody(raw, 1_048_576);
  const item = (i) => ({ signer: i.signer, signature: bytes(i.signature), assertion: readAssertion(i.assertion) });
  const items = (list) => {
    if (list === undefined) return [];
    need(Array.isArray(list) && list.length > 0, "an empty list is left out");
    list.forEach((i) => need(KEY_ID.test(closed(i, ["signer", "signature"], ["assertion"]).signer), "signer"));
    need(list.every((i, n) => n === 0 || list[n - 1].signer < i.signer), "signers rise");
    return list.map(item);
  };
  const primary = env.signature === undefined ? undefined : item({ ...env, signer: body.by });
  need(primary || (!env.assertion && !env.cosignatures && !env.additions), "an unsigned envelope is its body");
  const votes = [...(primary ? [primary] : []), ...items(env.cosignatures)];
  need(new Set(votes.map((v) => v.signer)).size === votes.length, "a signer signs once");
  return { raw, body, digest: sha(raw), id: sha(canonical(env)), votes, additions: items(env.additions) };
}

const HEADER = ["protocol", "seq", "previous", "issued", "by", "kind"];

function readEntry(env) {
  const e = readEnvelope(env);
  const b = e.body;
  for (const f of HEADER) need(Object.hasOwn(b, f), `${f} is missing`);
  need(b.protocol === MARKER, "marker");
  need(Number.isSafeInteger(b.seq) && b.seq > 0, "seq");
  need(b.seq === 1 ? b.previous === null : DIGEST.test(b.previous), "previous");
  need(KEY_ID.test(b.by), "by");
  return { ...e, issued: date(b.issued) };
}

/** `{body, signature}` by one raw key, as a receipt, a head and a request are. */
function readSigned(env) {
  closed(env, ["body", "signature"]);
  const raw = bytes(env.body);
  return { raw, body: readBody(raw, 16_384), signature: bytes(env.signature) };
}
const embedded = (text) => readBody(bytes(text), 1_048_576);

// ---- the state a history folds into -----------------------------------------------------------

/** The law of a library before its first law entry, read off its genesis keyring. */
function foundingLaw(ring, controllers) {
  need(ring.countBy === "keys" && ring.policy.memberRule === "single", "keyring");
  const any = (rules) => (rules.length === 0 ? "nobody" : rules.length === 1 ? rules[0] : { atLeast: 1, of: rules });
  const having = (...roles) =>
    controllers.filter((c) => roles.some((r) => c.value.roles.includes(r))).map((c) => ({ key: c.id }));
  const levels = { read: "use", member: "use" };
  for (const act of ["rekey", "grant", "renew", "widen", "revoke", "endSessions"]) levels[act] = "sensitive";
  return readLaw({
    use: any(controllers.map((c) => ({ key: c.id }))),
    sensitive: any(having("approve")),
    amend: { atLeast: ring.threshold, of: having("control") },
    defaultLevel: "amend",
    levels,
    grants: [{ id: "colophon.rekey", holder: any(having("control", "recover")), acts: ["rekey"], reach: "sensitive" }],
  });
}

function genesis(e) {
  closed(e.body, [...HEADER, "label", "namespaces", "keyring"]);
  const ring = e.body.keyring;
  const controllers = ring.controllers.map(readController).sort((a, b) => byCodePoint(a.id, b.id));
  if (controllers.length !== 1 || e.votes.length !== 1 || e.additions.length > 0 || e.body.namespaces.length > 0)
    throw new NotRead("a genesis with several keys or with namespaces");
  need(e.body.by === controllers[0].id, "by", "badSignature");
  checkSignature(controllers[0].value, e.raw, e.votes[0].signature, e.votes[0].assertion);
  const points = new Set();
  for (const p of [...controllers[0].points, bytes(ring.vault.signing), bytes(ring.vault.agreement)]) take(points, p);
  return {
    library: e.digest, branch: [e.digest], issued: e.issued, law: foundingLaw(ring, controllers), owned: {},
    keys: new Map(controllers.map((c) => [c.id, c.value])), points, members: new Map(), proposals: new Map(),
  };
}

/** A public point is new to the library, as itself and as a key ID. */
function take(points, point) {
  for (const form of [point.toString("hex"), keyId(point)]) {
    need(!points.has(form), "a key is used twice");
    points.add(form);
  }
}

const worldOf = (s, libraries) => ({ ...libraries, ...s.owned, [s.library]: s.law });
/** The ordering home. The cases have one home at most. */
const homeOf = (s) => [...s.members.values()].find((m) => m.home);

export function memberGranted(s, world, id, ms) {
  return s.law.grants.some((g) => g.id === id && g.acts.includes("member") && levelOf(s.law, "member") !== "amend" &&
    (g.expires === undefined || seconds(ms) <= g.expires) && speaks(world, [id], g.holder));
}

/** When the ordering home first recorded `entry`, by its receipt or by a head that covers it. */
function recordedAt(s, home, entry, branch, evidence) {
  const times = [];
  const attempt = (env, read) => {
    try {
      const r = readSigned(env);
      need(r.body.by === home?.id && r.body.account === s.library, "not the ordering home");
      need(signed(home.point, r.raw, r.signature, "ieee-p1363"), "signature", "badSignature");
      const at = read(r.body);
      need(at >= entry.issued && at <= entry.issued + WINDOW, "outside the window");
      times.push(at);
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
    }
  };
  for (const env of evidence.receipts)
    attempt(env, (b) => {
      closed(b, ["protocol", "account", "object", "received", "by"]);
      need(b.protocol === "colophon/receipt/5" && b.object === entry.digest, "another entry");
      return date(b.received);
    });
  for (const env of evidence.heads)
    attempt(env, (b) => {
      closed(b, ["protocol", "account", "authority", "issued", "by"]);
      closed(b.authority, ["seq", "digest"]);
      need(b.protocol === "colophon/head/5" && b.authority.seq >= entry.body.seq &&
        branch[b.authority.seq - 1] === b.authority.digest, "another history");
      return date(b.issued);
    });
  if (times.length === 0) throw new Held("nobody recorded it");
  return Math.min(...times);
}

// ---- a law entry ------------------------------------------------------------------------------

const VOTE = ["keys", "evidence", "statement"];
const CHANGE = ["law", ...VOTE];
const CARRIED = ["accounts", "founded", "members", "access", "removed", "retained", "proofs"];
const OPERATIONS = {
  amend: [CHANGE, CARRIED], propose: [CHANGE, CARRIED], proposeRecovery: [CHANGE, CARRIED],
  cancel: [VOTE, ["proofs"]], act: [VOTE, []], enact: [["proposal"], []],
};

function readOperation(e) {
  const operation = e.body.operation;
  need(typeof operation === "string" && Object.hasOwn(OPERATIONS, operation), "operation");
  const [required, optional] = OPERATIONS[operation];
  closed(e.body, [...HEADER, "revision", "operation", ...required], optional);
  return operation;
}

function readProof(proof) {
  if (typeof proof === "string") return { signature: bytes(proof, "badSignature") };
  const { signature, ...assertion } = closed(proof, ["signature", "authenticatorData", "clientData"]);
  return { signature: bytes(signature), assertion: readAssertion(assertion) };
}

/** Each key the entry brings in signs it, or signs its own descriptor for this library. */
function newKeys(s, brought, { evidence, proofs }) {
  if (proofs !== undefined) {
    need(proofs !== null && typeof proofs === "object" && !Array.isArray(proofs), "proofs");
    const ids = Object.keys(proofs);
    need(ids.length > 0, "an empty proofs is left out");
    need(ids.every((id) => brought.some((c) => c.id === id) && !Object.hasOwn(evidence, id)), "a proof too many");
  }
  for (const c of brought) {
    if (proofs && Object.hasOwn(proofs, c.id)) {
      const { signature, assertion } = readProof(proofs[c.id]);
      const statement = { domain: KEY_DOMAIN, target: s.library, key: c.value };
      checkSignature(c.value, Buffer.from(canonical(statement)), signature, assertion, true);
    } else need(Object.hasOwn(evidence, c.id) || s.law.proveNewKeys === false, "an unproven key", "badSignature");
  }
}

/** The keys that signed both the entry and exactly this statement. */
function votes(e, keys) {
  const { statement, evidence } = e.body;
  need(e.votes.length > 0 && e.additions.length === 0, "a law entry is signed and proves no addition");
  need(evidence !== null && typeof evidence === "object" && !Array.isArray(evidence), "evidence");
  need(same(Object.keys(evidence).sort(), e.votes.map((v) => v.signer).sort()), "evidence by every signer");
  return e.votes.map((v) => {
    const controller = keys.get(v.signer);
    need(controller, "unknown signer", "badSignature");
    const { signature, assertion } = readProof(evidence[v.signer]);
    checkSignature(controller, e.raw, v.signature, v.assertion);
    checkSignature(controller, Buffer.from(canonical(statement)), signature, assertion);
    return v.signer;
  });
}

function readOwned(s, accounts, founded, libraries) {
  if (founded !== undefined) {
    need(founded !== null && typeof founded === "object" && !Array.isArray(founded), "founded");
    need(Object.keys(founded).length > 0, "an empty founded is left out");
    for (const [id, nonce] of Object.entries(founded)) {
      need(accounts && Object.hasOwn(accounts, id), "a nonce for an account that is not carried");
      need(typeof nonce === "string", "nonce");
      const bytes = Buffer.byteLength(nonce);
      need(bytes >= 1 && bytes <= 128, "nonce");
    }
  }
  if (accounts === undefined) return {};
  need(accounts !== null && typeof accounts === "object" && !Array.isArray(accounts), "accounts");
  need(Object.keys(accounts).length > 0, "an empty accounts is left out");
  for (const [id, file] of Object.entries(accounts)) {
    let law;
    try {
      law = readLaw(file);
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      need(false, error.message);
    }
    need(same(law, file), "the normal form of the law");
    need(id !== s.library && !Object.hasOwn(libraries, id), "another library's ID");
    need(same(law.amend, { account: s.library, level: "amend" }) && law.recovery === "nobody", "amended elsewhere");
    const isNew = !Object.hasOwn(s.owned, id);
    need(isNew === Boolean(founded && Object.hasOwn(founded, id)), "exactly the founded accounts have a nonce");
    if (isNew) {
      const from = canonical({ domain: "colophon-law/account/v1", law: file, nonce: founded[id] });
      need(id === `a${sha(from)}`, "the ID its law and nonce give");
    }
  }
  return accounts;
}

function readMembers(s, items) {
  if (items === undefined) return [];
  need(Array.isArray(items) && items.length > 0, "an empty members is left out");
  const admitted = items.map((item) => {
    need(["request", "terms", "shares"].every((f) => Object.hasOwn(item, f)), "a member");
    const r = readSigned(embedded(item.request));
    const b = r.body;
    need(b.protocol === "colophon/request/5" && DIGEST.test(b.account), "request");
    const [signing, agreement] = [bytes(b.member.signing), bytes(b.member.agreement)];
    need(signed(signing, r.raw, r.signature, "ieee-p1363"), "request", "badSignature");
    need(b.account === s.library, "a request to another library");
    if (item.shares.length > 0 || item.terms.records) throw new NotRead("a member with record access");
    closed(item, ["request", "terms", "shares"], Object.keys(item));
    need(Object.keys(item).length === 3, "unknown field", "newerFormat");
    return { id: keyId(signing), point: signing, points: [signing, agreement], home: false };
  });
  need(new Set(admitted.map((m) => m.id)).size === admitted.length, "a member is admitted once");
  return admitted;
}

function readRemoved(items) {
  if (items === undefined) return [];
  need(Array.isArray(items) && items.length > 0, "an empty removed is left out");
  const ids = items.map((i) => closed(i, ["member", "kept", "heads"]).member);
  need(new Set(ids).size === ids.length, "a member is removed once");
  return ids;
}

function applyLaw(s, e, evidence, now) {
  let operation = readOperation(e);
  const world = worldOf(s, evidence.libraries);
  const enact = operation === "enact";
  let source = e;
  if (enact) {
    source = s.proposals.get(e.body.proposal)?.entry;
    need(source, "no such proposal waits");
    need(e.votes.length === 0 && e.body.by === source.body.by, "an enactment is unsigned, by the proposer");
    operation = source.body.operation;
  }
  const act = operation === "act";
  const b = source.body;
  const statement = readStatement(b.statement);
  need(statement.domain === DOMAIN && statement.target === s.library, "another domain or library");
  const everyday = act && levelOf(s.law, statement.act ?? "") === "use";
  need(everyday || (e.body.revision === s.law.revision && b.revision === s.law.revision), "revision");
  if (!act)
    need(seenHolds(world, statement.seen) && statement.seen.some((p) => p.account === s.library), "seen");
  if (b.access !== undefined || b.retained !== undefined) throw new NotRead("record access");

  const keys = new Map(s.keys);
  const points = new Set(s.points);
  need(Array.isArray(b.keys), "keys");
  const brought = b.keys.map(readController);
  for (const c of brought) {
    c.points.forEach((p) => take(points, p));
    keys.set(c.id, c.value);
  }
  const signers = votes(source, keys);
  newKeys(s, brought, b);
  const owned = readOwned(s, b.accounts, b.founded, evidence.libraries);
  const admitted = readMembers({ ...s, points }, b.members);
  const removed = readRemoved(b.removed);
  const seen = visible(world, statement.seen);

  if (act) {
    need(statement.act !== undefined && statement.act !== "cancel", "an act");
    need(b.keys.length === 0, "an act brings no keys");
    const at = recordedAt(s, homeOf(s), e, [...s.branch, e.digest], evidence);
    if (at > now) throw new Held("recorded later than this clock");
    need(seenHolds(world, statement.seen, everyday) && permits(seen, signers, s.library, statement.act, seconds(at)),
      "not permitted", "badSignature");
    return s;
  }
  if (operation === "cancel") {
    need(statement.act === "cancel", "a cancellation");
    need(speaks(seen, signers, s.law.amend) || speaks(seen, signers, s.law.veto), "may not cancel", "badSignature");
    return { ...s, law: { ...s.law, revision: s.law.revision + 1 }, proposals: new Map() };
  }

  const recovery = operation === "proposeRecovery";
  let later;
  try {
    need(same(readLaw(b.law), b.law), "the normal form of the law");
  } catch (error) {
    if (error.code !== "newerFormat") throw error;
    later = error;
  }
  need(statement.amend === sha(canonical(b.law)), "the statement names another law");
  need(speaks(seen, signers, recovery ? s.law.recovery : s.law.amend), "may not change the law", "badSignature");
  if (later) throw later;
  if (operation !== "amend" && !enact)
    return { ...s, proposals: new Map(s.proposals).set(e.digest, { entry: e, home: homeOf(s) }) };
  if (enact) {
    const { home } = s.proposals.get(source.digest);
    const at = recordedAt(s, home, source, s.branch, evidence);
    need(e.issued >= at + (recovery ? s.law.recoveryDelay : s.law.amendDelay) * 1000, "enacted too early");
    if (now < e.issued) throw new Held("not yet");
  } else need(s.law.amendDelay === 0, "this law waits: propose it", "badSignature");
  return change(s, b.law, { keys, points, owned, admitted, removed });
}

/** Put a law in force, with the accounts and members it brings and ends. */
function change(s, law, { keys, points, owned, admitted, removed }) {
  const next = { ...s, law: install(s.law, law), keys, points, proposals: new Map(), owned: { ...s.owned } };
  for (const [id, l] of Object.entries(owned)) next.owned[id] = s.owned[id] ? install(s.owned[id], l) : l;
  const rules = [...RULES.map((r) => next.law[r]), ...next.law.grants.map((g) => g.holder)];
  const named = new Set(rules.flatMap(accountsOf));
  const ended = new Set();
  for (const id of Object.keys(next.owned))
    if (!named.has(id)) {
      keysOf(next.owned[id].use).forEach((k) => ended.add(k));
      delete next.owned[id];
    }
  for (const l of Object.values(next.owned)) keysOf(l.use).forEach((k) => ended.delete(k));
  next.law.grants = next.law.grants.filter((g) => !ended.has(g.id));

  const granted = (l, id) => l.grants.some((g) => g.id === id && g.acts.includes("member"));
  next.members = new Map(s.members);
  const gone = [...s.members.values()].filter((m) => !m.home && granted(s.law, m.id) && !granted(next.law, m.id));
  gone.forEach((m) => next.members.delete(m.id));
  need(removed.every((id) => gone.some((m) => m.id === id)), "removed names a member this does not end");
  for (const m of admitted) {
    need(granted(next.law, m.id), "a member without its grant");
    m.points.forEach((p) => take(points, p));
    next.members.set(m.id, m);
  }
  return next;
}

/** The one way a home is appointed today: a transition with nothing else in it, due at once. */
function appointHome(s, e) {
  closed(e.body, [...HEADER, "transition", "receipts"]);
  const t = readEnvelope(embedded(e.body.transition));
  const item = t.body.change?.homes?.appoint?.[0];
  if (s.members.size > 0 || !same(t.body.change, { homes: { appoint: [item] } }))
    throw new NotRead("any other transition");
  need(e.votes.length === 0 && e.body.by === t.body.by && e.body.receipts.length === 0, "activate");
  need(t.body.account === s.library && t.body.anchor.digest === s.branch.at(-1), "anchor");
  t.votes.forEach((v) => {
    need(s.keys.has(v.signer), "unknown signer", "badSignature");
    checkSignature(s.keys.get(v.signer), t.raw, v.signature, v.assertion);
  });
  need(speaks({ [s.library]: s.law }, t.votes.map((v) => v.signer), s.law.amend), "transition", "badSignature");
  const r = readSigned(embedded(item.request));
  const point = bytes(r.body.member.signing);
  need(r.body.account === s.library && signed(point, r.raw, r.signature, "ieee-p1363"), "request", "badSignature");
  const points = new Set(s.points);
  [point, bytes(r.body.member.agreement)].forEach((p) => take(points, p));
  const id = keyId(point);
  const grant = { id, holder: { key: id }, acts: ["member"], passOn: false, reach: "sensitive", since: 0 };
  const law = install(s.law, { ...s.law, grants: [...s.law.grants, grant] });
  return { ...s, law, points, members: new Map([[id, { id, point, home: true }]]) };
}

function apply(s, e, evidence, now) {
  need(e.issued >= s.issued, "issued before the entry it follows");
  let next;
  if (e.body.kind === "law") next = applyLaw(s, e, evidence, now);
  else if (e.body.kind === "activate") next = appointHome(s, e);
  else throw new NotRead(`entry kind ${e.body.kind}`);
  if (e.issued > now + LEAD) throw new Held("issued ahead of this clock");
  return { ...next, branch: [...s.branch, e.digest], issued: e.issued };
}

/** Read a history: its branch, the law entries set aside, and the state at its end. */
export function verify({ entries, receipts = [], heads = [], libraries = {}, now }) {
  const clock = date(now);
  const laws = {};
  for (const [id, theirs] of Object.entries(libraries)) {
    const v = verify({ entries: theirs, now });
    if (v.result !== "ok" || v.state.library !== id) throw new Error(`library ${id} does not verify`);
    laws[id] = v.state.law;
  }
  const evidence = { receipts, heads, libraries: laws };
  const setAside = {};
  const waiting = [];
  for (const env of entries) {
    try {
      waiting.push(readEntry(env));
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      setAside[sha(canonical(env))] = error.code;
    }
  }
  const at = (seq) => waiting.filter((e) => e.body.seq === seq);
  const [first, ...others] = at(1);
  if (!first || others.length > 0) throw new NotRead("no single genesis");
  let state = genesis(first);
  let result = "ok";
  for (let moved = true; moved; ) {
    moved = false;
    const before = state;
    for (const e of at(before.branch.length + 1).filter((c) => c.body.previous === before.branch.at(-1))) {
      try {
        const next = apply(before, e, evidence, clock);
        if (moved) throw new NotRead("a fork");
        state = next;
        moved = true;
      } catch (error) {
        if (error instanceof Held) result = "held";
        else if (error instanceof Refused && e.body.kind === "law") setAside[e.id] = error.code;
        else throw error;
      }
    }
  }
  return { result, setAside, state, world: worldOf(state, laws) };
}
