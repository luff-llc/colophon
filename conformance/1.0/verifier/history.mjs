// A second reader of a library's law history, written from the rules and sharing no code with
// the Rust core. It reads a genesis, law entries, the entries that make and share epoch keys,
// receipts and heads.
//
// What it does not read is in `NOT_READ`. A history that needs any of that throws `NotRead`: it is
// never guessed at. Records are read in records.mjs.
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import {
  LEVELS, Refused, accountsOf, byCodePoint, canChange, canonical, closed, closed as closedTo, install, isObject, keysOf, levelOf, UNNAMED, need, own, permits, readLaw,
  rulesIn, rulesOf, settle, voiceOf, isPlain, isShallow,
  readStatement, same, seenHolds, speaks, spokenFor, visible, RULES,
} from "./law.mjs";
import { isNamed, isNamespace, readEpoch } from "./epochs.mjs";
import { ACCESS, RP, covered, date, isAddress, isAudience, readTerms, rising } from "./terms.mjs";
import { isPlainLine, isVisible, readDeclaration, updateKind } from "./kinds.mjs";

const ROLES = ["approve", "control", "recover", "sign"];

/** What this reader does not judge, listed in the format as `oneReader.parts` with what each is. */
export const NOT_READ = ["access", "foundedBefore", "linkByAccount", "oneFirstEntry", "recordsUnderAGrant",
  "rules", "sectionsWithoutKinds", "takeBack", "terms"];
export class NotRead extends Error {
  constructor(part) {
    if (!NOT_READ.includes(part)) throw new Error(`${part} is not listed as something this reader does not judge`);
    super(part);
  }
}
/** What reads those parts, by their names, where another file does (conformance/1.0/second). None unless it is given. */
export const MORE = {};
export const more = (part, ...given) => {
  if (!MORE[part]) throw new NotRead(part);
  return MORE[part](...given);
};
/** The sizes and numbers the format lists as `bounds`. */
export const BOUNDS = {
  authorityBody: 1_048_576, importBatch: 1_048_576, receiptBody: 512, receiptEnvelope: 1_024, receiptWindowSeconds: 300,
  clockLeadSeconds: 60, foundingNonce: 128, retainedHeads: 16, largestInteger: Number.MAX_SAFE_INTEGER, nesting: 64,
  namespaces: 64, foundingKeys: 64, slots: 256, forkSides: 64,
};
class Held extends Error {}
/** The history goes no further here: a later version may read the entry. */
class Stopped extends Error {}
/** The kinds of entry of this version, and those that only libraries founded before it have. */
export const KINDS = ["endSessions", "genesis", "keyring", "kind.update", "law", "library.combined",
  "namespace.add", "rekey", "renew", "vault"];
/** The fields of the entries that are not of the law, beside the header's. */
export const FIELDS = Object.fromEntries(Object.entries({
  endSessions: [["member"]], keyring: [["keyring"]], "kind.update": [["namespace", "document"]],
  "library.combined": [["into", "address", "at"], ["label"]], "namespace.add": [["namespaces", "epochs"]], rekey: [["epochs"]],
  renew: [["member", "shares"]], vault: [["vault", "slots", "previousVault"]],
}).map(([kind, [required, optional = []]]) => [kind, { required, optional }]));
/** The fields of what is signed beside the history. A request with more of them is of a later version, any other is none. */
export const SIGNED = Object.fromEntries(Object.entries({
  "colophon/request/5": [["protocol", "account", "member", "label", "kind", "terms", "created"], ["custody", "operator", "service"]],
  "colophon/receipt/5": [["protocol", "account", "object", "received", "by"]],
  "colophon/head/5": [["protocol", "account", "authority", "issued", "by"]],
  "colophon/member.link/1": [["protocol", "person", "project", "member", "home", "by", "seq", "head"]],
}).map(([marker, [required, optional = []]]) => [marker, { required, optional }]));
const closedEntry = (b) => closed(b, [...HEADER, ...FIELDS[b.kind].required], FIELDS[b.kind].optional);
const RETIRED = ["grant", "widen", "revoke", "member.link", "namespace.add.v2", "suspend", "activate", "vetoed", "final"];

/** What a `settle` states, and what it keeps: the entry at the forked place. */
export const FORK = { act: "law.settle", kept: ["seq", "digest"] };

const DOMAIN = "colophon-law/v1";
const KEY_DOMAIN = "colophon-law/key/v1";
const MARKER = "colophon/authority/6";
/** An act a law or a statement of a 1.0 library names. */
const isAct = (act) => /^[!-~]{1,1024}$/.test(act);
const LATER = /^colophon\/authority\/([7-9]|[1-9][0-9]{1,8})$/;
const EARLIER = "colophon/authority/5";
/** Text of this form: a list with such a text in it is none. */
const textLike = (form) => ({ test: (v) => typeof v === "string" && form.test(v) });
const KEY_ID = textLike(/^[0-9a-f]{32}$/);
const DIGEST = textLike(/^[0-9a-f]{64}$/);
const WINDOW = BOUNDS.receiptWindowSeconds * 1000;
/** Most bytes of what a passkey signs. */
const CLIENT_DATA = 8_192;
const LEAD = BOUNDS.clockLeadSeconds * 1000;
/** Objects and lists inside one another in anything that is signed, the outermost counted. */
const NESTING = BOUNDS.nesting;
export const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const keyId = (point) => sha(point).slice(0, 32);

export function bytes(text, code = "malformed") {
  need(typeof text === "string", "expected base64", code);
  const out = Buffer.from(text, "base64");
  need(out.toString("base64") === text, "not padded base64", code);
  return out;
}
export const seconds = (ms) => Math.floor(ms / 1000);
/**
 * What the law is asked about an entry's signers: at a time in milliseconds; or `lasting`, by no
 * grant that has an end and without a rule; or `might`, at that time, if every rule said yes. */
const liveAt = (asked) => (asked.lasting ? Infinity : seconds(asked.ms ?? asked));

/** Numbers in what is signed are whole, and no larger than every reader holds exactly. */
const isWhole = (v) => typeof v === "number" ? Number.isSafeInteger(v) && !Object.is(v, -0)
  : v === null || typeof v !== "object" || Object.values(v).every(isWhole);

/** The object in canonical JSON bytes: anything written another way is malformed. */
export function readBody(raw, bound) {
  need(raw.length <= bound, "too long");
  let value;
  try {
    value = JSON.parse(raw.toString("utf8"));
  } catch {
    need(false, "not JSON");
  }
  need(isObject(value), "an object");
  need(isShallow(value, NESTING), "nested too deep");
  need(isWhole(value), "a number that is not whole, or too large");
  need(Buffer.from(canonical(value)).equals(raw), "not canonical");
  return value;
}

/** The value of JSON text that others wrote: strict, but in any spelling. It throws. */
function strictJson(raw) {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const value = JSON.parse(text);
  canonical(value); // refuses half a surrogate pair
  const names = [];
  for (const [token, colon] of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?|[{}[\]]|-?\d[\d.eE+-]*/g)) {
    if (token === "{" || token === "[") need(names.push(new Set()) <= NESTING, "too deep");
    else if (token === "}" || token === "]") names.pop();
    else if (colon) {
      const name = JSON.parse(token.slice(0, -colon.length));
      need(!names.at(-1).has(name), "a name given twice");
      names.at(-1).add(name);
    } else if (token[0] !== '"') need(Number.isFinite(Number(token)), "a number too large");
  }
  need(isObject(value), "an object");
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
export const signed = (point, message, signature, dsaEncoding) =>
  verifySignature("sha256", message, { key: publicKey(point), dsaEncoding }, signature);

/**
 * One signature by a controller; a passkey's needs its user present, and verified unless
 * being `present` will do and the key itself does not ask for more. */
function checkSignature(controller, message, signature, assertion, present = false) {
  const bad = (ok, why) => need(ok, why, "badSignature");
  const { key } = controller;
  // Only a first entry gets here with one, and it is not read any further than its signatures.
  if (!FORMS.includes(key.form)) return;
  const point = bytes(key.signing);
  bad((key.form === "webauthn") === (assertion !== undefined), "an assertion exactly from a passkey");
  if (!assertion) {
    bad(signature.length === 64 && signed(point, message, signature, "ieee-p1363"), "signature");
    return;
  }
  bad(assertion.clientData.length <= CLIENT_DATA, "clientData");
  let client;
  try {
    client = strictJson(assertion.clientData);
  } catch {
    bad(false, "clientData");
  }
  const data = assertion.authenticatorData;
  bad(client.type === "webauthn.get" && (!Object.hasOwn(client, "crossOrigin") || client.crossOrigin === false), "clientData");
  bad(client.challenge === createHash("sha256").update(message).digest("base64url"), "challenge");
  const listed = isPlatformOrigin(client.origin) && (key.origins ?? []).includes(client.origin);
  bad(key.authorityOrigins ? key.authorityOrigins.includes(client.origin)
    : client.origin === `https://${key.rp}` || listed, "origin");
  bad(data.length >= 37 && data.subarray(0, 32).equals(createHash("sha256").update(key.rp).digest()), "rp");
  const flags = present && controller.verification !== true ? 0x01 : 0x05;
  bad((data[32] & flags) === flags, "user present and verified");
  const over = Buffer.concat([data, createHash("sha256").update(assertion.clientData).digest()]);
  bad(signed(point, over, signature, "der"), "signature");
}

function readAssertion(a, code) {
  if (a === undefined) return undefined;
  closed(a, ["authenticatorData", "clientData"]);
  return { authenticatorData: bytes(a.authenticatorData, code), clientData: bytes(a.clientData, code) };
}

/** The assertion an envelope carries: its parts are bounded, so that it can be read at all. */
function enveloped(a) {
  const read = readAssertion(a);
  need(!read || Object.values(read).every((part) => part.length <= CLIENT_DATA), "an assertion too long");
  return read;
}

const sized = (t, most) => typeof t === "string" && Buffer.byteLength(t) >= 1 && Buffer.byteLength(t) <= most;
const isPlatformOrigin = (o) => sized(o, 512) && /^(?!https?:)[!-~]*$/.test(o);

const FORMS = ["raw", "webauthn"];
/** A name people are shown: one plain line of 1 to `most` bytes, with something in it to see. */
const isShown = (v, most) => sized(v, most) && isPlainLine(v) && isVisible(v);

function readController(c, later) {
  // In a first entry a field nobody knows may be a newer version's; anywhere else it is wrong.
  const closed = (v, required, optional = []) => {
    if (later && isObject(v)) later.push(...Object.keys(v).filter((f) => ![...required, ...optional].includes(f)));
    return closedTo(v, required, later && isObject(v) ? Object.keys(v) : optional);
  };
  closed(c, ["key", "label", "roles"], ["holder", "verification", "audiences"]);
  const [raw, webauthn] = FORMS.map((form) => c.key?.form === form);
  need(raw || webauthn, "key form");
  need(!(raw ? ["rp", "credential", "origins", "authorityOrigins"] : webauthn ? ["agreement"] : []).some((f) => Object.hasOwn(c.key, f)),
    "a field of the other form");
  closed(c.key, webauthn ? ["form", "signing", "rp", "credential"] : ["form", "signing"],
    raw ? ["agreement"] : webauthn ? ["origins", "authorityOrigins"] : []);
  const points = [bytes(c.key.signing), ...(raw && c.key.agreement !== undefined ? [bytes(c.key.agreement)] : [])];
  points.forEach(publicKey);
  need(points.length < 2 || !points[0].equals(points[1]), "two different points");
  if (webauthn) {
    const { rp, credential, origins, authorityOrigins } = c.key;
    need(sized(rp, 253) && RP.test(rp), "rp");
    const length = bytes(credential).length;
    need(length >= 1 && length <= 1_023, "credential");
    const isWeb = (o) => o.startsWith("https://") && o.length <= 261 && RP.test(o.slice(8));
    need(origins === undefined || (rising(origins, 32) && origins.every((o) => isWeb(o) || isPlatformOrigin(o))), "origins");
    need(authorityOrigins === undefined || (rising(authorityOrigins, 32) && authorityOrigins.every((o) =>
      origins?.includes(o) || (isWeb(o) && (o.slice(8) === rp || o.endsWith(`.${rp}`))))), "authorityOrigins");
  }
  need(isShown(c.label, 200), "label");
  need(rising(c.roles, later ? Infinity : ROLES.length), "roles");
  const strange = c.roles.filter((r) => !ROLES.includes(r));
  later?.push(...strange);
  need(later || strange.length === 0, "roles");
  need(c.roles.includes("sign") ? c.roles.length === 1 && rising(c.audiences, 32) && c.audiences.every(isAudience)
    : c.audiences === undefined, "a key that signs calls, and nothing else, has audiences");
  need(c.verification === undefined || (c.verification === true && !raw), "verification");
  need(c.holder === undefined || isShown(c.holder, 64), "holder");
  return { id: keyId(points[0]), points, value: c };
}

// ---- envelopes and entries --------------------------------------------------------------------

function readEnvelope(env) {
  closed(env, ["body"], ["signature", "assertion", "cosignatures", "additions"]);
  const raw = bytes(env.body);
  const body = readBody(raw, BOUNDS.authorityBody);
  const short = (s) => need(s.length <= 80, "a signature's length") ?? s;
  const item = (i) => ({ signer: i.signer, signature: short(bytes(i.signature)), assertion: enveloped(i.assertion) });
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
  return { raw, body, digest: sha(raw), text: canonical(env), id: sha(canonical(env)), votes, additions: items(env.additions) };
}

export const HEADER = ["protocol", "seq", "previous", "issued", "by", "kind"];
/** The field in which an entry carries the recording of the entry before it, where that one needs one. */
export const NAMED = "recorded";

function readEntry(env) {
  const e = readEnvelope(env);
  const b = e.body;
  // Nothing else of a library that starts in a later format is this reader's to judge.
  need(!(b?.seq === 1 && LATER.test(b.protocol)), "the library's format", "newerFormat");
  for (const f of HEADER) need(Object.hasOwn(b, f), `${f} is missing`);
  // An entry of an earlier library is refused where it stands.
  need(b.protocol === MARKER || (b.protocol === EARLIER && b.kind !== "law"), "marker");
  need(Number.isSafeInteger(b.seq) && b.seq > 0, "seq");
  need(b.seq === 1 ? b.previous === null : DIGEST.test(b.previous), "previous");
  need(typeof b.by === "string" && KEY_ID.test(b.by) && typeof b.kind === "string", "by and kind");
  const issued = date(b.issued);
  if (b.seq === 1 || b.protocol !== MARKER) return { ...e, issued };
  const { recorded, ...body } = b;
  need(!Object.hasOwn(b, NAMED) || typeof recorded === "string", NAMED);
  return { ...e, body, recorded, issued };
}

/** A time as every writer of this format writes it: with a fraction only where it isn't a whole second. */
const asWritten = (ms) => new Date(ms).toISOString().replace(".000Z", "Z");

/** `{body, signature}` by one raw key, as a receipt, a head and a request are. */
function readSigned(env) {
  closed(env, ["body", "signature"]);
  const raw = bytes(env.body);
  return { raw, body: readBody(raw, 16_384), signature: bytes(env.signature) };
}
const embedded = (text) => readBody(bytes(text), BOUNDS.authorityBody);

// ---- the state a history folds into -----------------------------------------------------------

/**
 * The law a library has from its first entry on, until a change of law. Every key it is founded with is in `use`, the
 * ones that may approve are each enough for what is `sensitive`, `threshold` of those with control change the law, and
 * `recoverThreshold` of those that may recover do so after the wait. */
function foundingLaw(ring, controllers) {
  const any = (rules) => (rules.length === 0 ? "nobody" : rules.length === 1 ? rules[0] : { atLeast: 1, of: rules });
  const having = (...roles) =>
    controllers.filter((c) => roles.some((r) => c.value.roles.includes(r))).map((c) => ({ key: c.id }));
  const levels = { read: "use", member: "use" };
  for (const act of ["rekey", "renew", "endSessions", "member.add", "member.access"]) levels[act] = "sensitive";
  // The keys that may recover change the law too, after the wait the library was founded with.
  const recover = having("recover");
  const recovery = recover.length === 0 ? {} :
    { recovery: { atLeast: ring.recoverThreshold, of: recover }, recoveryDelay: ring.policy.recoveryDelay };
  return readLaw({
    ...recovery,
    use: any(controllers.map((c) => ({ key: c.id }))),
    sensitive: any(having("approve")),
    amend: { atLeast: ring.threshold, of: having("control") },
    defaultLevel: "amend",
    levels,
    grants: [{ id: "colophon.rekey", holder: any(having("control", "recover")), acts: ["rekey"], reach: "sensitive" }],
  });
}

const MIB = 1_048_576;
/** What a library is founded with for good: the ranges of its policy, and how much is signed in a day. */
export const POLICY = {
  callWindow: [30, 3_600], headMaxAge: [30, 86_400], headQuorum: [1, 8], linkMaxAge: [60, 2_592_000],
  recoveryDelay: [0, 2_592_000],
};
export const RATE = {
  signer: { entries: [16, 1_024], bytes: [MIB, 64 * MIB] },
  account: { entries: [64, 4_096], bytes: [4 * MIB, 256 * MIB] },
};
const DAY = 86_400_000;
/**
 * How much of the library's day may be used once such an entry is in, in eighths. No key can fill the day and hold off
 * what is done against it. A cancellation has all of it while something waits. */
export const EIGHTHS = {
  __proto__: null, ownSessions: 2, act: 4, admit: 4, leave: 4, renew: 4, cancelNothing: 4, end: 5, proposeRecovery: 5, propose: 6, amend: 8, cancel: 8, settle: 8,
};
/** How often a member may end its own sessions in a day. */
export const OWN_SESSIONS = 2;
const eighthsOf = (s, { kind, operation }, own) => own ? EIGHTHS.ownSessions : kind === "renew" ? EIGHTHS.renew : kind !== "law" ? undefined
  : EIGHTHS[operation === "cancel" && s.proposals.size === 0 ? "cancelNothing" : operation];

/** A genesis that holds what this version does not know asks for a newer reader: nothing goes on without it. */
function open(v, required, later, optional = []) {
  need(isObject(v), "expected an object");
  for (const f of required) need(Object.hasOwn(v, f), `${f} is missing`);
  later.push(...Object.keys(v).filter((f) => ![...required, ...optional].includes(f)));
}
const inRange = (v, ranges) => Object.entries(ranges).forEach(([f, [least, most]]) =>
  need(Number.isSafeInteger(v[f]) && v[f] >= least && v[f] <= most, `${f} out of range`));
function readPolicy(policy, later) {
  open(policy, [...Object.keys(POLICY), "history", "memberRule", "rate"], later, ["primaryHome"]);
  inRange(policy, POLICY);
  need(typeof policy.history === "string" && typeof policy.memberRule === "string", "text");
  if (!["members", "public"].includes(policy.history)) later.push("history");
  if (policy.memberRule !== "single") later.push("memberRule");
  open(policy.rate, Object.keys(RATE), later);
  for (const [who, ranges] of Object.entries(RATE)) {
    open(policy.rate[who], Object.keys(ranges), later);
    inRange(policy.rate[who], ranges);
  }
}

/** The entries of the last 24 hours, this one among them, within what the policy allows. */
function charged(s, e, libraries) {
  const own = e.body.kind === "endSessions" && !controllers(s, worldOf(s, libraries)).has(e.body.by);
  const eighths = eighthsOf(s, e.body, own);
  const together = eighths !== undefined;
  const day = [...s.day.filter((d) => d.issued > e.issued - DAY), { by: e.body.by, issued: e.issued, size: e.raw.length, together, own }];
  const within = (some, most, part = 8) => some.length <= Math.floor(most.entries * part / 8) &&
    some.reduce((n, d) => n + d.size, 0) <= Math.floor(most.bytes * part / 8);
  need(within(day.filter((d) => d.by === e.body.by), s.rate.signer), "the signer's day is full");
  need(day.filter((d) => d.own && d.by === e.body.by).length <= OWN_SESSIONS, "its own sessions are ended often enough today");
  need(!together || within(day.filter((d) => d.together), s.rate.account, eighths), "the library's day is full");
  return day;
}

/** The ways into the vault: what each is, whom it names, and that it fits their keys. */
function readSlots(slots, controllers, least = 1) {
  need(Array.isArray(slots) && slots.length >= least && slots.length <= BOUNDS.slots, "slots");
  const sealedTo = (c) => c.key.form === "raw" && c.key.agreement !== undefined;
  const holds = {
    sealed: (v, c) => { readSeal(closedTo(v.sealed, ["enc", "ciphertext"])); need(sealedTo(c), "sealed to a key that opens nothing"); },
    prf: (v, c) => { need(bytes(v.salt).length === 32, "salt"); need(c.key.form === "webauthn", "a passkey's way for another key"); },
  };
  const fields = { sealed: ["sealed"], prf: ["salt"], combined: ["parts"] };
  for (const slot of slots) {
    need(isObject(slot) && typeof slot.kind === "string" && Object.hasOwn(fields, slot.kind), "a slot's kind");
    const { kind } = slot;
    closedTo(slot, ["kind", "controllers", "label", ...fields[kind], ...(kind === "sealed" ? [] : ["box"])]);
    need(Array.isArray(slot.controllers) && new Set(slot.controllers).size === slot.controllers.length, "a slot's keys");
    const named = slot.controllers.map((id) => controllers.find((c) => c.id === id)?.value);
    need(named.every((c) => c && !c.roles.includes("sign")), "a slot of a key that is not a controller");
    need(isShown(slot.label, 200), "label");
    need(kind === "sealed" || bytes(slot.box).length === 60, "box");
    if (kind !== "combined") {
      need(named.length === 1, "one key");
      holds[kind](slot, named[0]);
      continue;
    }
    need(Array.isArray(slot.parts) && named.length >= 2 && slot.parts.length === named.length, "a part for each key");
    slot.parts.forEach((part, i) => {
      need(isObject(part) && ["sealed", "prf"].includes(part.kind), "a part's kind");
      closedTo(part, ["kind", ...fields[part.kind]]);
      holds[part.kind](part, named[i]);
    });
  }
}

function genesis(e, now) {
  if (e.body.protocol !== MARKER) throw new NotRead("foundedBefore");
  need(e.body.kind === "genesis", "a history starts with a genesis");
  need(e.issued >= 0, "founded before 1970, from when the law counts its seconds");
  // Another algorithm has other points and other signatures, so nothing else of the key is looked at.
  const given = Array.isArray(e.body.keyring?.controllers) ? e.body.keyring.controllers : [];
  need(given.every((c) => typeof c?.key?.form !== "string" || FORMS.includes(c.key.form)), "a key of another form", "newerFormat");
  const later = [];
  open(e.body, [...HEADER, "keyring"], later, ["label", "namespaces"]);
  const ring = e.body.keyring;
  open(ring, ["controllers", "threshold", "recoverThreshold", "addThreshold", "countBy", "policy", "vault", "slots"], later);
  need([ring.controllers, ring.slots].every(Array.isArray), "lists");
  need(typeof ring.countBy === "string", "countBy");
  if (ring.countBy !== "keys") later.push("countBy");
  readPolicy(ring.policy, later);
  closed(ring.vault, ["signing", "agreement"]);
  const vault = [bytes(ring.vault.signing), bytes(ring.vault.agreement)];
  vault.forEach(publicKey);
  need(!vault[0].equals(vault[1]), "two different points");
  need(ring.controllers.length >= 1 && ring.controllers.length <= BOUNDS.foundingKeys, "one to 64 keys");
  const controllers = ring.controllers.map((c) => readController(c, later));
  need(controllers.every((c, i) => i === 0 || controllers[i - 1].id < c.id), "each key once, in rising order");
  const having = (role) => controllers.filter((c) => c.value.roles.includes(role));
  need(having("sign").length === 0, "a key that signs calls alone is no part of a law");
  readSlots(ring.slots, controllers);
  const [control, recover] = [having("control"), having("recover")];
  inRange(ring, { threshold: [1, control.length], recoverThreshold: [Math.min(1, recover.length), recover.length], addThreshold: [1, 1] });
  // Those with control sign it, enough of them to change the law, and every other key proves that it is held.
  need(e.votes.length > 0, "a signed entry", "badSignature");
  const keys = new Map(controllers.map((c) => [c.id, c.value]));
  const checks = ({ signer, signature, assertion }, present) => {
    need(keys.has(signer), "a signer from elsewhere", "badSignature");
    need(!present || signer !== e.body.by, "who signs first proves no addition");
    checkSignature(keys.get(signer), e.raw, signature, assertion, present);
  };
  e.votes.forEach((v) => checks(v, false));
  e.additions.forEach((v) => checks(v, true));
  need(e.votes.every((v) => control.some((c) => c.id === v.signer)) && e.votes.length >= ring.threshold,
    "as many with control as change the law, and nobody else", "badSignature");
  need(controllers.every((c) => c.id === e.body.by || e.additions.some((v) => v.signer === c.id)), "an unproven key", "badSignature");
  if (e.issued > now + LEAD) throw new Held("issued ahead of this clock");
  need(later.length === 0, `something this version does not have: ${later}`, "newerFormat");
  need(isShown(e.body.label, 200), "label");
  const sections = e.body.namespaces;
  need(Array.isArray(sections) && sections.length <= BOUNDS.namespaces && sections.every((n) => isNamespace(n) && !n.startsWith("colophon.")), "namespaces");
  need(sections.every((n, i) => i === 0 || sections[i - 1] < n), "namespaces rise");
  need(ring.policy.primaryHome === undefined, "no home is there yet");
  const points = new Set();
  for (const p of [...controllers.flatMap((c) => c.points), ...vault]) take(points, p);
  return {
    library: e.digest, branch: [e.digest], issued: e.issued, law: foundingLaw(ring, controllers), owned: {},
    keys, added: new Map(controllers.map((c) => [c.id, 1])),
    links: new Map(), owners: [], closed: [], points, members: new Map(), known: new Set(), proposals: new Map(), ended: [], left: new Map(), made: {},
    ring, vault: keyId(bytes(ring.vault.signing)), retiring: false,
    putOut: new Map(), kinds: {}, epochs: Object.fromEntries(sections.map((n) => [n, []])), sent: [],
    rate: ring.policy.rate, day: [], headQuorum: ring.policy.headQuorum,
  };
}

/** A public point is new to the library, as itself and as a key ID. */
export function take(points, point) {
  for (const form of [point.toString("hex"), keyId(point)]) {
    need(!points.has(form), "a key is used twice");
    points.add(form);
  }
}

const isEnded = (s, account) => (g) =>
  s.ended.some((e) => e.account === account && e.grant === g.id && e.since === g.since);
/** An account's law without the grants that ended while its text stayed. */
const standing = (s, account, law) => ({ ...law, grants: law.grants.filter((g) => !isEnded(s, account)(g)) });
const lawOf = (s) => standing(s, s.library, s.law);
const worldOf = (s, libraries) => {
  const mine = { ...s.owned, [s.library]: s.law };
  return { ...libraries, ...Object.fromEntries(Object.entries(mine).map(([id, law]) => [id, standing(s, id, law)])) };
};
const place = (law, id, act) => law.grants.some((g) => g.id === `home:${id}` && g.acts.includes(act));
const carries = (law, id) => place(law, id, "home.carry");
/**
 * The home that orders the library's entries: the first in the law that is in. It does so until its
 * terms or its member grant end, whichever is first, and a grant is live through its last second. */
function homeOf(s, libraries) {
  const orders = s.law.grants.filter((g) => ["home.carry", "home.order"].every((a) => g.acts.includes(a)))
    .map((g) => s.members.get(/^home:(.*)$/s.exec(g.id)?.[1]));
  const home = orders.find((m) => m?.home && (m.ends === undefined || s.issued <= m.ends) &&
    memberGranted(s, worldOf(s, libraries), m.id, s.issued));
  if (!home) return undefined;
  const { expires } = lawOf(s).grants.find((g) => g.id === home.id && g.acts.includes("member"));
  const ends = [home.ends, expires === undefined ? undefined : expires * 1000 + 999].filter((t) => t !== undefined);
  return { ...home, ends: ends.length > 0 ? Math.min(...ends) : undefined };
}

/** Is the grant a member was let in under (`via`) still in the law, unchanged and not over? */
const stands = (law, via, now) => via === undefined ||
  law.grants.some((g) => g.id === via.grant && g.since === via.since &&
    (now === undefined || g.expires === undefined || now <= g.expires));

/** Does the grant list the act, and reach the level the act has? */
const reaches = (g, level) => level !== "amend" && LEVELS.indexOf(level) <= LEVELS.indexOf(g.reach);
const covers = (law, g, act) => g.acts.includes(act) && reaches(g, levelOf(law, act));

export function memberGranted(s, world, id, ms) {
  const law = lawOf(s);
  return stands(law, s.members.get(id)?.via, seconds(ms)) &&
    law.grants.some((g) => g.id === id && covers(law, g, "member") &&
    (g.expires === undefined || seconds(ms) <= g.expires) && speaks(world, [id], g.holder));
}

/** When this receipt says that `home` recorded `entry`. Heads say nothing of it: they come and go. */
function receivedAt(s, home, entry, env) {
  const r = readSigned(env);
  need(canonical(env).length <= BOUNDS.receiptEnvelope && r.raw.length <= BOUNDS.receiptBody && r.signature.length <= 64, "a receipt that is too long");
  closed(r.body, SIGNED["colophon/receipt/5"].required);
  need(r.body.protocol === "colophon/receipt/5", "a receipt");
  const at = date(r.body.received);
  need(r.body.by === home?.id && r.body.account === s.library, "not the ordering home");
  need(signed(home.point, r.raw, r.signature, "ieee-p1363"), "signature", "badSignature");
  need(r.body.object === entry.digest, "another entry");
  need(at >= entry.issued && at <= entry.issued + WINDOW, "outside the window");
  need(home.ends === undefined || at <= home.ends, "a home whose time is over");
  return at;
}

/** Half the order of P-256: a signature with a larger s has another form that verifies too. */
const HALF = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** A receipt as an entry carries it: base64 of its canonical envelope, with the low form of its signature. */
function written(env) {
  const signature = bytes(env.signature);
  const s = signature.toString("hex", 32);
  const low = s <= HALF ? s : (ORDER - BigInt(`0x${s}`)).toString(16).padStart(64, "0");
  const base64 = (b) => Buffer.from(b).toString("base64");
  return base64(canonical({ body: env.body, signature: base64(Buffer.concat([signature.subarray(0, 32), Buffer.from(low, "hex")])) }));
}

/** The recordings held of an entry: when, and each as an entry carries it, the earliest first. */
function recordingsOf(s, entry, { libraries, receipts }) {
  const home = homeOf(s, libraries);
  const found = new Map();
  for (const env of receipts)
    try {
      const at = receivedAt(s, home, entry, env);
      found.set(written(env), at);
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
    }
  return [...found].sort(([a, x], [b, y]) => x - y || byCodePoint(a, b));
}

/** When the home held with a proposal recorded it, by the receipt that its enactment carries. */
function carriedAt(s, { entry, home }, text) {
  const env = embedded(text);
  const at = receivedAt(s, home, entry, env);
  need(bytes(env.signature).toString("hex", 32) <= HALF, "a signature with a high s");
  return at;
}

// ---- a law entry ------------------------------------------------------------------------------

const VOTE = ["keys", "evidence", "statement"];
const CHANGE = ["law", ...VOTE];
const CARRIED = ["accounts", "founded", "members", "access", "links", "removed", "retained", "proofs", "rules"];
export const OPERATIONS = {
  amend: [CHANGE, CARRIED], propose: [CHANGE, CARRIED], proposeRecovery: [CHANGE, CARRIED],
  admit: [VOTE, ["members", "access"]], cancel: [VOTE, ["proofs"]], act: [VOTE, []],
  end: [[...VOTE, "removed"], []], leave: [VOTE, ["removed", "retained"]], enact: [["proposal", "receipt"], []],
  settle: [[...VOTE, "kept"], []],
};

function readOperation(e) {
  const operation = e.body.operation;
  need(typeof operation === "string" && Object.hasOwn(OPERATIONS, operation), "operation");
  const [required, optional] = OPERATIONS[operation];
  closed(e.body, [...HEADER, "revision", "operation", ...required], optional);
  need(Number.isSafeInteger(e.body.revision) && e.body.revision >= 0, "revision");
  return operation;
}

function readProof(proof) {
  if (typeof proof === "string") return { signature: bytes(proof, "badSignature") };
  const { signature, ...assertion } = closed(proof, ["signature", "authenticatorData", "clientData"]);
  return { signature: bytes(signature, "badSignature"), assertion: readAssertion(assertion, "badSignature") };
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

/**
 * The names in a law a library takes, for itself or for an account it owns. Its language takes any text; here each has one
 * form, and nobody at all can't change a law, recover it or stop a change. */
function checkNames(law) {
  const check = (rule) => {
    if (rule.key !== undefined) need(KEY_ID.test(rule.key), "a key by its ID");
    if (rule.account !== undefined) need(/^a?[0-9a-f]{64}$/.test(rule.account), "an account by its ID");
    if (rule.atLeast !== undefined) {
      need(rule.atLeast >= 1 && rule.atLeast <= rule.of.length, "a count of a list that long");
      need(new Set(rule.of.map(canonical)).size === rule.of.length, "a rule twice in a list");
    }
    (rule.of ?? rule.both ?? rule.either ?? []).forEach(check);
  };
  const ours = (act) => isAct(act) && !act.startsWith("colophon.");
  RULES.forEach((name) => check(law[name]));
  need(["amend", "veto", "recovery"].every((name) => !speaks({}, [], law[name])), "open to anyone");
  need(Object.keys(law.levels).every(ours), "an act's name");
  for (const { id, holder, acts } of law.grants) {
    need(isShown(id, 200) && (id === "colophon.rekey" || !id.startsWith("colophon.")), "a grant's name");
    need(!id.startsWith("home:") || KEY_ID.test(id.slice(5)), "a home's grant");
    check(holder);
    need(acts.every(ours), "an act's name");
  }
}

function readOwned(s, accounts, founded, libraries) {
  if (founded !== undefined) {
    need(founded !== null && typeof founded === "object" && !Array.isArray(founded), "founded");
    need(Object.keys(founded).length > 0, "an empty founded is left out");
    for (const [id, nonce] of Object.entries(founded)) {
      need(accounts && Object.hasOwn(accounts, id), "a nonce for an account that is not carried");
      need(typeof nonce === "string", "nonce");
      const bytes = Buffer.byteLength(nonce);
      need(bytes >= 1 && bytes <= BOUNDS.foundingNonce, "nonce");
    }
  }
  if (accounts === undefined) return {};
  need(accounts !== null && typeof accounts === "object" && !Array.isArray(accounts), "accounts");
  need(Object.keys(accounts).length > 0, "an empty accounts is left out");
  let later;
  for (const [id, file] of Object.entries(accounts)) {
    let law;
    try {
      law = readLaw(file);
    } catch (error) {
      if (error.code !== "newerFormat") throw error;
      later = error;
      continue;
    }
    need(same(law, file), "the normal form of the law");
    checkNames(law);
    need(id !== s.library && !Object.hasOwn(libraries, id), "another library's ID");
    need(same(law.amend, { account: s.library, level: "amend" }) && law.recovery === "nobody", "amended elsewhere");
    const isNew = !Object.hasOwn(s.owned, id);
    need(isNew || canChange(s.owned[id]), "an owned law at its last revision");
    need(isNew === Boolean(founded && Object.hasOwn(founded, id)), "exactly the founded accounts have a nonce");
    if (isNew) {
      const from = canonical({ domain: "colophon-law/account/v1", law: file, nonce: founded[id] });
      need(id === `a${sha(from)}`, "the ID its law and nonce give");
    }
  }
  if (later) throw later;
  return accounts;
}

export function readSeal({ enc, ciphertext }) {
  const seal = { enc: bytes(enc), ciphertext: bytes(ciphertext) };
  publicKey(seal.enc);
  need(seal.ciphertext.length === 48, "a sealed key");
  return seal;
}

/** Shares of epochs that were made, in the namespaces the member reads, sealed to it alone. */
export function readShares(s, shares, member, reads, unknown) {
  need(Array.isArray(shares), "shares");
  return shares.map((share) => {
    const seals = readEpoch(share, false, readSeal, unknown);
    need(seals.length === 1 && seals[0].to === member, "a share is sealed to its member alone");
    need(reads.some((r) => r.namespace === share.namespace), "a share of what it may not read");
    need(share.epoch <= (own(s.epochs, share.namespace)?.length ?? 0), "a share of an epoch nobody made");
    return seals[0];
  });
}

/** The keys that signed an entry of another kind than `law`: they sign the whole of it. */
function signersOf(s, e) {
  need(e.votes.length > 0, "a signed entry", "badSignature");
  need(e.additions.length === 0, "additional authentication");
  return e.votes.map((v) => {
    need(s.keys.has(v.signer), "unknown signer", "badSignature");
    checkSignature(s.keys.get(v.signer), e.raw, v.signature, v.assertion);
    return v.signer;
  });
}

const readsAlone = (s, world, id, asked) => permits(world, [id], s.library, "read", liveAt(asked));
/** Whoever makes a key knows it, so reading must not take two of them. Who alone changes the law may too. */
const mayMakeKeys = (s, world, id, asked) => readsAlone(s, world, id, asked) || speaks(world, [id], s.law.amend);

/** `namespace.add` and `rekey`: epochs, each named by its key's check. */
function makeEpochs(s, e, world) {
  const { body: b } = e;
  // The name comes first: it is what tells an epoch of this version.
  if (Array.isArray(b.epochs)) need(b.epochs.every(isNamed), "a new epoch names its key");
  const signers = signersOf(s, e);
  const may = (act) => permitted(s, world, signers, s.library, act, e.asked);
  decided(may(b.kind), "not permitted");
  need(!s.retiring, "no epoch until the library has a new vault");
  need(signers.some((id) => mayMakeKeys(s, world, id, e.asked)), "a key by who may not read alone", "badSignature");
  const adds = b.kind === "namespace.add";
  closedEntry(b);
  need(Array.isArray(b.epochs) && b.epochs.length > 0, "epochs");
  const names = b.epochs.map((x) => x.namespace);
  need(new Set(names).size === names.length, "one epoch of a namespace");
  // The sections a library is founded with get their first epochs all at once.
  const first = adds || s.branch.length === 1;
  need(adds || !first || names.length === Object.keys(s.epochs).length, "an epoch of every section");
  const kinds = { ...s.kinds };
  if (adds) {
    need(Array.isArray(b.namespaces), "namespaces");
    need(Object.keys(s.epochs).length + b.namespaces.length <= BOUNDS.namespaces, "too many namespaces");
    b.namespaces.forEach((n) => {
      const documents = readDeclaration(n);
      if (documents.length > 0) kinds[n.namespace] = documents.map((document) => ({ seq: b.seq, document }));
      need(!Object.hasOwn(s.epochs, n.namespace), "a namespace that is there");
    });
    need(same(names, b.namespaces.map((n) => n.namespace)) && same(names, [...names].sort()), "in rising order");
  }
  let { epochs } = s;
  const sent = [...s.sent];
  for (const made of b.epochs) {
    const seals = readEpoch(made, true, readSeal);
    need(!first || (seals.length === 1 && seals[0].to === s.vault), "a first epoch is sealed to the vault");
    need(adds || Object.hasOwn(epochs, made.namespace), "a namespace that was not added");
    const before = own(epochs, made.namespace) ?? [];
    need(made.epoch === before.length + 1, "epochs follow each other");
    epochs = { ...epochs, [made.namespace]: [...before, made.check] };
    sent.push(...seals);
  }
  const at = Object.fromEntries(b.epochs.map((x) => [x.namespace, [...(own(s.made, x.namespace) ?? []), b.seq]]));
  return { ...s, epochs, kinds, sent, made: { ...s.made, ...at } };
}

/** `kind.update`: a kind in a later version, or one more. A section made without kinds never gets
 *  any: whether a suggestion in it may compare records is settled when it is added. */
function changeKind(s, e, world) {
  const { body: b } = e;
  decided(permitted(s, world, signersOf(s, e), s.library, b.kind, e.asked), "not permitted");
  closedEntry(b);
  need(isNamespace(b.namespace) && own(s.kinds, b.namespace), "a section with kinds");
  return { ...s, kinds: { ...s.kinds, [b.namespace]: updateKind(s.kinds[b.namespace], b.document, b.seq) } };
}

/** Does the law let a member read, propose in or write a namespace its terms list? Its own grant may
 * hold it to less, and a key that an owned account runs on has only what the library lets that account do. */
const isRecordAct = (act) => {
  const [, section] = /^(.*)\.(read|propose|write|accept)$/s.exec(act) ?? [];
  return isNamespace(section);
};
export function mayUseRecords(s, world, id, namespace, need, at, voices = []) {
  const own = lawOf(s).grants.find((g) => g.id === id && g.acts.includes("member"));
  if (own?.acts.some(isRecordAct) && !own.acts.includes(`${namespace}.${need}`)) return false;
  const runs = Object.values(s.owned).some((l) => [...keysOf(l.use), ...keysOf(l.sensitive)].includes(id));
  return !runs || permits(world, [id, ...voices], s.library, `${namespace}.${need}`, seconds(at));
}

/** What a member's terms gave it of a section at an entry: a later one may have given it more. */
export function readsAt(m, namespace, seq) {
  if (seq < m.seq) return undefined;
  const later = m.widened?.find((w) => w.seq > seq && w.namespace === namespace);
  return later ? later.before : m.reads.find((r) => r.namespace === namespace);
}

/** Is the member linked by a key that speaks for the library, so one of the owner's devices? */
function isOwners(s, id, libraries) {
  const link = s.links.get(id);
  return link !== undefined && link.person === s.library && controllers(s, worldOf(s, libraries)).has(link.by);
}

/** Does the law let a member write or suggest somewhere at this time, if every rule says yes? */
export const mayAt = (s, world, m, ns, need, at) =>
  memberGranted(s, world, m.id, at) && mayUseRecords(s, world, m.id, ns, need, at, rulesOfAll(world).map(voiceOf));
export const isAbout = (row, c) => row?.member === c.member && row.namespace === c.namespace && row.level === c.level;
/** When it last could, where only the end of a grant or of its terms took that away. */
function ranOutAt(s, world, m, ns, need, at) {
  const ends = Object.values(world).flatMap((law) => law.grants).flatMap((g) => (g.expires === undefined ? [] : [g.expires * 1000 + 999]));
  return [...ends, ...(m.ends === undefined ? [] : [m.ends])].filter((end) => end < at && !(end > m.ends)).sort((a, b) => b - a)
    .find((end) => mayAt(s, world, m, ns, need, end));
}

/**
 * What an entry closes of the writing of members it leaves in: a permission it takes away; with a
 * change of law, one that ran out before; and that a member is one of the owner's devices. It says
 * in `retained` what is kept of each, in order, unless its signers could not know of that. Among
 * them a change of law may have a row for a permission that stays where a rule gives it, whose rules it may
 * have changed: that closes nothing. */
function closes(s, next, retained, libraries, { at, seq, signed, law, given = [] }) {
  const [before, after] = [worldOf(s, libraries), worldOf(next, libraries)];
  // The library before this entry, whose law and rules are asked about what it keeps by no change of law.
  const asked = { s, world: before };
  const rows = retained === undefined ? [] : retained;
  need(Array.isArray(rows) && (retained === undefined || rows.length > 0), "an empty retained is left out");
  // What closed since a change was signed is settled: its own entry said what is kept.
  const since = (row) => (s.gone?.get(row?.member) ?? 0) > signed || s.closed.some((c) =>
    c.seq > signed && !c.opens && !c.stays && c.member === row?.member && c.namespace === row.namespace && c.level === row.level);
  const waiting = rows.filter((row) => !since(row));
  const out = [];
  for (const id of [...next.members.keys()].filter((id) => s.members.has(id)).sort()) {
    const m = s.members.get(id);
    if (m.home) continue;
    for (const { namespace, access } of [...m.reads].sort((a, b) => byCodePoint(a.namespace, b.namespace))) {
      const over = m.ends !== undefined && at > m.ends;
      const longer = given.some((g) => g.member === id && g.ends !== undefined && at <= g.ends);
      for (const level of WRITING.filter((l) => ACCESS.indexOf(l === "owner" ? "propose" : l) <= ACCESS.indexOf(access))) {
        const c = { member: id, namespace, level, seq, at, ...(law ? {} : { asked }) };
        if (level === "owner") {
          if (isOwners(s, id, libraries) && !isOwners(next, id, libraries)) out.push(c);
          continue;
        }
        const could = !over && mayAt(s, before, m, namespace, level, at);
        const can = (longer || !over) && mayAt(next, after, m, namespace, level, at);
        const last = s.closed.findLast((c) => !c.stays && c.member === id && c.namespace === namespace && c.level === level);
        const until = could || (last && !last.opens) ? undefined : ranOutAt(s, before, m, namespace, level, at);
        const byRule = () => !mayUseRecords(next, after, id, namespace, level, at);
        if (law && could && can && waiting.some((row) => isAbout(row, c)) && byRule()) out.push({ ...c, stays: true });
        else if (could && !can) out.push(c);
        else if (!could && can) out.push({ ...c, opens: true, until, asked });
        else if (!could && !can && law && until !== undefined) out.push({ ...c, until });
      }
    }
  }
  let named = 0;
  for (const c of out.filter((c) => !c.opens)) {
    const [row] = waiting;
    const isRow = isAbout(row, c);
    const had = ACCESS.indexOf(readsAt(s.members.get(c.member), c.namespace, signed)?.access);
    if (!c.stays && (had < ACCESS.indexOf(c.level === "write" ? "write" : "propose") || (!isRow && s.endedAt?.some((at) => at > signed)))) {
      Object.assign(c, { digests: [], heads: [] });
      continue;
    }
    need(isRow, "retained names exactly what closes, in order");
    closed(waiting.shift(), RETAINED.row);
    for (const list of [row.digests, row.heads])
      need(Array.isArray(list) && list.every((d, i) => DIGEST.test(d) && (i === 0 || list[i - 1] < d)), "digests that rise");
    need(row.heads.length <= RETAINED.heads, "too many heads");
    named += row.digests.length;
    need(named <= RETAINED.digests, "too many digests");
    Object.assign(c, { digests: row.digests, heads: row.heads });
  }
  need(waiting.length === 0, "retained names more than closes");
  return { ...next, closed: [...s.closed, ...out] };
}
/** What a row of `retained` is about, in the order the rows of one section have, and its bounds. */
export const RETAINED = { row: ["member", "namespace", "level", "digests", "heads"], levels: ["write", "propose", "owner"], heads: 16, digests: 15405 };
export const WRITING = RETAINED.levels;
/** Was the member one of the owner's devices at that entry? */
export const ownersAt = (s, id, seq) => s.owners.findLast((o) => o.member === id && o.seq <= seq)?.is === true;

/** `library.combined`: the library that keeps this one's records from here on. */
function combine(s, e, world) {
  const { body: b } = e;
  const signers = signersOf(s, e);
  decided(opens(s, world, world, signers, "amend", e.asked), "the law's amend level signs it");
  need(!s.combined, "the library has named one");
  need(s.law.amendDelay === 0, "a library whose changes wait names none");
  closedEntry(b);
  need(DIGEST.test(b.into) && b.into !== s.library, "another library");
  need(isAddress(b.address), "address");
  need(date(b.at) === e.issued, "at is the entry's own time");
  need(!Object.hasOwn(b, "label") || isShown(b.label, 200), "label");
  return { ...s, combined: b.into };
}
/** A library that named another one and gave itself the law under which nobody may do anything. */
const ENDED = readLaw({ use: "nobody", sensitive: "nobody", amend: "nobody", defaultLevel: "use", levels: {}, grants: [], revision: 0,
  amendDelay: 0, veto: "nobody", recovery: "nobody", recoveryDelay: 0, version: 1 });
const isFrozen = (law) => same({ ...law, revision: 0 }, ENDED);
const isClosed = (s) => Boolean(s.combined) && isFrozen(s.law);

// ---- the vault --------------------------------------------------------------------------------

/** The keys a law names itself, in a rule or as who holds a grant. */
const names = (law) => [...ruling(law), ...law.grants.flatMap((g) => keysOf(g.holder))];
const ringKeys = (ring) => ring.controllers.map((value) => ({ id: keyId(bytes(value.key.signing)), value }));

/**
 * The library keeps the keyring of its first entry, beside its law. A change of law drops every way into the vault of a
 * key it no longer names, and the vault is then to be replaced; it drops those keys, but for the ones the library was founded
 * with; and it takes in each key that decides, with the one role "approve". */
function settleRing(s, next) {
  if (isFrozen(next.law)) return;
  const [before, after] = [names(s.law), names(next.law)];
  const isOut = (id) => before.includes(id) && !after.includes(id);
  const slots = s.ring.slots.filter((slot) => !slot.controllers.some(isOut));
  next.retiring = s.retiring || slots.length < s.ring.slots.length;
  const kept = ringKeys(s.ring).filter(({ id }) => after.includes(id) || s.added.get(id) === 1);
  const deciding = new Set([next.law.use, next.law.sensitive, next.law.amend].flatMap(keysOf));
  for (const id of deciding)
    if (next.keys.has(id) && !kept.some((c) => c.id === id)) kept.push({ id, value: { ...next.keys.get(id), roles: ["approve"] } });
  kept.sort((a, b) => byCodePoint(a.id, b.id));
  next.ring = { ...s.ring, controllers: kept.map((c) => c.value), slots };
}

/** The ways into the vault are of keys the law itself names: only when it drops such a key does the vault go. */
function checkOpeners(s, slots) {
  need(same(slots, s.ring.slots) || slots.flatMap((slot) => slot.controllers).every((id) => names(s.law).includes(id)),
    "a way in for a key the law does not name");
}

/** `keyring`: more ways into the vault. It repeats the library's keyring, and every way in there is but for its label. */
function checkKeyring(s, { body: b }) {
  closedEntry(b);
  need(isObject(b.keyring), "keyring");
  need(same({ ...b.keyring, slots: [] }, { ...s.ring, slots: [] }), "the keyring the library has, but for the slots");
  readSlots(b.keyring.slots, ringKeys(s.ring), 0);
}
function addSlots(s, e, world) {
  decided(permitted(s, world, signersOf(s, e), s.library, "keyring", e.asked), "not permitted");
  const { slots } = e.body.keyring;
  checkOpeners(s, slots);
  const unlabelled = ({ label: _, ...slot }) => canonical(slot);
  const given = slots.map(unlabelled);
  for (const slot of s.ring.slots.map(unlabelled)) {
    need(given.includes(slot), "a way in that is there stays as it is");
    given.splice(given.indexOf(slot), 1);
  }
  return { ...s, ring: { ...s.ring, slots } };
}

/** `vault`: a new vault, once a key that opens the one there is out of the law. */
function newVault(s, e, world) {
  const { body: b } = e;
  const signers = signersOf(s, e);
  decided(permitted(s, world, signers, s.library, b.kind, e.asked), "not permitted");
  // Whoever makes a vault opens every key that is sealed to it.
  need(signers.some((id) => mayMakeKeys(s, world, id, e.asked)), "a vault by who may not read alone", "badSignature");
  need(s.retiring, "no key that opens the vault is out");
  closedEntry(b);
  closed(b.vault, ["signing", "agreement"]);
  const points = new Set(s.points);
  for (const point of [b.vault.signing, b.vault.agreement].map((p) => bytes(p))) {
    publicKey(point);
    take(points, point);
  }
  readSlots(b.slots, ringKeys(s.ring));
  checkOpeners(s, b.slots);
  need(b.slots.some((slot) => slot.controllers.some((id) => signers.includes(id))), "a way in for one of its signers");
  readSeal(closed(b.previousVault, ["enc", "ciphertext"]));
  return { ...s, points, ring: { ...s.ring, vault: b.vault, slots: b.slots }, vault: keyId(bytes(b.vault.signing)), retiring: false };
}

/** `renew` without an end: more shares for a member. */
function renew(s, e, world) {
  const { body: b } = e;
  const signers = signersOf(s, e);
  const may = (act) => permitted(s, world, signers, s.library, act, e.asked);
  need(!Object.hasOwn(b, "expires"), "a later end is given by a change of law");
  const renews = may("renew");
  if (renews === "unknown") throw new Stopped("it turns on a rule this reader cannot run");
  if (renews === "no") decided(may("rekey"), "not permitted");
  closedEntry(b);
  const m = s.members.get(b.member);
  need(m && !m.home && memberGranted(s, world, m.id, e.issued) && (m.ends === undefined || e.issued <= m.ends),
    "a current member");
  const sent = readShares(s, b.shares, m.id, m.reads);
  need(sent.length > 0, "a renew without an end carries shares");
  need(new Set(sent.map((x) => `${x.namespace} ${x.epoch}`)).size === sent.length, "one share of an epoch");
  need(signers.some((id) => readsAlone(s, world, id, e.asked)), "a share by who may not read alone", "badSignature");
  need(sent.every((x) => mayUseRecords(s, world, m.id, x.namespace, "read", e.issued)), "a share of what the law does not let it read");
  return { ...s, sent: [...s.sent, ...sent] };
}

/** The keys the law's upper levels name, also through an account: they sign as the law lets them. */
export function controllers(s, world) {
  const [ids, visited] = [new Set(), new Set()];
  const pending = ["sensitive", "amend"].map((level) => ({ account: s.library, level }));
  while (pending.length > 0) {
    const { account, level } = pending.pop();
    const rule = !visited.has(`${level} ${account}`) && own(world, account)?.[level];
    visited.add(`${level} ${account}`);
    if (!rule) continue;
    keysOf(rule).forEach((id) => ids.add(id));
    pending.push(...spokenFor(rule));
  }
  return ids;
}

/** `endSessions`: a member ends its own, or whoever the law lets ends those of any member. */
function endSessions(s, e, world) {
  const { body: b } = e;
  need(e.additions.length === 0, "additional authentication");
  if (controllers(s, world).has(b.by)) {
    decided(permitted(s, world, signersOf(s, e), s.library, b.kind, e.asked), "not permitted");
    closedEntry(b);
    need(s.members.has(b.member), "a member that is not in");
    return s;
  }
  const m = s.members.get(b.by);
  const [vote, ...others] = e.votes;
  need(m && memberGranted(s, world, m.id, e.issued) && (m.ends === undefined || e.issued <= m.ends), "a current member", "badSignature");
  need(vote && others.length === 0 && !vote.assertion && vote.signature.length === 64 &&
    signed(m.point, e.raw, vote.signature, "ieee-p1363"), "its own signature alone", "badSignature");
  closedEntry(b);
  need(b.member === b.by, "the sessions of another member");
  return s;
}

/** What a key asks for (`colophon/request/5`), and who it says it is. */
function readAsked(b) {
  const { required: fields, optional } = SIGNED["colophon/request/5"];
  need(isObject(b) && fields.every((f) => Object.hasOwn(b, f)), "a request");
  need(b.protocol === "colophon/request/5" && typeof b.account === "string" && DIGEST.test(b.account), "request");
  need(isObject(b.member), "member");
  const points = [bytes(b.member.signing), bytes(b.member.agreement)];
  points.forEach(publicKey);
  need(!points[0].equals(points[1]), "two different points");
  const terms = readTerms(b.terms);
  need(!terms.imports, "a request does not ask to import");
  need(sized(b.label, 200) && typeof b.kind === "string", "label and kind");
  date(b.created);
  need(b.custody === undefined || typeof b.custody === "string", "custody");
  need(b.operator === undefined || sized(b.operator, 200), "operator");
  need(b.custody !== "custodial" || b.operator !== undefined, "custodial custody has an operator");
  need((b.service !== undefined) === (terms.serves !== undefined), "endpoints exactly of who serves");
  if (b.service !== undefined) {
    need(isObject(b.service), "service");
    const ends = b.service.endpoints;
    need(rising(ends, 8) && ends.every(isAddress), "endpoints rise");
  }
  const known = terms.unknown.length === 0 &&
    Object.keys(b.service ?? {}).every((f) => f === "endpoints") && Object.keys(b.member).length === 2 &&
    Object.keys(b).every((f) => [...fields, ...optional].includes(f)) &&
    ["device", "app", "agent", "server"].includes(b.kind) &&
    [undefined, "hardware", "platform", "software", "custodial"].includes(b.custody);
  return { points, terms, known };
}

function readMembers(s, items, admits, issued) {
  if (items === undefined) return [];
  need(Array.isArray(items) && items.length > 0, "an empty members is left out");
  const admitted = items.map((item) => {
    need(isObject(item) && Object.hasOwn(item, "request"), "a member");
    const r = readSigned(embedded(item.request));
    const b = r.body;
    const { points, terms: asked, known } = readAsked(b);
    need(signed(points[0], r.raw, r.signature, "ieee-p1363"), "request", "badSignature");
    need(isShown(b.label, 200) && (b.operator === undefined || isShown(b.operator, 200)), "names people are shown");
    need(b.account === s.library, "a request to another library");
    need(Object.hasOwn(item, "terms") && Object.hasOwn(item, "shares"), "a member");
    const terms = readTerms(item.terms);
    const id = keyId(points[0]);
    const { records: reads, ends } = terms;
    const home = terms.serves?.includes("home") ?? false;
    need(covered(terms, asked), "more than was asked for");
    for (const p of points) need(!s.points.has(p.toString("hex")) && !s.points.has(keyId(p)), "a key is used twice");
    need(reads.every((g) => Object.hasOwn(s.epochs, g.namespace)), "a namespace that was not added");
    if (terms.imports)
      need(!admits && ["device", "app"].includes(b.kind) && reads.length > 0 && reads.every((g) => g.access === "write") &&
        ends !== undefined && ends > issued, "an importer comes in by a change of law, and writes until some time");
    need(!home || b.kind !== "agent", "an agent is no home");
    need(Array.isArray(item.shares), "shares");
    const sent = readShares(s, item.shares, id, reads, terms.unknown);
    // Said last: whatever else is wrong with the entry comes first.
    need(known && terms.unknown.length === 0 && Object.keys(item).length === 3, "something this version does not have", "newerFormat");
    need(!home || (reads.length === 0 && terms.services.length === 0), "a home's terms");
    const held = terms.conditions || terms.writes !== undefined || terms.depth > 0 || reads.some((g) => g.kinds);
    return { id, ends, point: points[0], points, home, item, reads, sent, imports: terms.imports, kind: b.kind,
      held: held ? more("terms", terms) : undefined };
  });
  // Whether an `admit` may let each of them in is asked first.
  const brought = admitted.flatMap((m) => m.points.map((p) => p.toString("hex")));
  need(admits || new Set(brought).size === brought.length, "a key is used twice");
  return admitted;
}

/** `access`: more for members that are in. Only its form is read here. */
function readAccess(items) {
  if (items === undefined) return [];
  need(Array.isArray(items) && items.length > 0, "an empty access is left out");
  const unknown = [];
  const given = items.map((item) => {
    closed(item, ["member", "shares"], ["expires", "records"]);
    need(KEY_ID.test(item.member) && Array.isArray(item.shares), "a member, and what is sealed to it");
    need(item.records !== undefined || item.expires !== undefined, "records or a later end");
    const ends = item.expires === undefined ? undefined : date(item.expires);
    const terms = item.records === undefined ? { records: [], unknown: [] } : readTerms({ records: item.records });
    unknown.push(...terms.unknown);
    item.shares.forEach((share) => readEpoch(share, false, readSeal, unknown));
    return { member: item.member, ends, records: terms.records, shares: item.shares };
  });
  need(unknown.length === 0, "something this version does not have", "newerFormat");
  return given;
}

function readRemoved(items) {
  if (items === undefined) return [];
  need(Array.isArray(items) && items.length > 0, "an empty removed is left out");
  const ids = items.map((i) => {
    closed(i, ["member", "kept", "heads"]);
    need(KEY_ID.test(i.member) && Array.isArray(i.kept) && Array.isArray(i.heads), "a removed member");
    need(i.kept.every((d, n) => DIGEST.test(d) && (n === 0 || i.kept[n - 1] < d)), "kept rises");
    i.heads.forEach((h) => closed(h, ["namespace", "digest"]));
    need(i.heads.every((h) => isNamespace(h.namespace) && DIGEST.test(h.digest)), "a head");
    const names = i.heads.map((h) => `${h.namespace} ${h.digest}`);
    need(i.heads.every((h, n) => n === 0 || byCodePoint(i.heads[n - 1].namespace, h.namespace) < 0 ||
      (i.heads[n - 1].namespace === h.namespace && names[n - 1] < names[n])), "heads rise");
    need([...Map.groupBy(i.heads, (h) => h.namespace).values()].every((of) => of.length <= BOUNDS.retainedHeads), "16 heads of a namespace");
    return i.member;
  });
  need(new Set(ids).size === ids.length, "a member is removed once");
  return ids;
}

/** `colophon/member.link/1`: a controller of a person's library says which member they are. */
function readLinks(s, items) {
  if (items === undefined) return [];
  need(Array.isArray(items) && items.length > 0, "an empty links is left out");
  return items.map((env) => {
    closed(env, ["body", "signature"], ["assertion"]);
    need(canonical(env).length <= 20_480, "too long");
    const raw = bytes(env.body);
    const body = closed(readBody(raw, 2_048), SIGNED["colophon/member.link/1"].required);
    need(body.protocol === "colophon/member.link/1", "a link");
    need([body.person, body.project, body.head].every((d) => DIGEST.test(d)), "a link's digests");
    need(KEY_ID.test(body.member) && KEY_ID.test(body.by), "a link's keys");
    need(Number.isSafeInteger(body.seq) && body.seq >= 1, "seq");
    // A library that links its own member needs no address to be found at.
    need(typeof body.home === "string" && ((body.home === "" && body.person === body.project) ||
      (isAddress(body.home) && !body.home.endsWith("/"))), "a home's address");
    need(body.project === s.library, "a link to another library");
    return { raw, body, signature: bytes(env.signature), assertion: enveloped(env.assertion) };
  });
}

/** Only a link by this library's own owner can be judged here; another's needs that library. */
function checkLink(s, { raw, body, signature, assertion }, at, libraries) {
  const member = s.members.get(body.member);
  need(member && !member.home && memberGranted(s, { [s.library]: s.law, ...s.owned }, member.id, at) &&
    (member.ends === undefined || at <= member.ends), "a link names a current member");
  if (body.person !== s.library) return;
  need(s.branch[body.seq - 1] === body.head, "a link to another history");
  let named = [s.law.sensitive, s.law.amend].flatMap(keysOf);
  if (!named.includes(body.by) && [s.law.sensitive, s.law.amend].some((v) => accountsOf(v).length > 0))
    named = more("linkByAccount", s, worldOf(s, libraries));
  need(named.includes(body.by), "not a controller", "badSignature");
  need(s.keys.has(body.by), "a key nobody described", "badSignature");
  need(s.added.get(body.by) <= body.seq, "a controller that came later");
  checkSignature(s.keys.get(body.by), raw, signature, assertion);
}

/** `only`: the one grant it may be under. The same whichever way the rules this reader cannot run would answer, or nobody can tell. */
export const handed = (s, world, signers, act, terms, asked, only) => underRules(s, world, act, asked,
  (voices) => handedUnder(s, world, [...signers, ...voices], act, terms, asked, only));

function underRules(s, world, act, asked, find) {
  const rules = asked.lasting ? [] : rulesOfAll(world);
  const under = (list) => {
    try {
      return { via: find(list.map(voiceOf)) };
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      return { error };
    }
  };
  const alike = (a, b) => canonical(a.error ? null : [a.via ?? null]) === canonical(b.error ? null : [b.via ?? null]);
  let found = under([]);
  if (!alike(found, under(rules))) {
    const said = rules.map((r) => [r, says(s, r, act, s.library, asked)]);
    found = under(said.filter(([, a]) => a === "yes").map(([r]) => r));
    need(alike(found, under(said.filter(([, a]) => a !== "no").map(([r]) => r))),
      "it turns on a rule this reader cannot run", "newerFormat");
  }
  if (found.error) throw found.error;
  return found.via;
}

/**
 * The grant that signers without a standing of their own let this member in under: it lists the
 * act, may be passed on, covers all the access given, and does not end before it. */
function handedUnder(s, world, signers, act, terms, asked, only) {
  if (speaks(world, signers, s.law[levelOf(s.law, act)])) return undefined;
  const records = terms.records ? more("recordsUnderAGrant", terms.records) : [];
  const now = liveAt(asked);
  const calls = readTerms(terms).services.flatMap(({ audience, purposes }) => purposes.map((p) => [audience, p]));
  // A service as a whole covers a purpose there, but a level the law names for that very purpose
  // still counts: one it keeps for its amenders is not handed out under "*".
  const { levels } = s.law;
  const hands = (g, [audience, purpose]) => {
    const [act, whole] = [`${audience}#${purpose}`, `${audience}#*`];
    const named = (a) => !Object.hasOwn(levels, a) || reaches(g, levels[a]);
    if (act !== whole) return covers(s.law, g, act) || (covers(s.law, g, whole) && named(act));
    return covers(s.law, g, whole) && Object.keys(levels).filter((a) => a.startsWith(`${audience}#`)).every(named);
  };
  const ends = terms.expires === undefined ? undefined : date(terms.expires);
  const g = lawOf(s).grants.find((g) =>
    (g.expires === undefined || now <= g.expires) && covers(s.law, g, act) && speaks(world, signers, g.holder) &&
    g.passOn && g.budget === undefined && calls.every((call) => hands(g, call)) &&
    records.every((act) => covers(s.law, g, act)) && (!only || (g.id === only.grant && g.since === only.since)) &&
    ends !== undefined && (g.expires === undefined || Math.ceil(ends / 1000) <= g.expires) &&
    (g.cap === undefined || Math.ceil((ends - (asked.ms ?? asked)) / 1000) <= g.cap));
  need(g, "no grant of theirs allows this", "badSignature");
  return { grant: g.id, since: g.since };
}

// ---- installed rules ---------------------------------------------------------------------------

/**
 * Signers who may not end just any member may end those they let in: all came in under one grant that still
 * stands as it was, and that they hold now and let members in by. Never one that could suggest or write, or
 * that any other grant or rule names. */
function endsOwn(s, world, signers, members, { removed = [] }, asked) {
  const law = lawOf(s);
  const ours = (holds) => need(holds, "they end only members they let in", "badSignature");
  ours(law.levels["member.remove"] !== "amend" && members.length > 0);
  const vias = members.map((id) => s.members.get(id)?.via);
  ours(vias.every((via) => via && same(via, vias[0])));
  const laws = [[s.library, law], ...Object.entries(s.owned)];
  const over = (account, g) => s.ended.some((x) => x.account === account && x.grant === g.id && x.since === g.since);
  for (const id of members) {
    ours(s.members.get(id).reads.every((r) => r.access === "read") && s.closed.every((c) => c.member !== id));
    ours(laws.every(([account, l]) => !ruling(l).includes(id) && l.grants.every((g) =>
      (account === s.library && g.id === id && g.holder.key === id && g.acts.every((a) => a === "member" || isRecordAct(a))) || over(account, g) || !keysOf(g.holder).includes(id))));
  }
  ours(removed.every((row) => row.kept.length === 0 && row.heads.length === 0));
  const [act, now] = ["member.add", liveAt(asked)];
  underRules(s, world, act, asked, (voices) => ours(law.grants.some((g) =>
    g.id === vias[0].grant && g.since === vias[0].since && (g.expires === undefined || now <= g.expires) &&
    g.passOn && covers(law, g, act) && speaks(world, [...signers, ...voices], g.holder))));
}

/** A rule's document, by what every place can check: its size, and that it says what it is. */
export const RULE = {
  required: ["format", "engine"], format: "colophon/rule/1",
  engines: { "cedar/4": ["format", "engine", "source"] }, documentBytes: 65_536, mostInOneLaw: 64, mostAsked: 64,
  /** What a rule in the law's own rules is asked about a change of law. */
  asked: { amend: "law.amend", recovery: "law.recover", veto: "law.veto" }, answers: ["yes", "no", "cannot tell"],
};

function readRule(document, digest) {
  need(document !== null && typeof document === "object" && !Array.isArray(document), "a rule's document");
  need(typeof document.format === "string" && typeof document.engine === "string", "its format and engine");
  need(isPlain(document), "plain JSON, its numbers whole, and not nested too deep");
  need(Buffer.byteLength(canonical(document)) <= RULE.documentBytes, "too long");
  need(sha(canonical(document)) === digest, "a rule under another digest");
  return document;
}

/** The rules an entry brings: only what its laws name, and all of it that was not carried before. */
function carriedRules(s, given, laws) {
  need(laws.every((law) => new Set(rulesIn(law).map(voiceOf)).size <= RULE.mostInOneLaw), "a law asks too many rules");
  const named = new Set(laws.flatMap(rulesIn).map((r) => r.rule));
  const carried = {};
  if (given !== undefined) {
    need(given !== null && typeof given === "object" && !Array.isArray(given) && Object.keys(given).length > 0, "rules");
    for (const [digest, document] of Object.entries(given)) {
      carried[digest] = readRule(document, digest);
      need(named.has(digest), "a rule no law here names");
    }
  }
  const rules = { ...s.rules, ...carried };
  need([...named].every((digest) => Object.hasOwn(rules, digest)), "a rule without its document");
  return rules;
}

/** One rule's answer. This reader has no engine: a case lists what the engine it names says. */
function says(s, { rule, with: settings }, act, account, asked) {
  if (asked.might) return "yes";
  const document = s.rules[rule];
  const fields = document?.format === RULE.format && own(RULE.engines, document.engine);
  if (!fields || typeof document.source !== "string" || !same(Object.keys(document).sort(), [...fields].sort()))
    return "unknown";
  const question = { rule, with: settings, act, account, at: seconds(asked) };
  const found = s.engine.find(({ says: _, ...q }) => same({ account: s.library, ...q }, question));
  return found ? found.says : more("rules", document.source, settings, question);
}

/** "yes", "no" or "unknown": `holds`, given the voices of the rules that say yes to this act. */
export const answer = (s, world, act, account, asked, holds) => settle(
  asked.lasting ? [] : rulesOfAll(world), (r) => says(s, r, act, account, asked), holds);
const rulesOfAll = (world) =>
  [...new Map(Object.values(world).flatMap(rulesIn).map((r) => [voiceOf(r), r])).values()];
/** The same of a member's writing at a time: what the rules there say then. */
export const mayWrite = (s, world, id, namespace, need, ms) =>
  answer(s, world, `${namespace}.${need}`, s.library, ms, (voices) => mayUseRecords(s, world, id, namespace, need, ms, voices));
const decided = (said, why) => {
  if (said === "unknown") throw new Stopped("it turns on a rule this reader cannot run");
  need(said === "yes", why, "badSignature");
};
const permitted = (s, world, keys, account, act, asked) =>
  answer(s, world, act, account, asked, (rules) => permits(world, [...keys, ...rules], account, act, liveAt(asked)));
/** Do they speak for the law's `amend`, `recovery` or `veto`? */
const opens = (s, world, seen, keys, door, asked) =>
  answer(s, seen, RULE.asked[door], s.library, asked, (rules) => speaks(seen, [...keys, ...rules], s.law[door]));

const isOrdinary = (act) => act !== "cancel" && act !== FORK.act;

function applyLaw(s, e, evidence, now) {
  let operation = readOperation(e);
  const world = worldOf(s, evidence.libraries);
  const enact = operation === "enact";
  let source = e;
  if (enact) {
    source = s.proposals.get(e.body.proposal)?.entry;
    need(source, "no such proposal waits");
    need(bytes(e.body.receipt).length <= 1024, "a receipt that is too long");
    need(e.votes.length === 0 && e.body.by === source.body.by, "an enactment is unsigned, by the proposer");
    operation = source.body.operation;
  }
  const act = operation === "act";
  const b = source.body;
  const statement = readStatement(b.statement, operation);
  need((statement.parts ?? [statement]).every((p) => p.act === undefined || isAct(p.act)), "an act's name");
  if (statement.shape === "joint" || operation === "leave") return applyTogether(s, e, statement, world, evidence, now);
  need(statement.domain === DOMAIN && statement.target === s.library, "another domain or library");
  const everyday = act && levelOf(s.law, statement.act ?? "") === "use";
  need(everyday || (e.body.revision === s.law.revision && b.revision === s.law.revision), "revision");
  if (!act)
    need(seenHolds(world, statement.seen) && statement.seen.some((p) => p.account === s.library), "seen");
  const keys = new Map(s.keys);
  const points = new Set(s.points);
  need(Array.isArray(b.keys), "keys");
  const brought = b.keys.map((c) => readController(c));
  for (const c of brought) {
    need(!c.value.roles.includes("sign"), "a key that signs calls alone is no part of a law");
    c.points.forEach((p) => take(points, p));
    keys.set(c.id, c.value);
  }
  const signers = votes(source, keys);
  newKeys(s, brought, b);
  let unread; // from a newer format, if its signers may do this at all
  const known = (read) => {
    try {
      return read();
    } catch (error) {
      if (error.code !== "newerFormat") throw error;
      unread = error;
    }
  };
  const owned = known(() => readOwned(s, b.accounts, b.founded, evidence.libraries));
  const admitted = known(() => readMembers({ ...s, points }, b.members, operation === "admit", source.issued));
  const removed = readRemoved(b.removed);
  const given = known(() => readAccess(b.access)) ?? [];
  // Only an entry that its signers may make at all makes this reader give up.
  const access = b.access === undefined ? undefined : MORE.access?.();
  if (b.access !== undefined && !access) unread ??= new NotRead("access");
  const seen = visible(world, statement.seen);

  if (act) {
    need(statement.act !== undefined && isOrdinary(statement.act), "an act");
    need(b.keys.length === 0, "an act brings no keys");
    const at = e.asked;
    need(seenHolds(world, statement.seen, everyday), "seen", "badSignature");
    decided(permitted(s, seen, signers, s.library, statement.act, at), "not permitted");
    return s;
  }
  if (operation === "admit") {
    need(b.keys.length === 0, "letting a member in brings no keys");
    need(["member.add", "member.access"].includes(statement.act), "an act that lets members in");
    decided(permitted(s, seen, signers, s.library, statement.act, e.asked), "not permitted");
    if (unread) throw unread;
    if (statement.act === "member.access") {
      need(access && b.members === undefined, "member.access gives members more, and brings nobody in");
      return access.give(s, given, e, world, (terms, via) => handed(s, seen, signers, statement.act, terms, e.asked, via));
    }
    need(!access, "member.add gives nobody more");
    need(admitted.length > 0, "whom it lets in");
    need(admitted.every((m) => !m.home), "a home comes in by a change of law");
    const waiting = new Set([...s.proposals.values()].flatMap((p) => p.points));
    need(admitted.every((m) => m.points.every((p) => !waiting.has(p.toString("hex")))), "a key a waiting change brings");
    const members = new Map(s.members);
    for (const m of admitted) {
      const via = handed(s, seen, signers, statement.act, m.item.terms, e.asked);
      m.points.forEach((p) => take(points, p));
      members.set(m.id, { ...m, via, seq: e.body.seq });
    }
    // Not a change of law: the revision stays, and whatever waits goes on waiting.
    const since = s.law.revision;
    const known = new Set([...s.known, ...admitted.map((m) => m.id)]);
    // A change of law may have put the grant there already. One that is not there joins the law, if changes do not wait.
    const [there, fresh] = [true, false].map((is) => admitted.filter((m) => s.law.grants.some((g) => g.id === m.id) === is));
    need(there.every((m) => memberGranted({ ...s, members }, world, m.id, e.issued)), "a grant that lets it in");
    need(fresh.length === 0 || s.law.amendDelay === 0, "under a law that waits, grants come by a change of law");
    const grants = [...s.law.grants, ...fresh.map((m) => ({ ...memberGrant(m), since }))];
    const sent = [...s.sent, ...admitted.flatMap((m) => m.sent)];
    return { ...s, law: { ...s.law, grants }, points, members, known, sent };
  }
  if (operation === "end") {
    need(b.keys.length === 0, "ending a member brings no keys");
    const may = permitted(s, seen, signers, s.library, statement.act, e.asked);
    if (may !== "yes") {
      try {
        endsOwn(s, seen, signers, removed, b, e.asked);
      } catch (error) {
        if (error instanceof Refused && may === "unknown") decided(may);
        throw error;
      }
    }
    need(statement.act === "member.remove", "the act that ends members");
    for (const id of removed) {
      need(s.members.has(id), "a member that is not in");
      need(!s.members.get(id).home, "a home goes by a change of law");
    }
    const grants = lawOf(s).grants.filter((g) => removed.includes(g.id));
    const next = endGrants(s, grants.map(endedIn(s.library)), removed, e.body.seq);
    return closes(s, next, undefined, evidence.libraries, { at: e.issued, seq: e.body.seq, signed: e.body.seq });
  }
  if (operation === "cancel") {
    need(statement.act === "cancel", "a cancellation");
    const said = ["amend", "veto"].map((door) => opens(s, world, seen, signers, door, e.asked));
    decided(["yes", "unknown"].find((a) => said.includes(a)) ?? "no", "may not cancel");
    return { ...s, law: { ...s.law, revision: s.law.revision + 1 }, proposals: new Map() };
  }

  if (operation === "settle") {
    need(b.keys.length === 0, "settling a fork brings no keys");
    const { seq, digest } = closed(b.kept, FORK.kept);
    need(Number.isSafeInteger(seq) && seq > 1 && s.branch[seq - 1] === digest, "the entry it keeps is not in this history");
    need(statement.act === FORK.act, "a settlement");
    decided(opens(s, world, seen, signers, "amend", e.asked), "may not settle a fork");
    return { ...s, law: { ...s.law, revision: s.law.revision + 1 }, proposals: new Map() };
  }

  const recovery = operation === "proposeRecovery";
  let later;
  try {
    need(same(readLaw(b.law), b.law), "the normal form of the law");
    checkNames(b.law);
  } catch (error) {
    if (error.code !== "newerFormat") throw error;
    later = error;
  }
  need(statement.amend === sha(canonical(b.law)), "the statement names another law");
  decided(opens(s, world, seen, signers, recovery ? "recovery" : "amend", e.asked), "may not change the law");
  if (unread ?? later) throw unread ?? later;
  need(!s.combined || b.law.amendDelay === 0, "a library that named the one that keeps its records closes at once");
  s = { ...s, rules: carriedRules(s, b.rules, [b.law, ...Object.values(owned)]) };
  const links = readLinks(s, b.links);
  const carried = { keys, brought, points, owned, admitted, removed, links, signed: source.body.seq, entry: e, libraries: evidence.libraries };
  const when = { at: source.issued, seq: e.body.seq, signed: source.body.seq, law: true, given };
  if (operation !== "amend" && !enact) {
    const without = change(s, b.law, { ...carried, admitted: [], links: [] }); // for what it ends
    const linked = new Map([...s.links, ...links.map((l) => [l.body.member, l.body])]);
    closes(s, { ...without, links: linked }, b.retained, evidence.libraries, when);
    // Whoever holds the entry could open them before it is in force.
    need([...admitted, ...b.access ?? []].every((m) => (m.sent ?? m.shares).length === 0), "a change that waits carries no shares");
    broughtInByLaw(without, evidence.libraries, admitted, source.issued);
    waitsOnAHome(without, evidence.libraries, admitted);
    const theirs = [...brought, ...admitted].flatMap((c) => c.points).map((p) => p.toString("hex"));
    return { ...s, proposals: new Map(s.proposals).set(e.digest, { entry: e, home: homeOf(s, evidence.libraries), points: theirs, given: given.map((g) => g.member) }) };
  }
  if (enact) {
    // Nobody signs it, so a second spelling of the time would be a second entry.
    need(e.body.issued === asWritten(e.issued), "one spelling of its time");
    const at = carriedAt(s, s.proposals.get(source.digest), e.body.receipt);
    const due = at + (recovery ? s.law.recoveryDelay : s.law.amendDelay) * 1000;
    need(e.issued === Math.max(due, s.issued), "issued when the wait ends, or with the entry before it if that is later");
    if (now < e.issued) throw new Held("not yet");
  } else need(s.law.amendDelay === 0, "this law waits: propose it", "badSignature");
  const next = broughtInByLaw(change(s, b.law, carried), evidence.libraries, admitted, e.issued);
  const done = closes(s, next, b.retained, evidence.libraries, when);
  // Whoever went while the change waited is given nothing.
  const staying = given.filter((g) => !((s.gone?.get(g.member) ?? 0) > source.body.seq));
  return waitsOnAHome(access ? access.give(done, staying, e, worldOf(done, evidence.libraries)) : done, evidence.libraries);
}

/**
 * Changes wait from when the ordering home records them, so while they wait that home stays: it is
 * in, with no end. A change that waits is held to it with the members it will have `brought`. */
function waitsOnAHome(s, libraries, brought = []) {
  if (s.law.amendDelay === 0) return s;
  const home = homeOf(withMembers(s, brought), libraries);
  need(home && home.ends === undefined, "a wait without a home that stays");
  return s;
}

/** One act of several accounts, or a holder ending its own grant. */
function applyTogether(s, e, statement, world, evidence, now) {
  const { body: b } = e;
  const allowed = (ok, why) => need(ok, why, "badSignature");
  const { parts, target, leave } = statement;
  need(Array.isArray(b.keys) && b.keys.length === 0, "it brings no keys");
  const allHere = () => need([...statement.seen.map((p) => p.account), ...(parts?.map((p) => p.target) ?? [target])]
    .every((account) => account === s.library || Object.hasOwn(s.owned, account)), "an account whose law is not in this history");
  const seen = visible(world, statement.seen);
  if (leave) {
    need(b.revision === s.law.revision, "revision");
    // A member's own key is enough: the law's directory need not have it.
    const theirs = [...s.members.values()].map((m) =>
      [m.id, { key: { form: "raw", signing: m.point.toString("base64") } }]);
    const removed = readRemoved(b.removed);
    const signers = votes(e, new Map([...theirs, ...s.keys]));
    allHere();
    allowed(statement.domain === DOMAIN && seenHolds(world, statement.seen, true), "domain or seen");
    const g = own(seen, target)?.grants.find((g) => g.id === leave.grant && g.since === leave.since);
    // All who may ever hold it, so that nobody loses it by another's word. What others may hold
    // too, as anyone or an account elsewhere, is nobody's to end, and rules alone leave nothing.
    const holders = g && speakersOf(s, g.holder);
    allowed(holders && [...holders].every((id) => signers.includes(id)), "not all who hold it");
    // As if every rule said yes, so none can keep anyone in.
    const rules = Object.values(world).flatMap(rulesIn).map(voiceOf);
    allowed(speaks(seen, [...signers, ...rules], g.holder), "not its holder");
    const next = endGrants(s, [endedIn(target)(g)], removed, e.body.seq);
    // Who goes with its last grant is out, as whoever it ended with it.
    const holds = (id) => next.members.has(id) || ruling(s.law).includes(id) || grantsOf(next).some(([, h]) =>
      keysOf(h.holder).includes(id) || speakersOf(next, h.holder)?.has(id));
    for (const id of signers) if (!holds(id)) next.putOut.set(id, e.body.seq);
    return closes(s, next, b.retained, evidence.libraries, { at: e.issued, seq: e.body.seq, signed: e.body.seq });
  }
  const signers = votes(e, s.keys);
  allHere();
  need(parts.every((p) => isOrdinary(p.act)), "an act with an operation of its own");
  const everyday = parts.every((p) => levelOf(own(world, p.target), p.act) === "use");
  need(everyday || b.revision === s.law.revision, "revision");
  const at = e.asked;
  allowed(statement.domain === DOMAIN && seenHolds(world, statement.seen, everyday), "domain or seen");
  allowed(parts.length > 0 && parts.every((p, i) => i === 0 || byCodePoint(parts[i - 1].target, p.target) < 0),
    "each account once, in rising order");
  const said = parts.map((p) => (own(seen, p.target) && levelOf(own(seen, p.target), p.act) !== "amend"
    ? permitted(s, seen, signers, p.target, p.act, at) : "no"));
  decided(["no", "unknown"].find((a) => said.includes(a)) ?? "yes", "a part is not permitted");
  return s;
}

const endedIn = (account) => (g) => ({ account, grant: g.id, since: g.since });
/** The grants in force, of the library and of the accounts it owns, each with its account. */
const grantsOf = (s) => Object.entries({ [s.library]: s.law, ...s.owned })
  .flatMap(([id, law]) => standing(s, id, law).grants.map((g) => [id, g]));

/**
 * Every key that may ever speak for `rule`, also as an account the library owns; undefined when
 * others may: anyone, or an account whose law is elsewhere. */
function speakersOf(s, rule) {
  const [keys, visited, pending] = [new Set(), new Set(), [rule]];
  const laws = { ...s.owned, [s.library]: s.law };
  while (pending.length > 0) {
    const next = pending.pop();
    // A rule is taken to say yes: it keeps nobody else out at every hour.
    if (speaks({}, rulesOf(next).map(voiceOf), next)) return undefined;
    keysOf(next).forEach((id) => keys.add(id));
    for (const { account, level } of spokenFor(next)) {
      const law = own(laws, account);
      if (!law) return undefined;
      if (!visited.has(`${level} ${account}`)) pending.push(law[level]);
      visited.add(`${level} ${account}`);
    }
  }
  return keys;
}

/** The grants that only `gone` keys hold, one of them `going` now. */
const heldOnlyBy = (s, gone, going) => grantsOf(s).filter(([, g]) => {
  const keys = [...(speakersOf(s, g.holder) ?? [])];
  return keys.every((id) => gone.includes(id)) && keys.some((id) => going.includes(id));
}).map(([account, g]) => endedIn(account)(g));

/** The keys the law's own rules name, its grants aside. */
const ruling = (law) => RULES.flatMap((r) => keysOf(law[r]));

/** End grants and whoever was in by them. The law's text and revision stay, and so does what waits. */
function endGrants(s, grants, removed, seq) {
  const next = { ...s, ended: [...s.ended, ...grants], members: new Map(s.members) };
  const homes = (l) => l.grants.filter((g) => g.id.startsWith("home:") && g.acts.includes("home.carry")).length;
  // Members already out hold nothing for the others, unless the law's own rules name them.
  const already = [...s.known].filter((id) => !s.members.has(id) && !ruling(s.law).includes(id));
  const out = [];
  for (let moved = true; moved; ) {
    moved = false;
    const law = lawOf(next);
    for (const m of next.members.values()) {
      const own = law.grants.find((g) => g.id === m.id);
      if (stands(law, m.via) && own?.acts.includes("member")) continue;
      need(!m.home, "a home goes by a change of law");
      if (own) next.ended.push({ account: s.library, grant: own.id, since: own.since });
      next.members.delete(m.id);
      out.push(m.id);
      moved = true;
      break;
    }
    if (moved) continue;
    // Whoever goes out takes along what only they hold, or hold with members already out. A key
    // that the law's own rules name is never out: it keeps its other grants.
    const gone = out.filter((id) => !ruling(s.law).includes(id));
    const more = heldOnlyBy(next, [...already, ...gone], gone);
    next.ended.push(...more);
    moved = more.length > 0;
  }
  need(homes(lawOf(next)) === homes(lawOf(s)), "a home's place goes by a change of law");
  need(same(out.sort(), [...removed].sort()), "removed says what is kept of exactly the members this ends");
  next.gone = new Map([...(s.gone ?? []), ...out.map((id) => [id, seq])]);
  next.putOut = new Map([...s.putOut, ...out.map((id) => [id, seq])]);
  next.endedAt = [...(s.endedAt ?? []), ...next.ended.slice(s.ended.length).map(() => seq)];
  return next;
}

/** The grant that says a key belongs to the library. */
const memberGrant = ({ id, item }) => ({
  id, holder: { key: id }, acts: ["member"], passOn: (item.terms.depth ?? 0) > 0, reach: "sensitive", since: 0,
});

/** Each member a change lets in is one by its grant in the same law, and a home has its place. */
function broughtInByLaw(s, libraries, admitted, issued) {
  const then = withMembers(s, admitted);
  for (const m of admitted) {
    need(memberGranted(then, worldOf(then, libraries), m.id, issued), "a member without its grant");
    need(!m.home || carries(s.law, m.id), "a home without its place");
  }
  return s;
}
const withMembers = (s, brought) => ({ ...s, members: new Map([...s.members, ...brought.map((m) => [m.id, m])]) });

/** Put a law in force, with the accounts and members it brings and ends. */
function change(s, law, { keys, brought, points, owned, admitted, removed, links, signed, entry, libraries }) {
  const next = { ...s, law: install(s.law, law), keys, points, proposals: new Map(), owned: { ...s.owned } };
  for (const [id, l] of Object.entries(owned)) next.owned[id] = own(s.owned, id) ? install(own(s.owned, id), l) : l;
  const rules = [...RULES.map((r) => next.law[r]), ...next.law.grants.map((g) => g.holder)];
  const named = new Set(rules.flatMap(accountsOf));
  const ended = new Set();
  for (const id of Object.keys(next.owned))
    if (!named.has(id)) {
      keysOf(next.owned[id].use).forEach((k) => ended.add(k));
      delete next.owned[id];
    }
  for (const l of Object.values(next.owned)) keysOf(l.use).forEach((k) => ended.delete(k));
  // A grant that ended after the change was signed does not come back by being written anew for
  // the same holder. Given to another holder, it is another grant.
  next.ended = [...s.ended];
  next.endedAt = [...(s.endedAt ?? [])];
  s.ended.forEach((was, i) => {
    const written = (state) => (was.account === s.library ? state.law : own(state.owned, was.account))
      ?.grants.find((g) => g.id === was.grant);
    const old = written(s);
    const g = written(next);
    if (old?.since === was.since && g && g.since !== was.since && same(g.holder, old.holder) && s.endedAt[i] > signed) {
      next.ended.push({ ...was, since: g.since });
      next.endedAt.push(s.endedAt[i]);
    }
  });
  for (const m of s.members.values()) if (!stands(next.law, m.via)) ended.add(m.id);
  next.law.grants = next.law.grants.filter((g) => !ended.has(g.id));
  // Whoever was put out since gets nothing from the change, under any grant only they hold, or
  // hold with others who are not in after it.
  // A key that the law's own rules go on naming is never out: it keeps its other grants.
  const now = lawOf(next);
  const stays = (id) => ruling(s.law).includes(id) && ruling(now).includes(id);
  const putOut = [...s.putOut].filter(([id, seq]) => seq > signed && !stays(id)).map(([id]) => id);
  const isIn = (id) => now.grants.some((g) => g.id === id && g.acts.includes("member"));
  const absent = [...s.known].filter((id) => !isIn(id) && !ruling(now).includes(id));
  for (const ends of heldOnlyBy(next, [...putOut, ...absent], putOut)) {
    next.ended.push(ends);
    next.endedAt.push(entry.body.seq);
  }
  next.putOut = new Map();
  const ruled = [next.law.use, next.law.sensitive, next.law.amend].flatMap(keysOf);
  next.added = new Map(s.added);
  for (const id of ruled) if (keys.has(id) && !next.added.has(id)) next.added.set(id, entry.body.seq);
  settleRing(s, next);

  const granted = (l, id) => l.grants.some((g) => g.id === id && g.acts.includes("member"));
  next.members = new Map(s.members);
  const out = [...s.members.values()].filter((m) => granted(lawOf(s), m.id) && !granted(lawOf(next), m.id));
  out.forEach((m) => next.members.delete(m.id));
  // Whoever was let in while the change waited ends with it, and nobody could have named them.
  const gone = out.filter((m) => !m.home && m.seq <= signed).map((m) => m.id);
  // Who is out already, since the change was signed, is out on its own entry's word.
  const left = (id) => (s.gone?.get(id) ?? 0) > signed;
  need(same(gone.sort(), removed.filter((id) => !left(id)).sort()),
    "removed says what is kept of exactly the members this ends");
  for (const m of admitted) {
    m.points.forEach((p) => take(points, p));
    next.members.set(m.id, { ...m, seq: entry.body.seq });
    next.sent = [...next.sent, ...m.sent];
    next.known = new Set([...next.known, m.id]);
  }
  next.links = new Map(s.links);
  for (const link of links.filter((l) => !left(l.body.member))) {
    checkLink(next, link, entry.issued, libraries);
    next.links.set(link.body.member, { ...link.body, since: entry.body.seq });
  }
  return next;
}

/**
 * What `judge` makes of an entry, whose `asked` says what the law is asked about its signers. What
 * they may do by no grant that has an end, and without a rule, does not depend on when. Anything
 * else, and every act, is judged when the ordering home recorded the entry, for its `issued` is its signer's word;
 * and what no rule's yes would allow at that time waits for no recording. */
function judged(s, e, evidence, now, judge) {
  if (isEnactment(e)) return { judged: judge({ ...e, asked: e.issued }) };
  if (e.body.kind !== "law" || e.body.operation !== "act")
    try {
      return { judged: judge({ ...e, asked: { ms: e.issued, lasting: true } }) };
    } catch (error) {
      if (!(error instanceof Refused) || error.code === "newerFormat") throw error;
    }
  try {
    judge({ ...e, asked: { ms: e.issued, might: true } });
  } catch (error) {
    if (!(error instanceof Stopped) && error.code !== "newerFormat") throw error;
  }
  // Any one recording that allows it does, and the next entry carries the one it was built on.
  let refused;
  const [allowed, ahead] = [[], []];
  for (const [receipt, at] of recordingsOf(s, e, evidence))
    try {
      const made = { receipt, judged: judge({ ...e, asked: at }) };
      (at > now + LEAD ? ahead : allowed).push(made);
      if (at > now + LEAD) throw new Held("recorded later than this clock");
    } catch (error) {
      if (!(error instanceof Refused || error instanceof Held || error instanceof Stopped)) throw error;
      refused ??= error;
    }
  if (allowed.length === 0) throw refused ?? new Held("nobody recorded it");
  return { judged: allowed[0].judged, by: allowed.map((a) => a.receipt), ahead: ahead.map((a) => a.receipt) };
}

/** The state after the last entry by one of the recordings that allow it, and by no other. */
const byRecording = (s, receipt, evidence, now) =>
  ({ ...apply(s.prior, s.entry, { ...evidence, receipts: [embedded(receipt)] }, now), recordings: [receipt], ahead: [] });

/**
 * The state as `e` finds it. Until an entry follows, the last entry is judged by the earliest recording held. From then
 * on it is judged by the one that `e` carries, for when it was recorded can decide what it did. */
const foundBy = (s, e, evidence, now) =>
  s.recordings?.slice(1).includes(e.recorded) ? byRecording(s, e.recorded, evidence, now) : s;

/** The state is the one by the recording that the entry carries. One from over a minute ahead of this clock waits. */
function checkRecorded(s, e) {
  if (!s.recordings || s.recordings[0] === e.recorded) return;
  if (s.ahead.includes(e.recorded)) throw new Held("the recording it carries is later than this clock");
  need(false, "the recording it carries does not allow the entry before it");
}

/** The receipts that entries carry for the entry before them count wherever they come from: its home signed each. */
const carriedIn = (entries) => entries.filter((e) => e.recorded !== undefined).flatMap((e) => {
  const env = tried(() => embedded(e.recorded));
  return env && tried(() => readSigned(env).body.object) === e.body.previous ? [env] : [];
});

/** The state after an entry, by its kind. */
function judge(s, e, evidence, now) {
  const world = worldOf(s, evidence.libraries);
  if (e.body.kind === "law") return applyLaw(s, e, evidence, now);
  if (["namespace.add", "rekey"].includes(e.body.kind)) return makeEpochs(s, e, world);
  if (e.body.kind === "kind.update") return changeKind(s, e, world);
  if (e.body.kind === "renew") return renew(s, e, world);
  if (e.body.kind === "endSessions") return endSessions(s, e, world);
  if (e.body.kind === "library.combined") return combine(s, e, world);
  need(!RETIRED.includes(e.body.kind), "a kind a 1.0 library does not have");
  need(e.body.kind !== "genesis", "a second first entry");
  if (e.body.kind === "keyring") return addSlots(s, e, world);
  if (e.body.kind === "vault") return newVault(s, e, world);
  // A later version may read it, if its signers may make it: then this reader goes no further.
  const signers = signersOf(s, e);
  decided(permitted(s, world, signers, s.library, UNNAMED.laterKind + e.body.kind, e.asked), "not permitted");
  if (e.issued > now + LEAD) throw new Held("issued ahead of this clock");
  throw new Stopped(`entry kind ${e.body.kind}`);
}

function apply(after, e, evidence, now) {
  const s = foundBy(after, e, evidence, now);
  need(e.body.protocol === MARKER, "marker");
  need((e.recorded === undefined) === (s.recordings === undefined), "carries a recording where the entry before it needs one, and only there");
  need(e.issued >= s.issued, "issued before the entry it follows");
  need(!isClosed(s), "nothing follows the end of a library that named another one", "refused:notGranted");
  need(s.branch.length > 1 || Object.keys(s.epochs).length === 0 || e.body.kind === "rekey", "the first epochs come first");
  if (e.body.kind === "keyring") checkKeyring(s, e);
  const { judged: { next, day }, by, ahead } = judged(s, e, evidence, now, (e) => ({
    next: judge(s, e, evidence, now),
    // An enactment has one time, so it can't wait for a day with room. Its proposal was counted.
    day: isEnactment(e) ? s.day : charged(s, e, evidence.libraries),
  }));
  if (e.issued > now + LEAD) throw new Held("issued ahead of this clock");
  checkRecorded(s, e);
  const owners = [...next.links.keys()].map((member) => ({ member, seq: e.body.seq, is: isOwners(next, member, evidence.libraries) }))
    .filter((o) => o.is !== ownersAt(s, o.member, e.body.seq));
  // Who is out since this entry, with what it keeps of theirs.
  const { removed = [] } = isEnactment(e) ? s.proposals.get(e.body.proposal).entry.body : e.body;
  const left = [...s.members.values()].filter((m) => !next.members.has(m.id))
    .map((m) => [m.id, { ...m, out: e.body.seq, kept: [], heads: [], ...removed.find((i) => i.member === m.id),
      asked: ["end", "leave"].includes(e.body.operation) ? { s, world: worldOf(s, evidence.libraries) } : undefined }]);
  return { ...next, day, branch: [...s.branch, e.digest], issued: e.issued, recordings: by, ahead, left: new Map([...s.left, ...left]),
    owners: [...s.owners, ...owners], prior: s, entry: e };
}

/** Do these keys meet the law's `amend` in this state? */
const mayAmend = (s, libraries, e) => {
  const world = worldOf(s, libraries);
  return opens(s, world, world, e.votes.map((v) => v.signer), "amend", e.asked);
};

/** The entry applied. A `settle` is judged by the law before the entry it keeps, too. */
function step(s, e, evidence, now) {
  const next = apply(s, e, evidence, now);
  if (!isSettlement(e)) return next;
  const found = next.prior;
  let before = found;
  while (before.branch.length >= e.body.kept.seq) before = before.prior;
  const there = judged(found, e, evidence, now, (e) =>
    decided(mayAmend(before, evidence.libraries, e), "no power over the law before the fork"));
  if (!next.recordings || !there.by) return next.recordings ? next : { ...next, recordings: there.by, ahead: there.ahead };
  // One recording allows it under both, and it does what it did at that one's time.
  const both = (here, there) => here.filter((receipt) => there.includes(receipt));
  const recordings = both(next.recordings, there.by);
  const ahead = both([...next.recordings, ...next.ahead], [...there.by, ...there.ahead]).filter((r) => !recordings.includes(r));
  if (recordings.length === 0 && ahead.length > 0) throw new Held("recorded later than this clock");
  need(recordings.length > 0, "no one recording allows it under both laws");
  return { ...(next.recordings[0] === recordings[0] ? next : byRecording(next, recordings[0], evidence, now)), recordings, ahead };
}

/** Who first wrote an imported record: `evidence.written` of an import batch. */
export function readWritten(written) {
  const { author, label, kind, created } = closed(written, IMPORT.written);
  need(typeof author === "string" && KEY_ID.test(author), "the author's member ID");
  need(typeof label === "string" && Buffer.byteLength(label) <= 200 && isPlainLine(label), "label");
  need(["device", "app", "agent", "server"].includes(kind), "kind");
  if (created !== "") date(created);
  return written;
}

/** A file that is kept, and one reference to it more or less. */
const FILES = ["colophon.blobPublish", "colophon.blobReference"];
export function readFile(kind, payload) {
  const publish = kind === FILES[0];
  closed(payload, publish ? ["reference", "manifest"] : ["reference", "digest", "retain"], ["required"]);
  need(typeof payload.reference === "string" && payload.reference !== "", "what refers to it");
  need(payload.required === undefined || typeof payload.required === "boolean", "required");
  if (!publish) return need(HEX(payload.digest, 64) && typeof payload.retain === "boolean", "a reference");
  const { descriptor, epoch, upload, chunks } = closed(payload.manifest, ["descriptor", "epoch", "upload", "chunks"]);
  const count = (n) => Number.isSafeInteger(n) && n >= 0;
  closed(descriptor, ["digest", "size", "mediaType"]);
  need(HEX(descriptor.digest, 64) && HEX(upload, 64) && count(epoch) && epoch > 0 && count(descriptor.size), "a file");
  need(typeof descriptor.mediaType === "string" && descriptor.mediaType !== "" && Buffer.byteLength(descriptor.mediaType) <= 255, "its type");
  need(Array.isArray(chunks) && chunks.length <= 8192, "its chunks");
  for (const chunk of chunks) {
    closed(chunk, ["path", "digest", "size", "nonce"]);
    need(HEX(chunk.digest, 64) && typeof chunk.path === "string" && chunk.path.startsWith("blobs/") && HEX(chunk.path.slice(6), 64), "a chunk");
    need(count(chunk.size) && chunk.size > 0 && chunk.size <= 65_536, "a chunk's size");
    need(Array.isArray(chunk.nonce) && chunk.nonce.length === 12 && chunk.nonce.every((n) => count(n) && n < 256), "a chunk's nonce");
  }
  return need(chunks.reduce((sum, chunk) => sum + chunk.size, 0) === descriptor.size, "chunks as long as the file");
}

const IMPORT_BATCH = BOUNDS.importBatch;
const HEX = (value, length) => typeof value === "string" && value.length === length && /^[0-9a-f]+$/.test(value);

/** How the output of an import is named, and what `written` says of who wrote it first. */
export const IMPORT = { output: "colophon/import-output/1", outputOf: ["the first 32 hex digits of the library's ID", "section", "key", "child"],
  written: ["author", "label", "kind", "created"] };
export const outputID = (library, section, key, child) => sha(canonical([IMPORT.output, library.slice(0, 32), section, key, child])).slice(0, 32);

/** One operation of another library, brought into `namespace`: the payload of an import batch. */
export function readBatch(payload, { namespace, suggested }) {
  need(!suggested, "an import is written, not suggested");
  need(Buffer.byteLength(canonical(payload)) <= IMPORT_BATCH, "at most 1 MiB");
  const { key, evidence, children } = closed(payload, ["key", "evidence", "children"]);
  need(Array.isArray(children) && children.length === 1, "one operation");
  const child = closed(children[0], ["key", "kind", "payload"]);
  const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  need(object(evidence) && object(child.payload), "evidence and a payload");
  need(child.key === "0" && typeof child.kind === "string" && child.kind === evidence.kind, "the kind the evidence names");
  if (FILES.includes(child.kind)) readFile(child.kind, child.payload);
  else need(!child.kind.startsWith("colophon."), "no other engine operation");
  if (Object.hasOwn(evidence, "copy")) {
    closed(evidence, ["copy", "kind"]);
    need(HEX(evidence.copy, 64) && key === `copy-${evidence.copy}`, "a copy's key");
  } else {
    const { sourceLibrary, authorID, operationID, signedBodyDigest, sourceOutput } =
      closed(evidence, ["sourceLibrary", "authorID", "operationID", "signedBodyDigest", "namespace", "kind"], ["sourceOutput", "written"]);
    need(sourceOutput === undefined || (typeof sourceOutput === "string" && /^[ -~]{1,64}$/.test(sourceOutput)), "sourceOutput");
    need(HEX(sourceLibrary, 64) && HEX(authorID, 32) && HEX(operationID, 32) && HEX(signedBodyDigest, 64), "the source");
    need(evidence.namespace === namespace, "the same namespace");
    const names = ["colophon/combine/1", sourceLibrary, operationID, signedBodyDigest];
    need(key === JSON.stringify(sourceOutput === undefined ? names : [...names, sourceOutput]), "the source's key");
  }
  if ("written" in evidence) readWritten(evidence.written);
  return payload;
}

const isEnactment = (e) => e.body.kind === "law" && e.body.operation === "enact";
const isSettlement = (e) => e.body.kind === "law" && e.body.operation === "settle";

/** What `read` gives, or nothing where the entry does not stand. */
function tried(read) {
  try {
    return read();
  } catch (error) {
    if (error instanceof Refused || error instanceof Held || error instanceof Stopped) return undefined;
    throw error;
  }
}

/** The homes that are in: members that serve as one, with their place where the law names places. */
function homesOf(s, libraries) {
  const world = worldOf(s, libraries);
  const named = s.law.grants.some((g) => g.id.startsWith("home:") && g.acts.includes("home.carry"));
  return [...s.members.values()].filter((m) =>
    m.home && (!named || carries(s.law, m.id)) && memberGranted(s, world, m.id, s.issued));
}

/**
 * Which of several valid entries at one place stands: its state, or undefined at a fork.
 * `at(seq)` gives the entries held at a place, the envelopes over one body together. */
function chosen(s, valid, at, evidence, now, stopped) {
  if (valid.length === 1 && !stopped) return valid[0][1];
  const { libraries } = evidence;
  /** The envelopes from `e` to the entry with this digest, in order; undefined if it is not after `e`. */
  const lineTo = (e, seq, digest) => {
    const line = [];
    for (let [n, d] = [seq, digest]; n >= e.body.seq; n -= 1) {
      const there = at(n).find(([x]) => x.digest === d);
      if (!there) return undefined;
      line.unshift(there);
      d = there[0].body.previous;
    }
    return line[0]?.[0].digest === e.digest ? line : undefined;
  };
  /** Does a head of this home cover `e`: signed over it or what follows it, with the home still in there? */
  const covers = (from, home, e) => evidence.heads.some((env) => tried(() => {
    const { raw, body: b, signature } = readSigned(env);
    closed(b, SIGNED["colophon/head/5"].required);
    closed(b.authority, ["seq", "digest"]);
    const issued = date(b.issued);
    if (b.protocol !== "colophon/head/5" || b.account !== s.library || b.by !== home.id) return false;
    if (home.ends !== undefined && issued > home.ends) return false;
    if (!signed(home.point, raw, signature, "ieee-p1363")) return false;
    const line = Number.isSafeInteger(b.authority.seq) && lineTo(e, b.authority.seq, b.authority.digest);
    if (!line) return false;
    let after = from;
    for (const envelopes of line) {
      const before = after;
      after = envelopes.map((x) => tried(() => apply(before, x, evidence, Infinity))).find(Boolean);
      if (!after) return false;
    }
    return homesOf(after, libraries).some((m) => m.id === home.id);
  }));
  /** How many homes' heads cover an entry, and whether they are the law's `headQuorum`, in the state it finds. */
  const covering = ([e, { prior }]) => {
    const heads = homesOf(prior, libraries).filter((home) => covers(prior, home, e)).length;
    return { heads, quorum: heads >= prior.headQuorum };
  };
  // Past what a later version may do here, the law would not be the one known here. Another entry takes that away only
  // where the homes went on from it.
  if (stopped) {
    const covered = valid.filter((x) => covering(x).quorum);
    return covered.length > 0 ? chosen(s, covered, at, evidence, now) : null;
  }
  /** Every entry held that is valid right after this state, with the state after it. */
  const following = (from) => at(from.branch.length + 1).filter(([x]) => x.body.previous === from.branch.at(-1))
    .map((envelopes) => envelopes.map((x) => [x, tried(() => step(from, x, evidence, now))]).find(([, next]) => next))
    .filter(Boolean);
  /** Is it one its signer makes for itself alone, whatever the law lets it do? */
  const isForItself = (from, e) => (e.body.kind === "endSessions" && !controllers(from, worldOf(from, libraries)).has(e.body.by)) ||
    (e.body.kind === "law" && e.body.operation === "leave");
  const followed = (from) => {
    const open = [from];
    while (open.length > 0) {
      const state = open.pop();
      for (const [e, next] of following(state)) {
        if (!isEnactment(e) && !isForItself(next.prior, e)) return true;
        open.push(next);
      }
    }
    return false;
  };
  const candidates = valid.map(([e, after]) => ({
    e, after, ...covering([e, after]),
    loose: (isForItself(after.prior, e) || isEnactment(e)) && !followed(after),
  }));
  /** The one of two that stands before the other, if either does. */
  const before = (x, y) => {
    const earlier = (x.e.issued - y.e.issued || byCodePoint(x.e.digest, y.e.digest)) < 0 ? x : y;
    const [a, b] = [isEnactment(x.e), isEnactment(y.e)];
    const ofTwo = () => x.loose === y.loose ? earlier : x.loose ? y : x;
    // Heads decide nothing between two enactments of one change.
    if (a && b && x.e.body.proposal === y.e.body.proposal) return ofTwo();
    const quorum = (a, b) => a.quorum && b.heads === 0;
    if (quorum(x, y) || quorum(y, x)) return quorum(x, y) ? x : y;
    if (a && b) return ofTwo();
    const [mine, theirs] = [x.loose && !a, y.loose && !b];
    if (mine || theirs) return mine && theirs ? earlier : mine ? y : x;
    if (a && x.heads === 0) return y;
    if (b && y.heads === 0) return x;
    return undefined;
  };
  const first = candidates.find((x) => candidates.every((y) => x === y || before(x, y) === x));
  if (first) return first.after;

  // Past so many sides nobody settles it, so that a history costs no more to read than it is long.
  if (candidates.length > BOUNDS.forkSides) return undefined;
  const settlements = [];
  for (let seq = s.branch.length + 2, there; (there = at(seq)).length > 0; seq += 1)
    settlements.push(...there.flat().filter((e) => isSettlement(e) && e.body.kept?.seq === s.branch.length + 1));
  const ends = (from) => {
    const next = following(from);
    return next.length > 0 ? next.flatMap(([, state]) => ends(state)) : [from];
  };
  /** The state `e` stands in, if it is valid at the end of the line from `x`. */
  const leadsTo = (x, e) => lineTo(x.e, e.body.seq, e.digest)?.slice(1).reduce((from, envelopes) => from &&
    envelopes.map((y) => tried(() => step(from, y, evidence, now))).find(Boolean), x.after)?.prior;
  // What gives way to another entry is not kept, and what gives way to this one has no say.
  const kept = candidates.filter((x) => {
    const others = candidates.filter((y) => y !== x && before(x, y) !== x);
    return others.every((y) => before(x, y) === undefined) && settlements.some((e) => {
      const stands = e.body.kept.digest === x.e.digest && leadsTo(x, e);
      return stands && others.every((y) => ends(y.after).every((end) => tried(() =>
        judged(stands, e, evidence, now, (e) => decided(mayAmend(end, libraries, e), "a side does not let them choose") ?? true))));
    });
  });
  return kept.length === 1 ? kept[0].after : undefined;
}

/** Read a history: its branch, the law entries set aside, and the state at its end. */
export function verify({ entries, receipts = [], heads = [], libraries = {}, engine = [], now }) {
  const clock = date(now);
  const laws = {};
  for (const [id, theirs] of Object.entries(libraries)) {
    const v = verify({ entries: theirs, now });
    if (v.result !== "ok" || v.state.library !== id) throw new Error(`library ${id} does not verify`);
    laws[id] = lawOf(v.state);
  }
  const evidence = { receipts: [...receipts], heads, libraries: laws };
  const setAside = {};
  const why = {};
  const aside = (id, error) => {
    setAside[id] = error.code;
    why[id] = error.message;
  };
  const waiting = [];
  for (const env of entries) {
    try {
      waiting.push(readEntry(env));
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      aside(sha(canonical(env)), error);
    }
  }
  evidence.receipts.push(...carriedIn(waiting));
  // The envelopes over one body are one entry, by the first that verifies, in the order of their
  // own text. An entry given twice is that entry.
  waiting.sort((a, b) => byCodePoint(a.text, b.text));
  const at = (seq) => [...Map.groupBy(waiting.filter((e) => e.body.seq === seq), (e) => e.digest).values()];
  const starts = at(1);
  const first = starts.length === 1 ? starts[0] : more("oneFirstEntry", starts, (e) => genesis(e, clock));
  let state;
  first.forEach((e, i) => {
    if (state) return;
    try {
      state = { ...genesis(e, clock), rules: {}, engine };
    } catch (error) {
      if (!(error instanceof Refused) || i === first.length - 1) throw error;
      aside(e.id, error);
    }
  });
  let result = "ok";
  for (let moved = true; moved; ) {
    moved = false;
    let [held, stopped] = [false, false];
    const before = state;
    const valid = [];
    for (const entry of at(before.branch.length + 1).filter(([c]) => c.body.previous === before.branch.at(-1)))
      for (const e of entry) {
        try {
          valid.push([e, step(before, e, evidence, clock)]);
          break;
        } catch (error) {
          // Nobody signs an enactment, so one that is not due yet stops nothing, nor does one this
          // version cannot read: what a true one turns on was read with its proposal.
          if ((error instanceof Held || error instanceof Stopped) && isEnactment(e))
            aside(e.id, new Refused(error instanceof Held ? "malformed" : "newerFormat", error.message));
          else if (error instanceof Held) held = true;
          // The history stops at an entry its signers may make, in a newer format: past a law it
          // cannot read, the law here would not be the law. Dated ahead, it waits like any other.
          else if (error instanceof Stopped || (e.body.kind === "law" && !isEnactment(e) && error.code === "newerFormat")) {
            if (e.issued > clock + LEAD) held = true;
            else stopped = true;
          } else if (error instanceof Refused) aside(e.id, error);
          else throw error;
        }
      }
    if (valid.length > 0) {
      const next = chosen(before, valid, at, evidence, clock, stopped);
      if (!next) {
        result = next === null ? "newerFormat" : "fork";
        break;
      }
      state = next;
      moved = true;
    }
    // Another entry in the place of one that waits settles it.
    if (!moved && (held || stopped)) result = stopped ? "newerFormat" : "held";
  }
  return { result, setAside, why, state, world: worldOf(state, laws) };
}

/** Whether a library may start with this entry: "ok", or what stops it. */
export function founds(env, now) {
  try {
    genesis(readEntry(env), date(now));
    return "ok";
  } catch (error) {
    if (error instanceof Held) return "held";
    if (error instanceof Refused) return error.code;
    throw error;
  }
}
