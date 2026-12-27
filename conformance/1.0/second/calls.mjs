// Whether a service or a home takes a signed call: the pipeline of §12.3, the links of §12.1, what
// a home binds a call to (§14). Written from spec/colophon-0.5.md; the library itself is read by
// ../verifier. Only calls by a member, or by a key it made a link to, are judged here.
import { bytes, memberGranted, sha, signed, verify } from "../verifier/history.mjs";
import { Refused, canonical, isObject, need } from "../verifier/law.mjs";
import { date, isAudience } from "../verifier/terms.mjs";
import { canonicalJson, write } from "./json.mjs";

const refuse = (ok, code) => need(ok, code, code);
const keyId = (point) => sha(point).slice(0, 32);
/** A pattern that only a text meets. */
const text = (form) => ({ test: (v) => typeof v === "string" && form.test(v) });
const HEX64 = text(/^[0-9a-f]{64}$/);
const HEX32 = text(/^[0-9a-f]{32}$/);
const SECOND = 1000;

/** An envelope's fields and the canonical object it carries. */
function readSigned(env, most) {
  need(isObject(env) && Object.keys(env).length === 2 && ["body", "signature"].every((f) => typeof env[f] === "string"), "an envelope");
  const raw = bytes(env.body);
  need(raw.length <= most, "too long");
  const body = canonicalJson(raw);
  need(isObject(body), "an object");
  return { raw, body, signature: bytes(env.signature) };
}
const holdsSignature = (point, { raw, signature }) => signature.length === 64 && signed(point, raw, signature, "ieee-p1363");

function point(text) {
  const p = bytes(text);
  need(p.length === 65, "a point");
  signed(p, "", Buffer.alloc(64), "ieee-p1363"); // throws where it is no point of the curve
  return p;
}

// ---- terms ------------------------------------------------------------------------------------

const LEAVES = ["eq", "in", "prefix", "lte", "gte"];
/** §10.4: a predicate's form. An operator nobody knows is noted, not refused. */
function checkConditions(conditions) {
  need(Array.isArray(conditions) && conditions.length >= 1 && conditions.length <= 32, "conditions");
  need(Buffer.byteLength(write(conditions)) <= 4096, "conditions too long");
  let count = 0;
  const look = (p, depth) => {
    need(++count <= 32 && depth <= 4 && isObject(p) && Object.keys(p).length === 1, "a predicate");
    const [[op, said]] = Object.entries(p);
    if (op === "not") return look(said, depth + 1);
    if (op === "all" || op === "any") {
      need(Array.isArray(said), op);
      return said.forEach((q) => look(q, depth + 1));
    }
    if (!LEAVES.includes(op)) return;
    need(Array.isArray(said) && said.length === 2 && typeof said[0] === "string", "a path and a value");
    const names = said[0].split(".");
    need(names.length <= 8 && names.every((n) => n !== "" && Buffer.byteLength(n) <= 64), "a path");
    if (op === "in") need(Array.isArray(said[1]) && said[1].length >= 1 && said[1].length <= 64, "in");
    if (op === "prefix") need(typeof said[1] === "string", "prefix");
    if (op === "lte" || op === "gte") need(isNumber(said[1]), op);
  };
  conditions.forEach((p) => look(p, 1));
}

/** json.mjs keeps a whole number as a BigInt and any other as a double, so the two stay apart. */
const isNumber = (v) => typeof v === "bigint" || typeof v === "number";
/** true, false, or undefined where an operator nobody knows decides. */
function holds(p, args) {
  const [[op, said]] = Object.entries(p);
  if (op === "not") return ((is) => (is === undefined ? undefined : !is))(holds(said, args));
  if (op === "all" || op === "any") {
    const each = said.map((q) => holds(q, args));
    const settles = op === "any";
    return each.includes(settles) ? settles : each.includes(undefined) ? undefined : !settles;
  }
  if (!LEAVES.includes(op)) return undefined;
  const names = said[0].split(".");
  if (names[0] === "args") names.shift();
  let found = args;
  for (const name of names) {
    if (!isObject(found) || !Object.hasOwn(found, name)) return false;
    found = found[name];
  }
  if (op === "eq") return write(found) === write(said[1]);
  if (op === "in") return said[1].some((v) => write(v) === write(found));
  if (op === "prefix") return typeof found === "string" && found.startsWith(said[1]);
  // JavaScript compares a BigInt with a double exactly, and turns neither into the other.
  return isNumber(found) && (op === "lte" ? found <= said[1] : found >= said[1]);
}
const all = (conditions, args) => holds({ all: conditions ?? [] }, args);

const PURPOSE = /^[A-Za-z0-9._:/-]{1,128}$/;
/** §10.1: the terms of a link: services, and perhaps depth and conditions. */
function readLinkTerms(terms, unknown) {
  need(isObject(terms), "terms");
  need(Array.isArray(terms.services) && terms.services.length >= 1 && terms.services.length <= 64, "services");
  for (const s of terms.services) {
    need(isObject(s) && isAudience(s.audience) && Array.isArray(s.purposes) && s.purposes.length >= 1 && s.purposes.length <= 64, "a service");
    need(write(s.purposes) === '["*"]' || s.purposes.every((p) => typeof p === "string" && PURPOSE.test(p)), "purposes");
    need(new Set(s.purposes).size === s.purposes.length, "a purpose twice");
    unknown.push(...Object.keys(s).filter((f) => !["audience", "purposes"].includes(f)));
  }
  need(new Set(terms.services.map((s) => s.audience)).size === terms.services.length, "an audience twice");
  if (terms.depth !== undefined) need(typeof terms.depth === "bigint" && terms.depth >= 0n && terms.depth <= 4n, "depth");
  if (terms.conditions !== undefined) checkConditions(terms.conditions);
  unknown.push(...Object.keys(terms).filter((f) => !["services", "depth", "conditions"].includes(f)));
  return terms;
}
const allows = (terms, audience, purpose) =>
  (terms.services ?? []).some((s) => s.audience === audience && (s.purposes[0] === "*" || s.purposes.includes(purpose)));
/** §10.3: does `b` give no more than `a`? */
const narrows = (b, a) =>
  b.services.every((s) => (a.services ?? []).some((t) => t.audience === s.audience &&
    (t.purposes[0] === "*" || s.purposes.every((p) => t.purposes.includes(p))))) &&
  Number(b.depth ?? 0) < Number(a.depth ?? 0) &&
  (a.conditions ?? []).every((p) => (b.conditions ?? []).some((q) => write(p) === write(q)));

// ---- links and calls --------------------------------------------------------------------------

const LINK = ["protocol", "account", "from", "to", "terms", "notBefore", "expires", "created"];
function readLink(text, first, unknown) {
  need(typeof text === "string", "a link");
  const l = readSigned(canonicalJson(bytes(text)), 8192);
  const b = l.body;
  need(b.protocol === "colophon/link/5" && LINK.every((f) => Object.hasOwn(b, f)), "a link");
  need(HEX64.test(b.account) && HEX32.test(b.from), "account and from");
  need(isObject(b.to) && Object.hasOwn(b.to, "signing"), "to");
  need(Object.hasOwn(b, "session") === first, "only the first link names a session");
  if (first) need(typeof b.session === "bigint" && b.session >= 0n && b.session <= BigInt(Number.MAX_SAFE_INTEGER), "session");
  const [from, until] = [date(b.notBefore), date(b.expires)];
  date(b.created);
  need(from <= until, "it ends before it starts");
  unknown.push(...Object.keys(b).filter((f) => ![...LINK, "session"].includes(f)), ...Object.keys(b.to).filter((f) => f !== "signing"));
  return { ...l, to: point(b.to.signing), from, until, terms: readLinkTerms(b.terms, unknown) };
}

const CALL = ["protocol", "account", "asOf", "signer", "key", "audience", "purpose", "args", "requestId", "created"];
/** Step 1. */
function readCall(env) {
  const c = readSigned(env, 65_536);
  const b = c.body;
  need(b.protocol === "colophon/call/5" && CALL.every((f) => Object.hasOwn(b, f)), "a call");
  need(HEX64.test(b.account), "account");
  need(isObject(b.asOf) && typeof b.asOf.seq === "bigint" && b.asOf.seq >= 1n && HEX64.test(b.asOf.digest), "asOf");
  need(isObject(b.signer) && Object.keys(b.signer).length === 1 && HEX32.test(b.signer.member), "signer");
  need(isAudience(b.audience) && typeof b.purpose === "string" && PURPOSE.test(b.purpose), "audience and purpose");
  need(isObject(b.args) && Buffer.byteLength(write(b.args)) <= 16_384, "args");
  need(typeof b.requestId === "string" && /^[A-Za-z0-9_-]{43}$/.test(b.requestId) &&
    Buffer.from(b.requestId, "base64url").toString("base64url") === b.requestId, "requestId");
  const unknown = [...Object.keys(b).filter((f) => ![...CALL, "links"].includes(f)), ...Object.keys(b.asOf).filter((f) => !["seq", "digest"].includes(f))];
  let links = [];
  if (Object.hasOwn(b, "links")) {
    need(Array.isArray(b.links) && b.links.length >= 1 && b.links.length <= 4, "links");
    links = b.links.map((l, i) => readLink(l, i === 0, unknown));
    need(new Set(links.map((l) => l.to.toString("hex"))).size === links.length, "a key twice");
  }
  return { ...c, digest: sha(c.raw), created: date(b.created), key: point(b.key), links, unknown };
}

const HEAD = ["protocol", "account", "authority", "issued", "by"];
/** §13.3: what a head says, if it counts: `{by, seq, issued}`. */
function readHead(env, library, now) {
  let h;
  try {
    h = readSigned(env, 4096);
    const b = h.body;
    need(b.protocol === "colophon/head/5" && HEAD.every((f) => Object.hasOwn(b, f)) && b.account === library.id, "a head");
    need(Object.keys(b).length === HEAD.length && Object.keys(b.authority).length === 2 && HEX64.test(b.authority.digest), "a head");
    const home = library.homes.get(b.by);
    need(home && holdsSignature(home.point, h), "no home of the library");
    if (date(b.issued) > now + 60 * SECOND) return undefined;
  } catch (error) {
    if (error instanceof Refused) return undefined;
    throw error;
  }
  const { authority, by, issued } = h.body;
  const seq = Number(authority.seq);
  refuse(seq <= library.branch.length, "unavailable");
  refuse(library.branch[seq - 1] === authority.digest, "refused:fork");
  return { by, seq, issued: date(issued) };
}

/** The library as held at `seq`: its state, read anew from the entries up to there. */
function upTo(c, branch, seq) {
  const kept = new Set(branch.slice(0, seq));
  return verify({ ...c, heads: [], entries: c.entries.filter((e) => kept.has(sha(bytes(e.body)))) });
}

/** What a verifier holds of a library, to judge calls with at `now`. */
export function held(c) {
  const { result, state, world } = verify(c);
  const bodies = new Map(c.entries.map((e) => [sha(bytes(e.body)), JSON.parse(bytes(e.body))]));
  const entries = state.branch.map((d) => bodies.get(d));
  const now = date(c.now);
  const current = (m) => memberGranted(state, world, m.id, now) && !(m.ends < now);
  const homes = new Map([...state.members.values()].filter((m) => m.home && current(m)).map((m) => [m.id, m]));
  return { c, result, state, world, entries, id: state.library, branch: state.branch, homes, policy: entries[0].keyring.policy };
}

/** §9.6: how often a member's sessions were ended. */
const sessionsEnded = (library, id) =>
  library.entries.filter((e) => e.kind === "endSessions" && (e.member ?? e.by) === id).length;

/** Step 5, for a member: in at S and still, and its time not over. */
function memberAt(library, id, s, now) {
  const then = s === library.branch.length ? library : upTo(library.c, library.branch, s);
  const [first, latest] = [then.state.members.get(id), library.state.members.get(id)];
  refuse(first && latest, "refused:revoked");
  if (!memberGranted(library.state, library.world, id, now)) {
    // The law ended it: with a grant that is there and whose time is over, its own or the one it came in by.
    const { grants } = library.state.law;
    const own = grants.find((g) => g.id === id && g.acts.includes("member"));
    const via = latest.via && grants.find((g) => g.id === latest.via.grant && g.since === latest.via.since);
    refuse(own && (!latest.via || via), "refused:revoked");
    refuse(false, "refused:expired");
  }
  refuse(!(now > first.ends) && !(now > latest.ends), "refused:expired");
  // Its terms in json.mjs's reading, so that numbers in its conditions are compared as written.
  return { ...latest, ends: first.ends, terms: canonicalJson(Buffer.from(canonical(latest.item.terms))) };
}

const [HISTORY, READ, WRITE] = ["colophon.history.read", "colophon.home.read", "colophon.home.write"];
/** §13.4: the paths that serve the history. */
const servesHistory = (path) => /^\/(authority|pending(\/[0-9a-f]{64})?|records\/(authority\/\d{8}(-[0-9a-f]{64})?\.json|receipts\/[0-9a-f]{64}\/[0-9a-f]{32}\.receipt\.json|heads\/[0-9a-f]{32}\.json))(\?.*)?$/.test(path);
/** §14: may a member write what this path names? */
function mayStore(path, id, records) {
  const reaches = (namespace, least) => records.some((r) => (namespace === undefined || r.namespace === namespace) &&
    ["read", "propose", "write"].indexOf(r.access) >= least);
  const [, folder, author, namespace] = /^\/records\/(ops|history|state)\/([0-9a-f]{32})\/([^/]+)\//.exec(path) ?? [];
  if (folder) return author === id && reaches(namespace, folder === "state" ? 2 : 1);
  return /^\/records\/blobs\/[0-9a-f]{64}$/.test(path) && reaches(undefined, 1);
}

/** The result of a call at a verifier: `{audiences, homes, request}` and the store it keeps. */
export function judge(library, env, { audiences, homes = [], request }, store) {
  const now = date(library.c.now);
  try {
    const call = readCall(env);
    const { body: b } = call;
    refuse(holdsSignature(call.key, call), "badSignature");
    // 3. Audience, window, replay.
    refuse(audiences.includes(b.audience), "refused:audience");
    const within = (ms) => Math.abs(now - call.created) <= ms;
    refuse(within(3600 * SECOND), "refused:window");
    const key = [b.account, b.audience, keyId(call.key), b.purpose, b.requestId].join(" ");
    if (store.has(key)) refuse(false, store.get(key) === call.digest ? "refused:replay" : "refused:conflict");
    // 4. History.
    refuse(library.result !== "newerFormat", "unavailable");
    if (request) {
      const reads = ["GET", "HEAD"].includes(request.method);
      refuse((reads ? [READ, ...(servesHistory(request.path) ? [HISTORY] : [])] : [WRITE]).includes(b.purpose), "refused:outOfScope");
    }
    refuse(b.account === library.id && b.asOf.seq <= BigInt(library.branch.length), "unavailable");
    refuse(library.branch[Number(b.asOf.seq) - 1] === b.asOf.digest, "refused:fork");
    const best = new Map();
    for (const head of (library.c.heads ?? []).map((h) => readHead(h, library, now))) {
      if (!head || now - head.issued > library.policy.headMaxAge * SECOND) continue;
      best.set(head.by, Math.max(best.get(head.by) ?? 0, head.seq));
    }
    const { headQuorum, callWindow, linkMaxAge } = library.policy;
    refuse(best.size >= headQuorum, "unavailable");
    const s = [...best.values()].sort((x, y) => y - x)[headQuorum - 1];
    refuse(within(callWindow * SECOND), "refused:window");
    refuse(library.result !== "fork", "refused:fork");
    // 5. The member.
    const id = b.signer.member;
    const member = memberAt(library, id, s, now);
    // 6. The chain: every binding first, then link by link.
    let holder = member.point;
    for (const l of call.links) {
      refuse(holdsSignature(holder, l) && l.body.account === library.id && l.body.from === keyId(holder), "badSignature");
      holder = l.to;
    }
    refuse(holder.equals(call.key), "badSignature");
    let above = { terms: member.terms, until: member.ends };
    call.links.forEach((l, i) => {
      if (i === 0) refuse(Number(l.body.session) === sessionsEnded(library, id), "refused:ended");
      refuse(l.from <= now && now <= l.until && !(l.until > above.until) && l.until - l.from <= linkMaxAge * SECOND, "refused:expired");
      refuse(narrows(l.terms, above.terms), "refused:notNarrower");
      need(!library.state.points.has(l.to.toString("hex")), "a key the library knows");
      above = l;
    });
    // 7. The purpose.
    const chain = [member.terms, ...call.links.map((l) => l.terms)];
    const atHome = homes.includes(b.audience) && [HISTORY, READ, WRITE].includes(b.purpose);
    const own = atHome && (b.purpose === WRITE ? request !== undefined && mayStore(request.path, id, member.terms.records ?? []) : call.links.length === 0);
    refuse(own ? call.links.every((l) => allows(l.terms, b.audience, b.purpose)) : chain.every((t) => allows(t, b.audience, b.purpose)), "refused:outOfScope");
    const asked = holds({ all: chain.flatMap((t) => t.conditions ?? []) }, b.args);
    refuse(asked !== false, "refused:outOfScope");
    // 8. What this version doesn't know.
    refuse(call.unknown.length === 0 && asked !== undefined, "newerFormat");
    if (request) refuse(write(b.args) === write({ method: request.method, path: request.path, body: request.body }), "refused:outOfScope");
    store.set(key, call.digest);
    return "ok";
  } catch (error) {
    if (error instanceof Refused) return error.code;
    throw error;
  }
}
