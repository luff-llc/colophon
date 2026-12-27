// What a law means, in plain JavaScript: reading a law file, who speaks for whom, what is
// permitted. Checked against crates/colophon-law/conformance/vectors.jsonl by run.mjs.

export class Refused extends Error {
  constructor(code, why) {
    super(`${code}: ${why}`);
    this.code = code;
  }
}
export const need = (ok, why, code = "malformed") => {
  if (!ok) throw new Refused(code, why);
};

export const LEVELS = ["use", "sensitive", "amend"];
export const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isNat = (v) => Number.isSafeInteger(v) && v >= 0;

/** An object with every `required` field, and no field outside `required` and `optional`. */
export function closed(v, required, optional = []) {
  need(isObject(v), "expected an object");
  for (const f of required) need(Object.hasOwn(v, f), `${f} is missing`);
  for (const f of Object.keys(v)) need(required.includes(f) || optional.includes(f), `unknown field ${f}`);
  return v;
}

export function byCodePoint(a, b) {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (!isObject(v)) {
    need(typeof v !== "string" || v.isWellFormed(), "half a surrogate pair");
    return JSON.stringify(v);
  }
  const fields = Object.keys(v).sort(byCodePoint);
  need(fields.every((f) => f.isWellFormed()), "half a surrogate pair");
  return `{${fields.map((f) => `${JSON.stringify(f)}:${canonical(v[f])}`).join(",")}}`;
}
/** At most `left` objects and lists inside one another, the outermost counted. */
export const isShallow = (v, left) => v === null || typeof v !== "object" ||
  (left > 0 && Object.values(v).every((x) => isShallow(x, left - 1)));
export const same = (a, b) => canonical(a) === canonical(b);

/** Objects and lists inside one another, the outermost counted: in a rule's settings or its document, and in a law. */
const [NESTING, DEEPEST] = [16, 64];
/** Text that is Unicode: half a surrogate pair is not, and other languages cannot hold it. */
const isText = (s) => s.isWellFormed();
/** A name written without an escape: all that can stand before a colon in a law. */
const isAsIs = (name) => JSON.stringify(name).length === name.length + 2;
/** Plain JSON that every reader reads alike: whole numbers, none negative, no name that needs an escape, not too deep. */
export const isPlain = (v, left = NESTING, isNumber = isNat) =>
  typeof v === "number" ? isNumber(v) : typeof v === "string" ? isText(v) : v === null || typeof v !== "object" ||
  (left > 0 && Object.entries(v).every(([name, x]) =>
    isAsIs(name) && isPlain(x, left - 1, isNumber)));
/** A rule speaks beside the keys, under a name made of its digest and its settings. */
const VOICE = "rule:";
/** Nobody's key is named like a rule, whoever hands it over. */
export const isKey = (name) => !name.startsWith(VOICE);
export const voiceOf = ({ rule, with: settings }) => VOICE + canonical({ rule, with: settings });

function checkRule(v) {
  if (v === "anyone" || v === "nobody") return;
  need(isObject(v), "unknown rule");
  if ("key" in v) {
    need(typeof closed(v, ["key"]).key === "string", "key is text");
    need(isKey(v.key), "a key named like a rule");
  } else if ("rule" in v) {
    closed(v, ["rule"], ["with"]);
    need(typeof v.rule === "string" && /^[0-9a-f]{64}$/.test(v.rule), "a rule by its digest");
    need(v.with === undefined || (isObject(v.with) && isPlain(v.with)), "settings");
  }
  else if ("account" in v) {
    closed(v, ["account", "level"]);
    need(typeof v.account === "string" && LEVELS.includes(v.level), "an account at a level");
  } else if ("atLeast" in v) {
    closed(v, ["atLeast", "of"]);
    need(isNat(v.atLeast) && Array.isArray(v.of), "a count of a list");
    v.of.forEach(checkRule);
  } else {
    const op = "both" in v ? "both" : "either";
    closed(v, [op]);
    need(Array.isArray(v[op]) && v[op].length === 2, `${op} takes two rules`);
    v[op].forEach(checkRule);
  }
}

/** With the settings written out: `{}` where there were none. */
const settled = (v) => {
  if (!isObject(v)) return v;
  if (v.rule !== undefined) return { rule: v.rule, with: v.with ?? {} };
  if (v.of) return { ...v, of: v.of.map(settled) };
  if (v.both) return { both: v.both.map(settled) };
  return v.either ? { either: v.either.map(settled) } : v;
};

export const RULES = ["use", "sensitive", "amend", "veto", "recovery"];

/**
 * A law file with its defaults written in: the normal form. Throws `newerFormat` for a later
 * version of the language and `malformed` for anything else that is not a law.
 */
export function readLaw(file) {
  need(isObject(file), "a law is an object");
  // In any version, so that no reader runs out of room before it knows which one this is.
  need(isPlain(file, DEEPEST, () => true), "text that is not Unicode, a name that needs an escape, or nested too deep");
  if ("version" in file) {
    need(isNat(file.version) && file.version > 0, "version");
    need(file.version === 1, `law version ${file.version}`, "newerFormat");
  }
  need(isPlain(file, DEEPEST), "a number that is not whole");
  closed(file, ["use", "sensitive", "amend", "defaultLevel"],
    ["levels", "grants", "revision", "amendDelay", "veto", "recovery", "recoveryDelay", "proveNewKeys", "version"]);
  const law = { levels: {}, grants: [], revision: 0, amendDelay: 0, veto: "nobody", recovery: "nobody",
    recoveryDelay: 0, version: 1, ...file };
  RULES.forEach((r) => checkRule(law[r]));
  RULES.forEach((r) => { law[r] = settled(law[r]); });
  need(LEVELS.includes(law.defaultLevel), "defaultLevel");
  need(isObject(law.levels) && Object.values(law.levels).every((l) => LEVELS.includes(l)), "levels");
  for (const f of ["revision", "amendDelay", "recoveryDelay"]) need(isNat(law[f]), f);
  need(!("proveNewKeys" in law) || typeof law.proveNewKeys === "boolean", "proveNewKeys");
  if (law.proveNewKeys) delete law.proveNewKeys; // written only when it is false
  need(Array.isArray(law.grants), "grants");
  law.grants = law.grants.map((given) => {
    closed(given, ["id", "holder", "acts"], ["passOn", "reach", "since", "expires", "cap", "budget"]);
    const g = { passOn: false, reach: "use", since: 0, ...given };
    checkRule(g.holder);
    g.holder = settled(g.holder);
    need(typeof g.id === "string" && typeof g.passOn === "boolean" && LEVELS.includes(g.reach), "a grant");
    need(Array.isArray(g.acts) && g.acts.every((a) => typeof a === "string" && isAsIs(a)), "acts");
    for (const f of ["since", "expires", "cap", "budget"]) need(!(f in g) || isNat(g[f]), f);
    need(g.since <= law.revision, "a grant stamped later than its law");
    return g;
  });
  need(new Set(law.grants.map((g) => g.id)).size === law.grants.length, "two grants with one id");
  need(isShallow(law, DEEPEST), "nested too deep with everything written out");
  return law;
}

const parts = (rule) => rule.of ?? rule.both ?? rule.either ?? [];
export const keysOf = (rule) => (rule.key !== undefined ? [rule.key] : parts(rule).flatMap(keysOf));
export const rulesOf = (rule) => (rule.rule !== undefined ? [rule] : parts(rule).flatMap(rulesOf));
/** Every rule a law asks, in its own rules and in who holds its grants. */
export const rulesIn = (law) => [...RULES.map((r) => law[r]), ...law.grants.map((g) => g.holder)].flatMap(rulesOf);

/**
 * "yes", "no" or "unknown" to a question that depends on which rules say yes: `holds` is given
 * their voices. `says` answers for one rule; a rule is asked only if its answer can matter. */
export function settle(rules, says, holds) {
  const voices = (list) => list.map(voiceOf);
  const none = holds([]);
  if (none || rules.length === 0 || !holds(voices(rules))) return none ? "yes" : "no";
  const said = rules.map((r) => [r, says(r)]);
  const saying = (...answers) => voices(said.filter(([, a]) => answers.includes(a)).map(([r]) => r));
  if (holds(saying("yes"))) return "yes";
  return holds(saying("yes", "unknown")) ? "unknown" : "no";
}
/** The accounts a rule names, each at the level it asks for. */
export const spokenFor = (rule) => (rule.account !== undefined ? [rule] : parts(rule).flatMap(spokenFor));
export const accountsOf = (rule) => spokenFor(rule).map((r) => r.account);

/** What `map` itself has under a name that came from a history, never what every object inherits. */
export const own = (map, name) => (Object.hasOwn(map, name) ? map[name] : undefined);

/** Do `keys` together meet `rule`? An account speaks when its own law, at that level, is met. */
export function speaks(world, keys, rule) {
  const met = new Set();
  const holds = (r) => {
    if (r === "anyone") return true;
    if (r === "nobody") return false;
    if (r.key !== undefined) return keys.includes(r.key);
    if (r.rule !== undefined) return keys.includes(voiceOf(r));
    if (r.account !== undefined) return met.has(`${r.level} ${r.account}`);
    if (r.both) return r.both.every(holds);
    if (r.either) return r.either.some(holds);
    return r.of.filter(holds).length >= r.atLeast;
  };
  // The least set closed under the laws: a loop of accounts never starts itself.
  for (let size = -1; size !== met.size; ) {
    size = met.size;
    for (const [id, law] of Object.entries(world))
      for (const level of LEVELS) if (holds(law[level])) met.add(`${level} ${id}`);
  }
  return holds(rule);
}

/** What an act that the law does not name needs: a default for everyday acts is not meant for these. */
export const UNNAMED = {
  sensitive: ["endSessions", "keyring", "kind.update", "member.access", "member.add", "member.remove", "namespace.add", "rekey", "renew", "vault"],
  laterKind: "kind:",
};
const unnamed = (law, act) => act.startsWith(UNNAMED.laterKind) ? "amend"
  : law.defaultLevel === "use" && UNNAMED.sensitive.includes(act) ? "sensitive" : law.defaultLevel;
export const levelOf = (law, act) => own(law.levels, act) ?? unnamed(law, act);
const live = (now) => (x) => now === undefined || x.expires === undefined || now <= x.expires;

/** May `keys` do `act` in `target` at `now` (seconds)? Nobody may do an act no law can name. */
export function permits(world, keys, target, act, now) {
  const law = own(world, target);
  if (!law || !isAsIs(act)) return false;
  const level = levelOf(law, act);
  if (speaks(world, keys, law[level])) return true;
  if (level === "amend") return false;
  return law.grants.some((g) => live(now)(g) && g.acts.includes(act) &&
    LEVELS.indexOf(level) <= LEVELS.indexOf(g.reach) && speaks(world, keys, g.holder));
}

/** Whether a revision is left that a file can hold. */
export const canChange = (law) => isNat(law.revision + 1);
/** The law in force once `next` replaces `old`. */
export function install(old, next) {
  const revision = old.revision + 1;
  need(canChange(old), "a law at its last revision");
  const grants = next.grants.map((g) => {
    const before = old.grants.find((o) => o.id === g.id);
    return before && same({ ...g, since: before.since }, before) ? before : { ...g, since: revision };
  });
  return { ...next, revision, grants };
}

/** The statements a law entry holds: the fields of each shape, and the operations it is for. */
export const STATEMENTS = {
  act: { fields: ["domain", "target", "seen", "act"], operations: ["act", "admit", "cancel", "end", "settle"] },
  amend: { fields: ["domain", "target", "seen", "amend"], operations: ["amend", "propose", "proposeRecovery"] },
  joint: { fields: ["domain", "parts", "seen"], part: ["target", "act"], operations: ["act"] },
  leave: { fields: ["domain", "target", "seen", "leave"], leave: ["grant", "since"], operations: ["leave"] },
};
const text = (...all) => need(all.every((t) => typeof t === "string"), "statement text");

/** A statement and its shape: exactly the fields of one shape, for this operation. */
export function readStatement(s, operation) {
  need(isObject(s), "a statement");
  const shape = "parts" in s ? "joint" : ["act", "amend", "leave"].find((f) => f in s);
  need(shape && STATEMENTS[shape].operations.includes(operation), "a statement of another operation");
  closed(s, STATEMENTS[shape].fields);
  text(s.domain);
  if (shape === "joint") {
    need(Array.isArray(s.parts), "parts");
    for (const p of s.parts) {
      text(...Object.values(closed(p, STATEMENTS.joint.part)));
      need(isAsIs(p.act), "an act no law can name");
    }
  } else text(s.target);
  if (shape === "leave") {
    text(closed(s.leave, STATEMENTS.leave.leave).grant);
    need(isNat(s.leave.since), "since");
  } else if (shape !== "joint") text(s[shape]);
  if (shape === "act") need(isAsIs(s.act), "an act no law can name");
  need(Array.isArray(s.seen), "seen");
  for (const p of s.seen) {
    closed(p, ["account", "revision"]);
    need(typeof p.account === "string" && isNat(p.revision), "seen");
  }
  return { ...s, shape };
}
/** Every account seen is held, once, in rising order; and, unless `anyRevision`, is current. */
export const seenHolds = (world, seen, anyRevision = false) =>
  seen.every((p, i) => own(world, p.account) && (anyRevision || own(world, p.account).revision === p.revision) &&
    (i === 0 || byCodePoint(seen[i - 1].account, p.account) < 0));
/** Only the accounts the statement has seen may help its signers. */
export const visible = (world, seen) =>
  Object.fromEntries(Object.entries(world).filter(([id]) => seen.some((p) => p.account === id)));
