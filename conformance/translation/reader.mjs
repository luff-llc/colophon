// Reads records of one kind as records of another, by the translations README.md describes.
// Answers are the ones in its last table. What cannot be done is thrown as a `Refused`.

export class Refused extends Error {
  /** `code` is the answer: malformed, later, field, type, value, required or refused. Two more are
   *  for the caller's own mistakes: kind (one is not at hand) and row (they do not follow on). */
  constructor(code, why) {
    super(`${code}: ${why}`);
    this.code = code;
  }
}
const need = (ok, why, code = "refused") => {
  if (!ok) throw new Refused(code, why);
};

// ---- JSON -------------------------------------------------------------------------------------

/** Objects and lists inside one another. Deeper is not read, so that nothing runs out of stack. */
const DEEPEST = 64;
const utf8 = new TextEncoder();
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string" && v.isWellFormed();
/** Fields are named by people, so `constructor` and `__proto__` are looked up like any other. */
const get = (object, name) => (Object.hasOwn(object, name) ? object[name] : undefined);

function isJson(v, left = DEEPEST) {
  if (v === null || typeof v === "boolean") return true;
  if (typeof v === "number") return Number.isFinite(v);
  if (typeof v !== "object") return isText(v);
  if (left === 0) return false;
  return Array.isArray(v) ? Array.from(v).every((x) => isJson(x, left - 1))
    : Object.entries(v).every(([name, x]) => isText(name) && isJson(x, left - 1));
}

/** `sort()` alone goes by UTF-16 units, which puts U+1F600 before U+FF01. */
function byBytes(a, b) {
  const [x, y] = [utf8.encode(a), utf8.encode(b)];
  const at = x.findIndex((byte, i) => byte !== y[i]);
  return at < 0 ? x.length - y.length : x[at] - (y[at] ?? -1);
}
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (!isObject(v)) return JSON.stringify(v);
  return `{${Object.keys(v).sort(byBytes).map((name) => `${JSON.stringify(name)}:${canonical(v[name])}`).join(",")}}`;
}
const same = (a, b) => canonical(a) === canonical(b);
const size = (text) => utf8.encode(text).length;

// ---- kinds ------------------------------------------------------------------------------------

const isNamespace = (v) => typeof v === "string" && /^(?=.{1,128}$)[a-z0-9][a-z0-9_]*(\.[a-z0-9][a-z0-9_]*)*$/.test(v);
const isKindName = (v) => typeof v === "string" && /^(?=.{1,128}$)[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9][A-Za-z0-9_-]*)*$/.test(v);
const isId = (v) => isText(v) && v !== "" && size(v) <= 256 && !/\p{Cc}/u.test(v);
const LARGEST = 262144;

function isBytes(v, max = LARGEST) {
  return typeof v === "string" && v.length <= Math.ceil(max / 3) * 4 &&
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?$/.test(v) &&
    (v.length / 4) * 3 - (v.match(/=*$/)[0].length) <= max;
}
function isTimestamp(v) {
  const parts = typeof v === "string" && /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d{3})?Z$/.exec(v);
  if (!parts) return false;
  const [year, month, day, hour, minute, second] = parts.slice(1).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return year >= 1 && day >= 1 && day <= days && hour <= 23 && minute <= 59 && second <= 59;
}
const isRef = (v) => isObject(v) &&
  Object.keys(v).every((name) => ["namespace", "kind", "id", "anchor"].includes(name)) &&
  isNamespace(get(v, "namespace")) && isKindName(get(v, "kind")) && isId(get(v, "id")) &&
  (!Object.hasOwn(v, "anchor") || (isObject(v.anchor) && size(canonical(v.anchor)) <= 1024));

const TYPES = {
  string: (v, max = Infinity) => typeof v === "string" && size(v) <= max,
  integer: Number.isSafeInteger,
  boolean: (v) => typeof v === "boolean",
  bytes: isBytes,
  timestamp: isTimestamp,
  id: isId,
  ref: isRef,
  list: (v, max = Infinity, of) => Array.isArray(v) && v.length <= max && v.every((item) => accepts({ type: of }, item)),
  json: (v, max = Infinity) => isObject(v) && size(canonical(v)) <= max,
};
export const accepts = (field, v) => Object.hasOwn(TYPES, field.type) && TYPES[field.type](v, field.max, field.of);

/** Whether a kind takes `value` as what one write holds or, if `whole`, as a whole record. A write may take a field away with `null`. */
export function fits(kind, id, value, whole = kind.merge !== "fields") {
  const names = Object.keys(value);
  const append = kind.merge === "append";
  return names.every((name) => Object.hasOwn(kind.fields, name) &&
    (accepts(kind.fields[name], value[name]) || (!whole && value[name] === null && !kind.required.includes(name)))) &&
    (kind.merge !== "fields" || names.length > 0) && (append || isId(id)) &&
    (!whole || kind.required.every((name) => Object.hasOwn(value, name))) &&
    size(canonical(append ? value : { ...value, id })) <= kind.maxBytes;
}

// ---- the document -----------------------------------------------------------------------------

const malformed = (ok, why) => need(ok, why, "malformed");
function closed(v, required, optional = []) {
  malformed(isObject(v), "expected an object");
  for (const name of required) malformed(Object.hasOwn(v, name), `${name} is missing`);
  for (const name of Object.keys(v)) malformed(required.includes(name) || optional.includes(name), `unknown field ${name}`);
}
/** Whether every number is a whole one that is held exactly. `-0` is a fraction to other readers. */
const isWhole = (v) => (typeof v === "number" ? Number.isSafeInteger(v) && !Object.is(v, -0)
  : v === null || typeof v !== "object" || Object.values(v).every(isWhole));
const isCount = (v, least, most) => Number.isSafeInteger(v) && v >= least && v <= most;
const isList = (v, most) => Array.isArray(v) && isCount(v.length, 1, most);

function readEnd(end) {
  closed(end, ["namespace", "kind"]);
  malformed(isNamespace(end.namespace) && !end.namespace.startsWith("colophon."), "a namespace");
  malformed(isKindName(end.kind) && !end.kind.startsWith("colophon."), "a kind");
  return `${end.namespace}/${end.kind}`;
}

function readRule(rule) {
  malformed(isObject(rule), "a rule is an object");
  if (Object.hasOwn(rule, "value")) return closed(rule, ["value"]);
  if (Object.hasOwn(rule, "record")) {
    closed(rule, ["record"]);
    return malformed(rule.record === true, "record is true");
  }
  const how = ["values", "times", "per", "list", "ref"].filter((name) => Object.hasOwn(rule, name));
  malformed(how.length <= 1, "one of values, times, per, list and ref");
  closed(rule, ["from"], ["absent", ...how, ...(how[0] === "values" ? ["else"] : [])]);
  malformed(typeof rule.from === "string", "from names a field");
  if (how[0] === "values") {
    malformed(isList(rule.values, 256) && rule.values.every((pair) => Array.isArray(pair) && pair.length === 2), "1 to 256 pairs");
    malformed(new Set(rule.values.map(([theirs]) => canonical(theirs))).size === rule.values.length, "a value listed twice");
  }
  for (const name of ["times", "per"]) {
    malformed(how[0] !== name || isCount(rule[name], 2, 1e9), `${name} is from 2 to 1,000,000,000`);
  }
  malformed(how[0] !== "list" || ["one", "first"].includes(rule.list), "list is one or first");
  if (how[0] === "ref") readEnd(rule.ref);
}

/** `JSON.parse` keeps the last of two members with one name and says nothing. */
function namesOnce(text) {
  const open = [];
  for (const [token, name] of text.matchAll(/("(?:[^"\\]|\\.)*")\s*:|"(?:[^"\\]|\\.)*"|[{}[\]]/g)) {
    if (name !== undefined) {
      const read = JSON.parse(name);
      malformed(!open.at(-1)?.has(read), `${name} is given twice`);
      open.at(-1)?.add(read);
    } else if (token === "{" || token === "[") {
      malformed(open.push(new Set()) <= DEEPEST, `it nests over ${DEEPEST} deep`);
    } else if (token === "}" || token === "]") open.pop();
  }
}

/** A document from its text. Once parsed, `1.0` cannot be told from `1`, nor a name given twice from one
 *  given once, so where the text is at hand read it with this. Needs `source` in a reviver (Node 21, Chrome 114, Firefox 135, Safari 18.4). */
export function parseTranslation(text) {
  try {
    JSON.parse(text); // Only text that is JSON is walked: in any other, an open string is searched again and again.
    namesOnce(text);
    return JSON.parse(text, (name, v, { source }) => {
      malformed(isText(name) && (typeof v !== "string" || isText(v)), "a text that is not Unicode");
      malformed(typeof v !== "number" || Number.isFinite(v), `${source} is too large`);
      // Only a newer reader may know what to do with a fraction, so it is left for `readTranslation`.
      return typeof v === "number" && !/^-?[0-9]+$/.test(source) ? NaN : v;
    });
  } catch (error) {
    if (error instanceof Refused) throw error;
    throw new Refused("malformed", error.message);
  }
}

/** The document, if it is a translation this reader knows. Otherwise `malformed` or `later`. */
export function readTranslation(document) {
  malformed(isObject(document), "a translation is an object");
  const [format, engine, name] = ["format", "engine", "name"].map((field) => get(document, field));
  const isOf = (v, pattern) => typeof v === "string" && pattern.test(v);
  if (format !== "colophon/translation/1") {
    malformed(isOf(format, /^colophon\/translation\/[1-9][0-9]{0,8}$/), "format");
    need(false, format, "later");
  }
  malformed(isOf(name, /^[a-z0-9][a-z0-9.-]{0,63}$/), "name");
  malformed(readEnd(get(document, "from")) !== readEnd(get(document, "to")), "from and to are the same");
  if (engine !== "fields/1") {
    malformed(isOf(engine, /^[a-z]{1,32}\/[1-9][0-9]{0,8}$/), "engine");
    need(false, engine, "later");
  }
  closed(document, ["format", "engine", "name", "from", "to", "fields"], ["about", "only", "back", "remove"]);
  malformed(isJson(document) && size(canonical(document)) <= 65536, "not JSON, or over 65,536 bytes");
  malformed(isWhole(document), "a number that is not a whole one, or past 2^53 - 1");
  const { about = "", only = {}, fields, back = {}, remove = {} } = document;
  malformed(typeof about === "string" && size(about) <= 400, "about");
  malformed(isObject(only) && Object.values(only).every((values) => isList(values, 64)), "only");
  malformed(isObject(fields) && isCount(Object.keys(fields).length, 1, 64), "1 to 64 fields");
  Object.values(fields).forEach(readRule);
  malformed(back === false || isObject(back), "back");
  malformed(isObject(remove) && (document.remove === undefined || Object.keys(remove).length > 0), "remove");
  malformed(back !== false || document.remove === undefined, "nothing is removed through what is only for reading");
  return document;
}

// ---- installing -------------------------------------------------------------------------------

const isSingle = (type) => type !== "list" && type !== "json";
const isListed = (type) => ["string", "integer", "boolean", "id", "timestamp"].includes(type);
const carries = (type, to) => type === to || (to === "string" && (type === "id" || type === "timestamp"));

function isCarried(rule, fields, to) {
  if (rule.record) return to.type === "ref";
  if (rule.from === undefined) return true;
  const from = fields[rule.from];
  if (rule.values) return isListed(from.type) && isSingle(to.type);
  if (rule.times || rule.per) return from.type === "integer" && to.type === "integer";
  if (rule.ref) return from.type === "id" && to.type === "ref";
  if (rule.list === "one") return isSingle(from.type) && to.type === "list" && carries(from.type, to.of);
  if (rule.list === "first") return from.type === "list" && isSingle(to.type) && carries(from.of, to.type);
  return from.type === "list" ? to.type === "list" && carries(from.of, to.of) : carries(from.type, to.type);
}
const isReadOnly = (rule, from) =>
  rule.from === undefined || rule.list === "first" || rule.from === from.rules?.basis;
/** With `"back": false` nothing is ever written through it. */
const isOnlyRead = (document) => document.back === false;

/** What whoever approves the translation is told, or the first reason it cannot be installed. */
export function install(document, fromKind, toKind) {
  const { fields, only = {}, back = {}, remove = {} } = readTranslation(document);
  need(isObject(fromKind) && isObject(toKind), "a kind is not known", "kind");
  need([fromKind, toKind].every((kind) => (kind.language ?? 1) === 1), "a kind in a later language", "later");
  need([fromKind, toKind].every((kind) => isObject(kind.fields) && Array.isArray(kind.required)), "not a kind document", "kind");
  const [from, to] = [fromKind.fields, toKind.fields];
  const rules = Object.entries(fields);

  for (const [name, rule] of rules) {
    need(Object.hasOwn(to, name), name, "field");
    need(rule.from === undefined || Object.hasOwn(from, rule.from), rule.from, "field");
  }
  for (const name of [only, back, remove].flatMap(Object.keys)) need(Object.hasOwn(from, name), name, "field");

  for (const name of [back, remove].flatMap(Object.keys)) need(name !== fromKind.rules?.basis, name, "field");

  for (const [name, rule] of rules) need(isCarried(rule, from, to[name]), name, "type");
  for (const name of Object.keys(only)) need(isListed(from[name].type), name, "type");

  for (const [name, rule] of rules) {
    need(["value", "absent"].every((key) => !Object.hasOwn(rule, key) || accepts(to[name], rule[key])), name, "value");
    // `null` on our side is a field that is not there.
    const isOurs = (v) => v === null || accepts(to[name], v);
    for (const [theirs, our] of rule.values ?? []) {
      need(accepts(from[rule.from], theirs), name, "value");
      need(isOurs(our), name, "value");
    }
    need(isOurs(rule.else ?? null), name, "value");
  }
  for (const [name, values] of Object.entries(only)) need(values.every((v) => v === null || accepts(from[name], v)), name, "value");
  for (const [name, v] of [back, remove].flatMap(Object.entries)) need(accepts(from[name], v), name, "value");
  need(document.remove === undefined || Object.entries(remove).some(([name, v]) => Object.hasOwn(only, name) && !only[name].some((x) => same(x, v))),
    "what remove writes would still be shown", "value");

  for (const name of toKind.required) {
    const rule = get(fields, name);
    need(rule && rule.else !== null && !rule.values?.some(([, our]) => our === null) && (rule.from === undefined || Object.hasOwn(rule, "absent") ||
      ((fromKind.required.includes(rule.from) || (Object.hasOwn(only, rule.from) && !only[rule.from].includes(null))) && rule.list !== "first")), name, "required");
  }
  const taken = rules.map(([, rule]) => rule.from);
  return {
    notGiven: Object.keys(to).filter((name) => !Object.hasOwn(fields, name)).sort(),
    notCarried: Object.keys(from).filter((name) => !taken.includes(name)).sort(),
    readOnly: rules.filter(([, rule]) => isOnlyRead(document) || isReadOnly(rule, fromKind)).map(([name]) => name).sort(),
  };
}

/** Checked once, since a row is used for every record of a list. Neither may be changed after. */
const installed = new WeakMap();
function openStep(document, kinds) {
  if (!installed.has(document)) readTranslation(document);
  const [from, to] = [document.from, document.to].map((end) => get(kinds, `${end.namespace}/${end.kind}`));
  const known = installed.get(document);
  if (known && known.from === from && known.to === to) return known;
  install(document, from, to);
  const step = { document, from, to };
  installed.set(document, step);
  return step;
}

/** Each translation of a row with its two kinds. `kinds` has the kind documents by `namespace/kind`. */
function open(row, kinds) {
  need(Array.isArray(row) && row.length > 0 && isObject(kinds), "a row of translations and their kinds", "row");
  const steps = row.map((document) => openStep(document, kinds));
  need(row.every(({ from }, i) => i === 0 || same(row[i - 1].to, from)), "each goes on from where the last one ends", "row");
  need(row.length <= 4 && new Set([row[0].from, ...row.map(({ to }) => to)].map(canonical)).size === row.length + 1,
    "at most four, and never back to a kind", "row");
  return steps;
}

// ---- reading ----------------------------------------------------------------------------------

/** What a rule gives: a list of one value, of none if there is none, or null if it does not fit. */
function apply(rule, value, original) {
  if (rule.record) return [original];
  if (rule.from === undefined) return [rule.value];
  let v = get(value, rule.from);
  if (rule.list === "first" && v !== undefined) {
    if (!Array.isArray(v)) return null;
    v = v[0];
  }
  if (v === undefined) return Object.hasOwn(rule, "absent") ? [rule.absent] : [];
  if (rule.list === "one") return [[v]];
  if (rule.ref) return [{ ...rule.ref, id: v }];
  if (rule.times) return Number.isSafeInteger(v) && Number.isSafeInteger(v * rule.times) ? [v * rule.times] : null;
  if (rule.per) return Number.isSafeInteger(v) ? [(v - (v % rule.per)) / rule.per - (v % rule.per < 0 ? 1 : 0)] : null;
  if (!rule.values) return [v];
  const pair = rule.values.find(([theirs]) => same(theirs, v));
  if (!pair && !Object.hasOwn(rule, "else")) return null;
  const our = pair ? pair[1] : rule.else;
  return our === null ? [] : [our];
}

/** One translation. `original` is the `ref` to the record as it is kept. Of the fields in `unknown`
 *  the step before could only say that something is there. */
function translate({ document, to }, value, original, unknown = []) {
  if (Object.keys(document.only ?? {}).some((name) => unknown.includes(name))) return "misfit";
  for (const [name, values] of Object.entries(document.only ?? {})) {
    const v = get(value, name) ?? null; // where a field is not there, `null` names it
    if (!values.some((x) => same(x, v))) return "skips";
  }
  const read = [], leftOut = [];
  for (const [name, rule] of Object.entries(document.fields)) {
    const given = unknown.includes(rule.from) ? null : apply(rule, value, original);
    if (given?.length === 0) continue;
    if (given && accepts(to.fields[name], given[0])) read.push([name, given[0]]);
    else if (to.required.includes(name)) return "misfit";
    else leftOut.push(name);
  }
  const answer = Object.fromEntries(read);
  return read.length > 0 && fits(to, original.id, answer, true) ? { value: answer, leftOut: leftOut.sort() } : "misfit";
}

/** The record as each kind on the way has it, the original first. Or `skips` or `misfit`. */
function views(steps, value, original) {
  if (!isJson(value) || !isObject(value)) return "misfit";
  const all = [{ value: over(value, {}), leftOut: [] }];
  for (const step of steps) {
    const answer = translate(step, all.at(-1).value, original, all.at(-1).leftOut);
    if (typeof answer === "string") return answer;
    all.push(answer);
  }
  return all;
}
const refTo = ([{ document }], id) => ({ ...document.from, id });

/** `record` has an `id` and a `value`. Gives `{ value }`, with `leftOut` where something
 *  is there that does not fit, `"skips"` or `"misfit"`. */
export function read(row, kinds, record) {
  const steps = open(row, kinds);
  const seen = isObject(record) ? views(steps, record.value, refTo(steps, record.id)) : "misfit";
  if (typeof seen === "string") return seen;
  const { value, leftOut } = seen.at(-1);
  return leftOut.length > 0 ? { value, leftOut } : { value };
}

// ---- writing ----------------------------------------------------------------------------------

/** The fields of `from` that give what is asked of `to`. */
function undo({ document, from }, asked, original) {
  const undone = new Map();
  for (const [name, v] of Object.entries(asked)) {
    const rule = get(document.fields, name);
    need(rule, `${name} has no rule`);
    if (rule.from === undefined) {
      need(!rule.record || original, "the record has no ref yet");
      need(same(v, rule.record ? original : rule.value), `${name} is always the same`);
      continue;
    }
    need(!isReadOnly(rule, from), `${name} is only read`);
    let theirs = v;
    if (v === null) {
      // Gone here is gone there, or where it has to be there, the value that stands for that.
      const none = from.required.includes(rule.from) && rule.values?.find(([, ours]) => ours === null);
      if (none) theirs = none[0];
    } else if (rule.values) {
      const pair = rule.values.find(([, ours]) => same(ours, v));
      need(pair, `${name} has no such value`);
      theirs = pair[0];
    } else if (rule.times) {
      need(Number.isSafeInteger(v) && v % rule.times === 0, `${name} is not a multiple of ${rule.times}`);
      theirs = v / rule.times;
    } else if (rule.per) {
      need(Number.isSafeInteger(v * rule.per), `${name} is too large`);
      theirs = v * rule.per;
    } else if (rule.list === "one") {
      need(Array.isArray(v) && v.length === 1, `${name} holds one item`);
      theirs = v[0];
    } else if (rule.ref) {
      need(same(v, { ...rule.ref, id: v.id }), `${name} refers to a ${rule.ref.kind} and to nothing in it`);
      theirs = v.id;
    }
    need(!undone.has(rule.from) || same(undone.get(rule.from), theirs), `${rule.from} would hold two values`);
    undone.set(rule.from, theirs);
  }
  return Object.fromEntries(undone);
}
const holds = (value, name, v) => Object.hasOwn(value, name) && same(value[name], v);
/** In a change, `null` asks for the field to be gone. */
const readsAs = ({ value, leftOut }, name, v) =>
  (v === null ? !Object.hasOwn(value, name) && !leftOut.includes(name) : holds(value, name, v));
const takes = (kind, name, v) => (v === null ? !kind.required.includes(name) : accepts(kind.fields[name], v));
const over = (value, change) => Object.fromEntries(Object.entries({ ...value, ...change }).filter(([, v]) => v !== null));
/** A view with a change made. What was left out and is now written is known. */
const changedTo = ({ value, leftOut }, change) => ({ value: over(value, change), leftOut: leftOut.filter((name) => !Object.hasOwn(change, name)) });

/** What `write` and `remove` begin with: the original, and how each kind on the way sees it. */
function toChange(row, steps, record) {
  need(!row.some(isOnlyRead), "it is only for reading");
  need(steps[0].from.merge !== "append", "it cannot be changed");
  need(isObject(record), "a record");
  const original = refTo(steps, record.id);
  const seen = views(steps, record.value, original);
  need(typeof seen !== "string", "the record cannot be read this way");
  return { original, seen };
}

/**
 * What to write to the original so that it reads with `change` made. `record` has an `id`, a
 * `value` and, where its kind has a `basis`, the `operation` that last wrote it.
 */
export function write(row, kinds, record, change) {
  const steps = open(row, kinds);
  const { original, seen } = toChange(row, steps, record);
  need(isJson(change) && isObject(change), "a change");
  const { fields } = steps.at(-1).to;
  for (const [name, v] of Object.entries(change)) {
    need(Object.hasOwn(fields, name) && (v === null || accepts(fields[name], v)), `${name} does not hold that`);
  }
  return passBack(steps[0].from, steps, seen, original, record, change);
}

/**
 * What to `write` to the original so that it is not shown any more: what the last translation says. And
 * `undo`, what to write to it to take that back, still without a `basis`.
 */
export function remove(row, kinds, record) {
  const steps = open(row, kinds);
  const { original, seen } = toChange(row, steps, record);
  const { from, document } = steps.at(-1);
  need(document.remove, "it does not say how a record is removed");
  const asked = Object.fromEntries(Object.entries(document.remove).filter(([name, v]) => !readsAs(seen.at(-2), name, v)));
  for (const [name, v] of Object.entries(asked)) need(takes(from, name, v), `${name} does not hold that`);
  const kind = steps[0].from;
  const { write: written } = passBack(kind, steps.slice(0, -1), seen, original, record, asked);
  const names = Object.keys(written).filter((name) => name !== kind.rules?.basis);
  const undo = kind.merge === "fields"
    ? Object.fromEntries(names.map((name) => [name, get(record.value, name) ?? null]))
    : names.length > 0 ? over(record.value, {}) : {};
  return { write: written, undo };
}

/** The write to the original, of `kind`, that the last of `steps` reads as `change` made and nothing else. */
function passBack(kind, steps, seen, original, record, change) {
  // Each step reads back exactly, so the whole row does.
  let changed = change;
  for (let i = steps.length - 1; i >= 0; i -= 1) {
    const asked = Object.fromEntries(Object.entries(changed).filter(([name, v]) => !readsAs(seen[i + 1], name, v)));
    changed = undo(steps[i], asked, original);
    for (const [name, v] of Object.entries(changed)) need(takes(steps[i].from, name, v), `${name} does not hold that`);
    const after = changedTo(seen[i], changed);
    const answer = translate(steps[i], after.value, original, after.leftOut);
    need(same(answer, changedTo(seen[i + 1], asked)), "it would not read as asked, or more would change");
  }
  if (Object.keys(changed).length === 0) return { write: {} };

  const { basisFree = [] } = kind.rules ?? {};
  const basis = Object.keys(changed).every((name) => basisFree.includes(name)) ? undefined : kind.rules?.basis;
  const left = kind.merge === "replace" ? over(record.value, changed) : changed;
  need(Object.keys(left).length > 0, "nothing of the record would be left");
  const written = { ...left, ...(basis === undefined ? {} : { [basis]: record.operation }) };
  need(fits(kind, record.id, written), "the original kind does not accept it");
  return { write: written };
}

/** An appended record is named by its operation, which is not made yet. Its id will be this long. */
const NOT_YET = "0".repeat(32);

/** A new record of the first kind that reads as `value`. `id` is undefined where it is appended. */
export function make(row, kinds, id, value) {
  const steps = open(row, kinds);
  const append = steps[0].from.merge === "append";
  need(!row.some(isOnlyRead), "it is only for reading");
  need(append === (id === undefined), "an id, unless the record is appended");
  need(isJson(value) && isObject(value), "a value");
  const original = refTo(steps, append ? NOT_YET : id);
  const shows = (some, asked) => {
    const seen = views(some, made, original);
    need(typeof seen !== "string", "it would not read this way");
    for (const [name, v] of Object.entries(asked)) need(holds(seen.at(-1).value, name, v), `${name} would not read as asked`);
  };

  let made = value;
  for (const step of steps.toReversed()) {
    const asked = made;
    made = { ...step.document.back, ...undo(step, asked, append ? null : original) };
    need(fits(step.from, original.id, made, true), "the original kind does not accept it");
    shows([step], asked);
  }
  shows(steps, value);
  return { write: made };
}

// ---- built-in parts ---------------------------------------------------------------------------

const find = (v, path) => path.split(".").reduce((at, name) => (isObject(at) ? get(at, name) : undefined), v);

/** The rows in one answer of a part's query. `part` is one of `parts.json`. */
export function rowsOf(part, answer) {
  const rows = find(answer, part.rows);
  return Array.isArray(rows) ? rows : [];
}

/** A row of a part's query as a record, or `"misfit"`. */
export function recordOf(part, row) {
  const held = (name) => find(row, get(part.at ?? {}, name) ?? name) ?? undefined;
  const value = {};
  for (const [name, field] of Object.entries(part.kind.fields)) {
    const v = held(name);
    if (v !== undefined) value[name] = field.type === "integer" && typeof v === "number" ? Math.floor(v) : v;
  }
  const id = held("id");
  return isId(id) && fits(part.kind, id, value, true) ? { id, value } : "misfit";
}

// ---- in a row ---------------------------------------------------------------------------------

function isTranslation(document) {
  try {
    return Boolean(readTranslation(document));
  } catch (error) {
    if (error instanceof Refused) return false;
    throw error;
  }
}

/** The names of the translations to use between two kinds (`namespace/kind`), or `none` or `ambiguous`. */
export function way(translations, from, to) {
  need(Array.isArray(translations), "a list of translations", "row");
  const known = translations.filter(isTranslation);
  const seen = new Set([from]);
  let ends = new Map([[from, []]]);
  for (let length = 1; length <= 4; length += 1) {
    const next = new Map();
    for (const document of known) {
      const names = ends.get(readEnd(document.from));
      const end = readEnd(document.to);
      if (names === undefined || seen.has(end)) continue;
      next.set(end, names === "ambiguous" || next.has(end) ? "ambiguous" : [...names, document.name]);
    }
    if (next.has(to)) return next.get(to);
    for (const end of next.keys()) seen.add(end);
    ends = next;
  }
  return "none";
}
