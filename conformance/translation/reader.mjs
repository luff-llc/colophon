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

const isNamespace = (v) => typeof v === "string" && /^[a-z0-9._]{1,128}$/.test(v);
const isKindName = (v) => typeof v === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(v);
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
  list: (v, max = Infinity, of) => Array.isArray(v) && v.length <= max && v.every((item) => TYPES[of](item)),
  json: (v, max = Infinity) => isObject(v) && size(canonical(v)) <= max,
};
export const accepts = (field, v) => TYPES[field.type](v, field.max, field.of);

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
  const how = ["values", "times", "list"].filter((name) => Object.hasOwn(rule, name));
  malformed(how.length <= 1, "one of values, times and list");
  closed(rule, ["from"], ["absent", ...how, ...(how[0] === "values" ? ["else"] : [])]);
  malformed(typeof rule.from === "string", "from names a field");
  if (how[0] === "values") {
    malformed(isList(rule.values, 256) && rule.values.every((pair) => Array.isArray(pair) && pair.length === 2), "1 to 256 pairs");
    malformed(new Set(rule.values.map(([theirs]) => canonical(theirs))).size === rule.values.length, "a value listed twice");
  }
  malformed(how[0] !== "times" || isCount(rule.times, 2, 1e9), "times is from 2 to 1,000,000,000");
  malformed(how[0] !== "list" || ["one", "first"].includes(rule.list), "list is one or first");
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
  closed(document, ["format", "engine", "name", "from", "to", "fields"], ["about", "only", "back"]);
  malformed(isJson(document) && size(canonical(document)) <= 65536, "not JSON, or over 65,536 bytes");
  const { about = "", only = {}, fields, back = {} } = document;
  malformed(typeof about === "string" && size(about) <= 400, "about");
  malformed(isObject(only) && Object.values(only).every((values) => isList(values, 64)), "only");
  malformed(isObject(fields) && isCount(Object.keys(fields).length, 1, 64), "1 to 64 fields");
  Object.values(fields).forEach(readRule);
  malformed(isObject(back), "back");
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
  if (rule.times) return from.type === "integer" && to.type === "integer";
  if (rule.list === "one") return isSingle(from.type) && to.type === "list" && carries(from.type, to.of);
  if (rule.list === "first") return from.type === "list" && isSingle(to.type) && carries(from.of, to.type);
  return from.type === "list" ? to.type === "list" && carries(from.of, to.of) : carries(from.type, to.type);
}
const isReadOnly = (rule, from) =>
  rule.from === undefined || rule.list === "first" || rule.from === from.rules?.basis;

/** What whoever approves the translation is told, or the first reason it cannot be installed. */
export function install(document, fromKind, toKind) {
  const { fields, only = {}, back = {} } = readTranslation(document);
  need(isObject(fromKind) && isObject(toKind), "a kind is not known", "kind");
  need([fromKind, toKind].every((kind) => (kind.language ?? 1) === 1), "a kind in a later language", "later");
  need([fromKind, toKind].every((kind) => isObject(kind.fields) && Array.isArray(kind.required)), "not a kind document", "kind");
  const [from, to] = [fromKind.fields, toKind.fields];
  const rules = Object.entries(fields);

  for (const [name, rule] of rules) {
    need(Object.hasOwn(to, name), name, "field");
    need(rule.from === undefined || Object.hasOwn(from, rule.from), rule.from, "field");
  }
  for (const name of [...Object.keys(only), ...Object.keys(back)]) need(Object.hasOwn(from, name), name, "field");

  for (const name of Object.keys(back)) need(name !== fromKind.rules?.basis, name, "field");

  for (const [name, rule] of rules) need(isCarried(rule, from, to[name]), name, "type");
  for (const name of Object.keys(only)) need(isListed(from[name].type), name, "type");

  for (const [name, rule] of rules) {
    const ours = ["value", "absent", "else"].filter((key) => Object.hasOwn(rule, key)).map((key) => rule[key]);
    for (const [theirs, our] of rule.values ?? []) {
      need(accepts(from[rule.from], theirs), name, "value");
      ours.push(our);
    }
    need(ours.every((v) => accepts(to[name], v)), name, "value");
  }
  for (const [name, values] of Object.entries(only)) need(values.every((v) => accepts(from[name], v)), name, "value");
  for (const [name, v] of Object.entries(back)) need(accepts(from[name], v), name, "value");

  for (const name of toKind.required) {
    const rule = get(fields, name);
    need(rule && (rule.from === undefined || Object.hasOwn(rule, "absent") ||
      ((fromKind.required.includes(rule.from) || Object.hasOwn(only, rule.from)) && rule.list !== "first")), name, "required");
  }
  const taken = rules.map(([, rule]) => rule.from);
  return {
    notCarried: Object.keys(from).filter((name) => !taken.includes(name)).sort(),
    readOnly: rules.filter(([, rule]) => isReadOnly(rule, fromKind)).map(([name]) => name).sort(),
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
  return steps;
}

// ---- reading ----------------------------------------------------------------------------------

/** What a rule gives: a list of one value, of none if it is left out, or null if it does not fit. */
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
  if (rule.times) return Number.isSafeInteger(v) && Number.isSafeInteger(v * rule.times) ? [v * rule.times] : null;
  if (!rule.values) return [v];
  const pair = rule.values.find(([theirs]) => same(theirs, v));
  if (pair) return [pair[1]];
  return Object.hasOwn(rule, "else") ? [rule.else] : null;
}

/** One translation. `original` is the `ref` to the record as it is kept. */
function translate({ document, to }, value, original) {
  for (const [name, values] of Object.entries(document.only ?? {})) {
    const v = get(value, name);
    if (v === undefined || !values.some((x) => same(x, v))) return "skips";
  }
  const read = [];
  for (const [name, rule] of Object.entries(document.fields)) {
    const given = apply(rule, value, original);
    if (given === null) return "misfit";
    if (given.length > 0) read.push([name, given[0]]);
  }
  const answer = Object.fromEntries(read);
  return read.length > 0 && fits(to, original.id, answer, true) ? { value: answer } : "misfit";
}

/** The record as each kind on the way has it, the original first. Or `skips` or `misfit`. */
function views(steps, value, original) {
  if (!isJson(value) || !isObject(value)) return "misfit";
  const all = [value];
  for (const step of steps) {
    const answer = translate(step, all.at(-1), original);
    if (typeof answer === "string") return answer;
    all.push(answer.value);
  }
  return all;
}
const refTo = ([{ document }], id) => ({ ...document.from, id });

/** `record` has an `id` and a `value`. Gives `{ value }`, `"skips"` or `"misfit"`. */
export function read(row, kinds, record) {
  const steps = open(row, kinds);
  const seen = isObject(record) ? views(steps, record.value, refTo(steps, record.id)) : "misfit";
  return typeof seen === "string" ? seen : { value: seen.at(-1) };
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
      // gone here is gone there
    } else if (rule.values) {
      const pair = rule.values.find(([, ours]) => same(ours, v));
      need(pair, `${name} has no such value`);
      theirs = pair[0];
    } else if (rule.times) {
      need(Number.isSafeInteger(v) && v % rule.times === 0, `${name} is not a multiple of ${rule.times}`);
      theirs = v / rule.times;
    } else if (rule.list === "one") {
      need(Array.isArray(v) && v.length === 1, `${name} holds one item`);
      theirs = v[0];
    }
    need(!undone.has(rule.from) || same(undone.get(rule.from), theirs), `${rule.from} would hold two values`);
    undone.set(rule.from, theirs);
  }
  return Object.fromEntries(undone);
}
const holds = (value, name, v) => Object.hasOwn(value, name) && same(value[name], v);
/** In a change, `null` asks for the field to be gone. */
const readsAs = (value, name, v) => (v === null ? !Object.hasOwn(value, name) : holds(value, name, v));
const takes = (kind, name, v) => (v === null ? !kind.required.includes(name) : accepts(kind.fields[name], v));
const over = (value, change) => Object.fromEntries(Object.entries({ ...value, ...change }).filter(([, v]) => v !== null));

/**
 * What to write to the original so that it reads with `change` made. `record` has an `id`, a
 * `value` and, where its kind has a `basis`, the `operation` that last wrote it.
 */
export function write(row, kinds, record, change) {
  const steps = open(row, kinds);
  const kind = steps[0].from;
  need(kind.merge !== "append", "it cannot be changed");
  need(isObject(record) && isJson(change) && isObject(change), "a record and a change");
  const original = refTo(steps, record.id);
  const seen = views(steps, record.value, original);
  need(typeof seen !== "string", "the record cannot be read this way");
  const { fields } = steps.at(-1).to;
  for (const [name, v] of Object.entries(change)) {
    need(Object.hasOwn(fields, name) && (v === null || accepts(fields[name], v)), `${name} does not hold that`);
  }

  // Each step reads back exactly, so the whole row does.
  let changed = change;
  for (let i = steps.length - 1; i >= 0; i -= 1) {
    const asked = Object.fromEntries(Object.entries(changed).filter(([name, v]) => !readsAs(seen[i + 1], name, v)));
    changed = undo(steps[i], asked, original);
    for (const [name, v] of Object.entries(changed)) need(takes(steps[i].from, name, v), `${name} does not hold that`);
    const answer = translate(steps[i], over(seen[i], changed), original);
    need(same(answer, { value: over(seen[i + 1], asked) }), "it would not read as asked, or more would change");
  }
  if (Object.keys(changed).length === 0) return { write: {} };

  const basis = kind.rules?.basis;
  const written = { ...(kind.merge === "replace" ? over(record.value, changed) : changed),
    ...(basis === undefined ? {} : { [basis]: record.operation }) };
  need(Object.keys(written).length > 0, "nothing of the record would be left");
  need(fits(kind, record.id, written), "the original kind does not accept it");
  return { write: written };
}

/** An appended record is named by its operation, which is not made yet. Its id will be this long. */
const NOT_YET = "0".repeat(32);

/** A new record of the first kind that reads as `value`. `id` is undefined where it is appended. */
export function make(row, kinds, id, value) {
  const steps = open(row, kinds);
  const append = steps[0].from.merge === "append";
  need(append === (id === undefined), "an id, unless the record is appended");
  need(isJson(value) && isObject(value), "a value");
  const original = refTo(steps, append ? NOT_YET : id);
  const shows = (some, asked) => {
    const seen = views(some, made, original);
    need(typeof seen !== "string", "it would not read this way");
    for (const [name, v] of Object.entries(asked)) need(holds(seen.at(-1), name, v), `${name} would not read as asked`);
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
