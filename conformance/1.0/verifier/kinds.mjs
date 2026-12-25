// The kind documents a namespace is declared with: what a record of each kind may hold.
import { canonical, closed, need } from "./law.mjs";
import { isNamespace } from "./epochs.mjs";
import { accepts, fits } from "../../translation/reader.mjs";

/** What this reader knows of kind documents. A later `language` may hold anything else. */
export const KIND = {
  language: 1, required: ["name", "version", "merge", "fields", "required", "maxBytes"], optional: ["language", "rules"],
  rules: ["transitions", "requiredWhen", "writers", "basis", "basisFree", "once"],
  merge: ["replace", "fields", "append"], types: ["string", "integer", "boolean", "bytes", "timestamp", "id", "ref", "list", "json"],
  most: 64, largest: 16384, largestPayload: 262144,
};
const SCALARS = KIND.types.slice(0, 7);
const count = (n) => Number.isSafeInteger(n) && n >= 1;

function readField(name, field) {
  need(/^[A-Za-z0-9_]{1,64}$/.test(name) && name !== "id", "a field's name");
  need(field !== null && typeof field === "object" && !Array.isArray(field), "a field");
  closed(field, ["type", ...(field.type === "list" ? ["of"] : [])], ["max"]);
  need(KIND.types.includes(field.type), "a field's type");
  need(field.type !== "list" || SCALARS.includes(field.of), "a list's type");
  need(field.max === undefined || (count(field.max) && field.max <= KIND.largestPayload &&
    ["string", "bytes", "list", "json"].includes(field.type)), "a field's bound");
}

/** Whether the document can be read. One in a later language can't, which is no fault of the entry. */
function readKind(document) {
  need(document !== null && typeof document === "object" && !Array.isArray(document), "a kind document");
  need(Buffer.byteLength(canonical(document)) <= KIND.largest, "a kind document's size");
  need(count(document.version), "versions start at 1");
  need(typeof document.name === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(document.name) &&
    !document.name.startsWith("colophon."), "a kind's name");
  need(document.language === undefined || (count(document.language) && document.language > 1), "the first language is not written");
  if ((document.language ?? 1) > KIND.language) return false;
  closed(document, KIND.required, KIND.optional.filter((name) => name !== "rules" || document.version > 1));
  need(KIND.merge.includes(document.merge), "a merge rule");
  const fields = document.fields;
  need(fields !== null && typeof fields === "object" && !Array.isArray(fields), "fields");
  const names = Object.keys(fields);
  need(names.length >= 1 && names.length <= KIND.most, "how many fields");
  names.forEach((name) => readField(name, fields[name]));
  need(Array.isArray(document.required) && document.required.every((name, i) =>
    Object.hasOwn(fields, name) && (i === 0 || document.required[i - 1] < name)), "required");
  need(count(document.maxBytes) && document.maxBytes <= KIND.largestPayload, "maxBytes");
  if (Object.hasOwn(document, "rules")) readRules(document);
  return true;
}

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string";
/** Whether a text stands for a value of the field: a number and a yes or no are written as in JSON. */
function standsFor(field, text) {
  if (!["integer", "boolean"].includes(field.type)) return field.type !== "list" && field.type !== "json" && accepts(field, text);
  return /^(true|false|0|-?[1-9][0-9]*)$/.test(text) && accepts(field, JSON.parse(text));
}
const isValue = (v, text) => v !== undefined && typeof v !== "object" && String(v) === text;
const same = (a, b) => b !== undefined && canonical(a) === canonical(b);

function readRules({ rules, fields, merge, required }) {
  closed(rules, [], KIND.rules);
  const { transitions = {}, requiredWhen = {}, writers = {} } = rules;
  need([transitions, requiredWhen, writers, ...Object.values(transitions)].every(isObject), "rules");
  const each = (v, holds) => need(Array.isArray(v) && new Set(v).size === v.length && v.every((x) => isText(x) && holds(x)), "a rule's list");
  for (const [name, steps] of Object.entries(transitions)) {
    need(Object.hasOwn(fields, name) && !["list", "json"].includes(fields[name].type), "a field with transitions");
    for (const [from, next] of Object.entries(steps)) {
      need(from === "" || standsFor(fields[name], from), "a transition's start");
      each(next, (to) => to !== "" && standsFor(fields[name], to));
    }
  }
  for (const [test, names] of Object.entries(requiredWhen)) {
    const [name, value] = [test.slice(0, test.indexOf("=")), test.slice(test.indexOf("=") + 1)];
    need(test.includes("=") && Object.hasOwn(fields, name) && standsFor(fields[name], value), "a condition");
    each(names, (n) => Object.hasOwn(fields, n));
  }
  for (const [name, who] of Object.entries(writers)) {
    need(Object.hasOwn(fields, name), "a field with writers");
    each(who, (w) => ["any", "controllers", "maker"].includes(w) || /^[0-9a-f]{32}$/.test(w));
  }
  if (Object.hasOwn(rules, "basis")) {
    need(isText(rules.basis) && Object.hasOwn(fields, rules.basis) && fields[rules.basis].type === "id", "a basis");
    need(merge === "fields" && !required.includes(rules.basis), "a basis nobody could name");
  }
  if (Object.hasOwn(rules, "basisFree")) {
    need(Object.hasOwn(rules, "basis"), "nothing to be free of");
    each(rules.basisFree, (n) => Object.hasOwn(fields, n) && n !== rules.basis);
  }
  if (Object.hasOwn(rules, "once")) {
    need(merge !== "append", "appended records are not written again");
    each(rules.once, (n) => Object.hasOwn(fields, n) && n !== rules.basis);
  }
}

/** The rule a write breaks, given the record as it is and the operation that last wrote it. */
function broken(kind, { author, accepter, controller, payload }, record) {
  const { transitions = {}, requiredWhen = {}, writers = {}, basis, basisFree, once = [] } = kind.rules ?? {};
  const own = (o, name) => (Object.hasOwn(o, name) ? o[name] : undefined);
  const before = (name) => own(record?.value ?? {}, name);
  // `null` takes a field away.
  const after = (name) => (kind.merge === "fields" && !Object.hasOwn(payload, name) ? before(name) : own(payload, name) ?? undefined);
  const free = basisFree !== undefined && !Object.hasOwn(payload, basis) &&
    Object.keys(payload).every((name) => name === "id" || basisFree.includes(name));
  if (basis !== undefined && !free && own(payload, basis) !== record?.operation) return "basis";
  for (const [name, who] of Object.entries(writers)) {
    const writes = Object.hasOwn(payload, name) || (kind.merge === "replace" && before(name) !== undefined);
    // Whoever accepted a proposal stands behind it as its author does.
    const by = accepter === undefined ? [author] : [author, accepter];
    if (writes && !who.some((w) => w === "any" || by.includes(w) || (w === "controllers" && controller) ||
      (w === "maker" && (record === undefined || by.includes(record.maker))))) return "writers";
  }
  for (const name of once) {
    if (before(name) !== undefined && !same(before(name), after(name))) return "once";
  }
  for (const [name, steps] of Object.entries(transitions)) {
    const [from, to] = [before(name), after(name)];
    if (from === to) continue;
    const next = from === undefined || from === "" ? own(steps, "") : own(steps, String(from));
    if (!next?.some((text) => isValue(to, text))) return "transitions";
  }
  for (const [test, names] of Object.entries(requiredWhen)) {
    const at = test.indexOf("=");
    if (isValue(after(test.slice(0, at)), test.slice(at + 1)) && names.some((n) => after(n) === undefined)) return "requiredWhen";
  }
  return undefined;
}

/** The records that operations of one kind leave, given in the order they fold, and why others were refused. */
export function fold(kind, operations) {
  const records = new Map();
  const refused = {};
  for (const op of operations) {
    const append = kind.merge === "append";
    const { id, ...value } = op.payload;
    const record = append ? undefined : records.get(id);
    const why = fits(kind, id, append ? op.payload : value) ? broken(kind, op, record) : "payload";
    if (why) refused[op.id] = why;
    else if (append) records.set(op.id, { id: op.id, operation: op.id, value });
    else records.set(id, { id, operation: op.id, maker: record?.maker ?? op.author, value: { ...(kind.merge === "fields" ? record?.value : {}), ...value } });
    if (!why && !append) for (const [name, v] of Object.entries(value)) if (v === null) delete records.get(id).value[name];
  }
  const whole = [...records.values()].filter((r) => kind.required.every((name) => Object.hasOwn(r.value, name)));
  const shown = whole.map(({ id, operation, value }) => ({ id, operation, value }));
  return { records: shown.sort((a, b) => (a.id < b.id ? -1 : 1)), refused };
}

/** Whether one kind document can be read: `ok`, `newerFormat` or `malformed`. */
export function kindAnswer(document) {
  try {
    return readKind(document) ? "ok" : "newerFormat";
  } catch (error) {
    if (error.code === undefined) throw error;
    return error.code;
  }
}

/** Read a namespace's declaration. Gives whether every kind in it can be read. */
export function readDeclaration(value) {
  closed(value, ["namespace", "kinds"]);
  need(isNamespace(value.namespace) && !value.namespace.startsWith("colophon."), "namespace");
  need(Array.isArray(value.kinds) && value.kinds.length <= KIND.most, "kinds");
  const read = value.kinds.map(readKind);
  need(value.kinds.every((k, i) => i === 0 || value.kinds[i - 1].name < k.name), "kinds in rising order");
  return { newer: value.kinds.filter((_, i) => !read[i]).map((k) => k.name) };
}
