// The kind documents a namespace is declared with: what a record of each kind may hold.
import { createHash } from "node:crypto";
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

/** Write one operation of a kind into the records of that kind, or say why it is refused. */
function write(kind, op, records) {
  const append = kind.merge === "append";
  const { id, ...value } = op.payload;
  const record = append ? undefined : records.get(id);
  const why = fits(kind, id, append ? op.payload : value) ? broken(kind, op, record) : "payload";
  if (why) return why;
  if (append) records.set(op.id, { id: op.id, operation: op.id, value });
  else {
    const whole = { ...(kind.merge === "fields" ? record?.value : {}), ...value };
    for (const [name, v] of Object.entries(value)) if (v === null) delete whole[name];
    records.set(id, { id, operation: op.id, maker: record?.maker ?? op.author, value: whole });
  }
  return undefined;
}
/** The records that hold all their kind requires, as anyone reads them: by ID, and appended ones as they fold. */
const shown = (kind, records) => [...records.values()]
  .filter((r) => kind.required.every((name) => Object.hasOwn(r.value, name)))
  .map(({ id, operation, value }) => ({ id, operation, value })).sort((a, b) => (kind.merge === "append" ? 0 : a.id < b.id ? -1 : 1));

/** The records that operations of one kind leave, given in the order they fold, and why others were refused. */
export function fold(kind, operations) {
  const [records, refused] = [new Map(), {}];
  for (const op of operations) {
    const why = write(kind, op, records);
    if (why) refused[op.id] = why;
  }
  return { records: shown(kind, records), refused };
}

/** What a suggestion of several records may hold. */
export const SUGGESTION = {
  kind: "colophon.suggest", childId: "colophon/suggest-child/1", most: 64, largest: 1048576, longestText: 80,
  required: ["children"], optional: ["from", "list"],
  child: { required: ["kind", "payload"], optional: ["was", "ifThere"] },
};
/** The ID a child takes effect under. */
export const childId = (suggestion, at) => createHash("sha256").update(`${SUGGESTION.childId}\n${suggestion}`).digest("hex")
  .slice(0, 30) + at.toString(16).padStart(2, "0");

/** Read a suggestion made in a section with declared kinds, or in one whose module compares versions itself. */
function readSuggestion(payload, declared) {
  const isName = (v) => isText(v) && v !== "" && [...v].length <= SUGGESTION.longestText && !/\p{Cc}/u.test(v);
  const isKeyId = (v) => isText(v) && /^[0-9a-f]{32}$/.test(v);
  closed(payload, SUGGESTION.required, SUGGESTION.optional);
  const { from, list, children } = payload;
  if (from !== undefined) need(isKeyId(closed(from, ["pairing", "name"]).pairing) && isName(from.name), "who it is from");
  if (list !== undefined) need(isKeyId(closed(list, ["id"], ["title"]).id) && (list.title === undefined || isName(list.title)), "a list");
  need(Array.isArray(children) && children.length >= 1 && children.length <= SUGGESTION.most, "how many children");
  for (const child of children) {
    closed(child, SUGGESTION.child.required, declared ? SUGGESTION.child.optional : []);
    need(isText(child.kind) && /^[A-Za-z0-9._-]{1,128}$/.test(child.kind) && !child.kind.startsWith("colophon."), "a child's kind");
    need(isObject(child.payload), "a child's payload");
    const { was = null, ifThere } = child;
    need(was === null || (isObject(was) && Object.keys(was).length > 0 &&
      Object.keys(was).every((name) => /^[A-Za-z0-9_]{1,64}$/.test(name) && name !== "id")), "what a record was");
    need(ifThere === undefined || (ifThere === "skip" && !Object.hasOwn(child, "was")), "what to do if it is there");
  }
  need(Buffer.byteLength(canonical(payload)) <= SUGGESTION.largest, "a suggestion's size");
}
/** Whether a suggestion keeps to its format: `ok` or `malformed`. */
export const suggestionAnswer = (payload, declared) => told(() => readSuggestion(payload, declared) ?? true);

/** The records that writes and accepted suggestions leave in a section of several kinds. A suggestion takes
 *  effect whole or not at all. `was` is for the device that says yes: no reader refuses anything over it. */
export function foldGroups(kinds, operations) {
  const of = Object.fromEntries(kinds.map((kind) => [kind.name, kind]));
  let records = new Map(kinds.map((kind) => [kind.name, new Map()]));
  const refused = {};
  for (const op of operations) {
    const group = op.kind === SUGGESTION.kind;
    const writes = group ? op.payload.children.map((child, at) => ({ ...op, ...child, id: childId(op.id, at) })) : [op];
    const next = new Map([...records].map(([name, all]) => [name, new Map(all)]));
    const at = writes.findIndex((one) => {
      const kind = Object.hasOwn(of, one.kind) ? of[one.kind] : undefined;
      // An appended item is a record of its own: none was there before it.
      const lone = kind?.merge === "append" && (Object.hasOwn(one, "was") || Object.hasOwn(one, "ifThere"));
      if (kind && !lone && one.ifThere === "skip" && next.get(kind.name).has(one.payload.id)) return false;
      const why = !kind ? "unknownKind" : lone ? "payload" : write(kind, one, next.get(kind.name));
      if (why) refused[op.id] = group ? { child: writes.indexOf(one), why } : why;
      return why !== undefined;
    });
    if (at < 0) records = next;
  }
  return { records: Object.fromEntries(kinds.map((kind) => [kind.name, shown(kind, records.get(kind.name))])), refused };
}

/** What reading something came to: `ok`, `newerFormat` or `malformed`. */
function told(read) {
  try {
    return read() ? "ok" : "newerFormat";
  } catch (error) {
    if (error.code === undefined) throw error;
    return error.code;
  }
}

/** Whether one kind document can be read. */
export const kindAnswer = (document) => told(() => readKind(document));

/** Read a namespace's declaration. Gives whether every kind in it can be read. */
export function readDeclaration(value) {
  closed(value, ["namespace", "kinds"]);
  need(isNamespace(value.namespace) && !value.namespace.startsWith("colophon."), "namespace");
  need(Array.isArray(value.kinds) && value.kinds.length <= KIND.most, "kinds");
  const read = value.kinds.map(readKind);
  need(value.kinds.every((k, i) => i === 0 || value.kinds[i - 1].name < k.name), "kinds in rising order");
  return { newer: value.kinds.filter((_, i) => !read[i]).map((k) => k.name) };
}
