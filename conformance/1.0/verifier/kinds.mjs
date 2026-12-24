// The kind documents a namespace is declared with: what a record of each kind may hold.
import { canonical, closed, need } from "./law.mjs";
import { isNamespace } from "./epochs.mjs";

/** What this reader knows of kind documents. A later `language` may hold anything else. */
export const KIND = {
  language: 1, required: ["name", "version", "merge", "fields", "required", "maxBytes"], optional: ["language", "rules"],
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
  return true;
}

/** Read a namespace's declaration. Gives whether every kind in it can be read. */
export function readDeclaration(value) {
  closed(value, ["namespace", "kinds"]);
  need(isNamespace(value.namespace) && !value.namespace.startsWith("colophon."), "namespace");
  need(Array.isArray(value.kinds) && value.kinds.length <= KIND.most, "kinds");
  const read = value.kinds.map(readKind);
  need(value.kinds.every((k, i) => i === 0 || value.kinds[i - 1].name < k.name), "kinds in rising order");
  return { newer: value.kinds.filter((_, i) => !read[i]).map((k) => k.name), rules: value.kinds.some((k, i) => read[i] && k.rules) };
}
