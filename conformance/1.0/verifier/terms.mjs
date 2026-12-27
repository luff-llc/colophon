// The terms a member asks for and is given: which records, which services, until when.
import { isNamespace } from "./epochs.mjs";
import { byCodePoint, canonical, isObject, need } from "./law.mjs";

const LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
// A port is 1 to 65535 with no leading zero, and never 443, which https:// alone already says.
const PORT = "(:(?!443(/|$))([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?";
const HOST = `(?=[a-z0-9.-]{1,253}([:/]|$))${LABEL}(\\.${LABEL})*`;
export const RP = new RegExp(`^${LABEL}(\\.${LABEL})*$`);
// A path is written in one way, so that no server takes it for another one.
const PATH = "(/(?!\\.\\.?(/|$))[A-Za-z0-9._~-]+)*/?";
const AUDIENCE = new RegExp(`^(https://${HOST}${PORT}${PATH}|urn:[A-Za-z0-9._:~-]+)$`);
export const isAudience = (a) => typeof a === "string" && a.length <= 512 && AUDIENCE.test(a);
/** The address of a home, which its signed calls name. */
export const isAddress = (a) => isAudience(a) && a.startsWith("https://");
const PURPOSE = /^[A-Za-z0-9.:_/-]{1,128}$/;
const RECORD_KIND = /^(?=.{1,128}$)[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_][A-Za-z0-9_-]*)*$/;
export const isRecordKind = (name) => typeof name === "string" && RECORD_KIND.test(name);
export const ACCESS = ["read", "propose", "write"];
const TERMS = ["records", "services", "expires", "writes", "depth", "conditions", "serves", "import"];

/** An array of `least` to `most` values. */
const list = (v, least, most, why) => need(Array.isArray(v) && v.length >= least && v.length <= most, why);
const distinct = (items, why) => need(new Set(items).size === items.length, why);
export function date(text) {
  need(typeof text === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3})?Z$/.test(text), "date");
  const ms = Date.parse(text);
  // A day the month does not have would roll over into the next one, and years start at 1.
  need(!Number.isNaN(ms) && new Date(ms).toISOString().slice(0, 19) === text.slice(0, 19) && !text.startsWith("0000"), "date");
  return ms;
}

/** Predicates over a call's arguments or a record: only their form is read here. */
function readConditions(conditions, unknown) {
  need(Buffer.byteLength(canonical(conditions)) <= 4_096, "conditions are too long");
  list(conditions, 1, 32, "conditions");
  let count = 0;
  const read = (predicate, depth) => {
    count += 1;
    need(count <= 32 && depth <= 4, "too many predicates");
    need(isObject(predicate) && Object.keys(predicate).length === 1, "a predicate has one operator");
    const [[op, arg]] = Object.entries(predicate);
    if (op === "not") return read(arg, depth + 1);
    if (op === "all" || op === "any") {
      need(Array.isArray(arg), op);
      return arg.forEach((p) => read(p, depth + 1));
    }
    if (!["eq", "in", "prefix", "lte", "gte"].includes(op)) return unknown.push(op);
    list(arg, 2, 2, "a path and a value");
    const [path, value] = arg;
    need(typeof path === "string", "a path");
    const names = path.split(".");
    need(names.length <= 8 && names.every((n) => n !== "" && Buffer.byteLength(n) <= 64), "a path");
    if (op === "in") list(value, 1, 64, "in");
    if (op === "prefix") need(typeof value === "string", "prefix");
    if (op === "lte" || op === "gte") need(typeof value === "number", op);
  };
  conditions.forEach((p) => read(p, 1));
}

/**
 * The terms, with every list present, and what in them this version does not have (`unknown`).
 * That is no reason to refuse yet: whatever else is wrong with an entry is said first. */
export function readTerms(terms) {
  need(isObject(terms), "terms");
  const unknown = [];
  const known = (v, fields) => unknown.push(...Object.keys(v).filter((f) => !fields.includes(f)));
  known(terms, TERMS);
  need(TERMS.every((f) => terms[f] !== null), "a field without a value is left out");
  const { records = [], services = [], expires, writes, depth = 0, conditions, serves = [], import: imports } = terms;
  if (terms.records !== undefined) list(records, 1, 64, "records");
  for (const r of records) {
    need(isObject(r) && isNamespace(r.namespace) && typeof r.access === "string", "records");
    known(r, ["namespace", "access", "kinds"]);
    if (!ACCESS.includes(r.access)) unknown.push(r.access);
    if (r.kinds === undefined) continue;
    list(r.kinds, 1, 64, "kinds");
    need(r.kinds.every(isRecordKind), "a kind");
    distinct(r.kinds, "a kind twice");
  }
  distinct(records.map((r) => r.namespace), "a namespace twice");
  if (terms.services !== undefined) list(services, 1, 64, "services");
  for (const s of services) {
    need(isObject(s) && isAudience(s.audience), "an audience");
    known(s, ["audience", "purposes"]);
    list(s.purposes, 1, 64, "purposes");
    // The purpose `*` stands alone and means every one.
    need(canonical(s.purposes) === '["*"]' || s.purposes.every((p) => typeof p === "string" && PURPOSE.test(p)), "a purpose");
    distinct(s.purposes, "a purpose twice");
  }
  distinct(services.map((s) => s.audience), "a service twice");
  const isCount = (n) => Number.isSafeInteger(n) && n >= 0;
  need(writes === undefined || isCount(writes), "writes");
  need(isCount(depth) && depth <= 4, "depth");
  if (conditions !== undefined) readConditions(conditions, unknown);
  if (terms.serves !== undefined) list(serves, 1, 8, "serves");
  need(serves.every((x) => typeof x === "string" && PURPOSE.test(x)), "serves");
  distinct(serves, "serves twice");
  unknown.push(...serves.filter((x) => x !== "home"));
  need(imports === undefined || imports === true, "import");
  need([terms.records, terms.services, terms.serves].some((f) => f !== undefined), "terms that say something");
  return {
    records, services, writes, depth, conditions, unknown, imports: imports === true,
    ends: expires === undefined ? undefined : date(expires),
    serves: terms.serves === undefined ? undefined : serves,
  };
}

/** Does what was asked for cover what is given? The rest of the terms is up to who gives them. */
export const covered = (given, asked) =>
  given.records.every((g) => asked.records.some((a) => a.namespace === g.namespace &&
    ACCESS.indexOf(g.access) <= Math.max(0, ACCESS.indexOf(a.access)) &&
    (a.kinds === undefined || g.kinds?.every((k) => a.kinds.includes(k))))) &&
  (!given.serves?.includes("home") || asked.serves?.includes("home")) &&
  given.services.every((g) => asked.services.some((a) => a.audience === g.audience &&
    (a.purposes[0] === "*" || g.purposes.every((p) => a.purposes.includes(p)))));

/** 1 to `most` texts that rise in the order of their bytes. */
export const rising = (items, most) => Array.isArray(items) && items.length >= 1 && items.length <= most &&
  items.every((x, i) => typeof x === "string" && (i === 0 || byCodePoint(items[i - 1], x) < 0));
