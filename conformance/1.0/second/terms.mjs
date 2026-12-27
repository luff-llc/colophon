// What a member's terms with `kinds`, `conditions` or `writes` let it do with the records of a section.
import { canonical, isObject } from "../verifier/law.mjs";

/** What such terms alone can make of a record. */
export const RESULTS = ["refused:outOfScope", "refused:budgetSpent"];

/** The value at a path: fields inside fields. A leading `args` is the record itself. */
function find(path, payload) {
  const names = path.split(".");
  if (names.length > 1 && names[0] === "args") names.shift();
  return names.reduce((at, name) => (isObject(at) && Object.hasOwn(at, name) ? at[name] : undefined), payload);
}

/** Does a condition hold? What is not there, or of another type, meets none but a `not`. */
export function holds(condition, payload) {
  const [[operator, said]] = Object.entries(condition);
  if (operator === "all") return said.every((c) => holds(c, payload));
  if (operator === "any") return said.some((c) => holds(c, payload));
  if (operator === "not") return !holds(said, payload);
  const [path, value] = said;
  const found = find(path, payload);
  if (found === undefined) return false;
  switch (operator) {
    case "eq": return canonical(found) === canonical(value);
    case "in": return value.some((v) => canonical(found) === canonical(v));
    case "prefix": return typeof found === "string" && found.startsWith(value);
    case "lte": return typeof found === "number" && found <= value;
    case "gte": return typeof found === "number" && found >= value;
    default: throw new Error(`no such condition: ${operator}`);
  }
}

/** The terms of one member, as what they let it write and answer. */
/** `given` is the member's entry for the section, at the place a record cites. */
export function terms({ conditions, writes }) {
  /** The records inside one. A later version may write them in another way: then none are seen here. */
  const inside = (payload) => (Array.isArray(payload?.children) ? payload.children : []);
  /** A suggestion is each record in it. An import is the batch and the record in it. */
  const lets = ({ kind, payload }, given) => {
    if (kind === "colophon.suggest") return inside(payload).every((child) => lets(child, given));
    const { kinds } = given;
    if (kinds && !kinds.includes(kind)) return false;
    if (kind === "colophon.importBatch" && !inside(payload).every((child) => lets(child, given))) return false;
    return (conditions ?? []).every((c) => holds(c, payload));
  };
  /** Who answers a suggestion may write each kind in it, and to say yes, just what it says. */
  const answers = (suggested, given, yes) => {
    const { kinds } = given;
    const records = suggested.kind === "colophon.suggest" ? inside(suggested.payload) : [suggested];
    return (!kinds || records.every(({ kind }) => kinds.includes(kind))) && (!yes || lets(suggested, given));
  };
  return { writes, conditions, lets, answers };
}
terms.results = RESULTS;
