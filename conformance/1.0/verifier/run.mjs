// Runs the JavaScript reader over the law's reference answers and the signed law cases.
//   node conformance/1.0/verifier/run.mjs
//   node conformance/1.0/verifier/run.mjs FILE    # cases another program made, one on each line
import { EPOCH, openEpoch } from "./epochs.mjs";
import { KIND, SUGGESTION, fold, foldGroups, kindAnswer, suggestionAnswer, unreadKinds } from "./kinds.mjs";
import { RECORD, RESULTS, readRecords } from "./records.mjs";
import { pbkdf2Sync } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import * as law from "./law.mjs";
import { answer, FIELDS, FORK, HEADER, IMPORT, KINDS, NotRead, memberGranted, OPERATIONS, readBatch, readWritten, RETAINED, RULE, sha, SIGNED, verify, POLICY, RATE, EIGHTHS, OWN_SESSIONS, NAMED, BOUNDS, NOT_READ, founds } from "./history.mjs";

const at = (path) => new URL(path, import.meta.url);
const json = (path) => JSON.parse(readFileSync(at(path), "utf8"));
const wrong = [];
const expectSame = (name, got, want) => {
  if (!law.same(got, want)) wrong.push(`${name}\n    is  ${law.canonical(got)}\n    not ${law.canonical(want)}`);
};

// ---- the meaning of a law ---------------------------------------------------------------------
const model = "../../../crates/colophon-law/conformance/";
const worlds = Object.fromEntries(Object.entries(json(`${model}worlds.json`).worlds)
  .map(([name, w]) => [name, Object.fromEntries(Object.entries(w).map(([id, l]) => [id, law.readLaw(l)]))]));
const answers = {
  permit: (v, w) => law.permits(w, v.keys, v.target, v.act),
  permitAt: (v, w) => law.permits(w, v.keys, v.target, v.act, v.now),
  propose: (v, w) => !!w[v.target] && law.speaks(w, v.keys, w[v.target].amend),
  proposeRecovery: (v, w) => !!w[v.target] && law.speaks(w, v.keys, w[v.target].recovery),
  cancel: (v, w) => !!w[v.target] && ["amend", "veto"].some((r) => law.speaks(w, v.keys, w[v.target][r])),
  install: (v, w) => law.install(w[v.target], law.readLaw(v.law)),
};
let judged = 0;
let passed = 0;
const unasked = new Set();
for (const line of readFileSync(at(`${model}vectors.jsonl`), "utf8").split("\n")) {
  if (!line) continue;
  const v = JSON.parse(line);
  if (!answers[v.kind]) {
    passed += 1;
    unasked.add(v.kind);
    continue;
  }
  judged += 1;
  expectSame(line.slice(0, 200), answers[v.kind](v, worlds[v.world]), v.expect);
}
if (judged === 0) wrong.push("no law vector was judged");
console.log(`law: ${judged} reference answers judged; ${passed} of kinds this reader does not answer`);

// ---- what installed rules change ---------------------------------------------------------------
const ruled = Object.fromEntries(Object.entries(json(`${model}rules-worlds.json`).worlds)
  .map(([name, w]) => [name, Object.fromEntries(Object.entries(w).map(([id, l]) => [id, law.readLaw(l)]))]));
const settled = (v, w, holds) => {
  const said = new Map();
  // One answered twice is unknown, and so is everything at a time no file can hold.
  for (const s of v.says) said.set(law.voiceOf(s), said.has(law.voiceOf(s)) ? "unknown" : s.says);
  if (v.now !== undefined && !Number.isSafeInteger(v.now)) return "unknown";
  return law.settle(Object.values(w).flatMap(law.rulesIn), (r) => said.get(law.voiceOf(r)) ?? "unknown",
    (rules) => holds([...v.keys.filter(law.isKey), ...rules]));
};
const ruledAnswers = {
  ruled: (v, w) => settled(v, w, (keys) => law.permits(w, keys, v.target, v.act, v.now)),
  ruledAmend: (v, w) => settled(v, w, (keys) => !!w[v.target] && law.speaks(w, keys, w[v.target].amend)),
};
/** The names in a JSON text, and those left once it is parsed: a name given twice is there once. */
const written = (text) => text.match(/"(?:[^"\\]|\\.)*"(\s*:)?/g)?.filter((s) => s.endsWith(":")).length ?? 0;
const kept = (v) => (v === null || typeof v !== "object" ? 0
  : Object.values(v).reduce((n, x) => n + kept(x), Array.isArray(v) ? 0 : Object.keys(v).length));
const reading = (text) => {
  try {
    // No name is written with an escape, even one that needs none.
    if (text.match(/"(?:[^"\\]|\\.)*"\s*:/g)?.some((s) => s.includes("\\"))) return "malformed";
    if (written(text) !== kept(JSON.parse(text))) return "malformed";
    law.readLaw(JSON.parse(text));
    return "law";
  } catch (error) {
    if (error instanceof law.Refused && error.code === "newerFormat") return "update";
    if (error instanceof law.Refused || error instanceof SyntaxError) return "malformed";
    throw error;
  }
};
let asked = 0;
let [drawn, read] = [undefined, 0]; // the laws the lines after them are about, and the texts read
for (const file of ["rules.jsonl", "attack.jsonl"])
  for (const line of readFileSync(at(`${model}${file}`), "utf8").split("\n")) {
    const v = line && JSON.parse(line);
    if (v?.kind === "laws") drawn = Object.fromEntries(Object.entries(v.laws).map(([id, l]) => [id, law.readLaw(l)]));
    if (v?.kind === "lawread") {
      read += 1;
      expectSame(line.slice(0, 200), reading(v.text), v.expect);
    }
    if (!ruledAnswers[v?.kind]) continue;
    asked += 1;
    expectSame(line.slice(0, 200), ruledAnswers[v.kind](v, v.world ? ruled[v.world] : drawn), v.expect);
  }
if (asked === 0) wrong.push("no answer about a rule was judged");
console.log(`rules: ${asked} reference answers judged, ${read} texts of laws read`);

// ---- the signed cases -------------------------------------------------------------------------
/** The kinds this reader can't read, by section. */
function newerKinds(s) {
  const unread = Object.entries(s.kinds).map(([name, documents]) => [name, unreadKinds(documents)]).filter(([, names]) => names.length > 0);
  return unread.length > 0 ? Object.fromEntries(unread) : undefined;
}
/** What this reader answers to a case, compared with what the case says. */
function judge(file, c, unread) {
  let got;
  let v;
  try {
    v = verify(c);
    const { state: s } = v;
    got = {
      result: v.result,
      library: s.library,
      branch: s.branch,
      setAside: v.setAside,
      law: s.law,
      ended: s.ended.length === 0 ? undefined : [...s.ended].sort((a, b) =>
        law.byCodePoint(`${a.account} ${a.grant}`, `${b.account} ${b.grant}`) || a.since - b.since),
      lawDigest: sha(law.canonical(s.law)),
      waiting: [...s.proposals.keys()].sort(),
      owned: s.owned,
      newerKinds: newerKinds(s),
      records: c.records && readRecords(s, v.world, c),
      epochs: Object.values(s.epochs).some((made) => made.length > 0) ? s.epochs : undefined,
      readers: c.expect.readers?.map((q) => ({ ...q, opens: openEpoch(s, q) !== undefined })),
      members: [...s.members.keys()].filter((id) => memberGranted(s, v.world, id, s.issued)).sort(),
      answers: c.expect.answers.map((q) => ({
        ...q, allowed: { yes: true, no: false, unknown: "cannot tell" }[answer(s, v.world, q.act, s.library, Date.parse(q.at),
          (rules) => law.permits(v.world, [...q.keys, ...rules], s.library, q.act, Math.floor(Date.parse(q.at) / 1000)))],
      })),
    };
  } catch (error) {
    if (error instanceof NotRead && unread) {
      unread(error.message);
    }
    else wrong.push(`${file}: ${error.stack}`);
    return;
  }
  for (const field of new Set([...Object.keys(got), ...Object.keys(c.expect)]))
    if (field === "setAside")
      c.entries.forEach((e, i) => {
        const id = sha(law.canonical(e));
        const why = v.why[id] ? ` (${v.why[id]})` : "";
        expectSame(`${file}: entry ${i} set aside${why}`, got.setAside[id] ?? null, c.expect.setAside[id] ?? null);
      });
    else expectSame(`${file}: ${field}`, got[field] ?? null, c.expect[field] ?? null);
}
/** What went wrong, or that nothing did, and out. */
function finish() {
  if (wrong.length === 0) return console.log("all match");
  console.log(`${wrong.length} wrong:\n${wrong.slice(0, 400).join("\n")}`);
  process.exit(1);
}
if (process.argv[2]) {
  const unread = new Map();
  const lines = readFileSync(process.argv[2], "utf8").split("\n").filter(Boolean);
  lines.forEach((line, i) => {
    const c = JSON.parse(line);
    // A first entry on its own, or a whole history.
    if (c.start) expectSame(`line ${i + 1}, the first entry of ${c.name}`, founds(c.start, c.now), c.expect);
    else judge(`line ${i + 1}, from ${c.name}`, c, (why) => unread.set(why, (unread.get(why) ?? 0) + 1));
  });
  const left = [...unread].sort((a, b) => b[1] - a[1]);
  if (left.reduce((n, [, k]) => n + k, 0) >= lines.length) wrong.push("no history was judged by both readers");
  console.log(`made: ${lines.length} cases, ${left.reduce((n, [, k]) => n + k, 0)} of them not read here`);
  left.forEach(([why, n]) => console.log(`  ${n}  ${why}`));
  finish();
  process.exit(0);
}
const cases = readdirSync(at("../law/")).filter((f) => f.endsWith(".json")).sort();
let entries = 0;
for (const file of cases) {
  const c = json(`../law/${file}`);
  entries += c.entries.length;
  let part;
  judge(file, c, (why) => (part = why));
  expectSame(`${file}: what only one reader judges`, part ?? null, c.oneReader ?? null);
}
const shapes = Object.fromEntries(Object.entries(json("../format.json").statement.shapes));
expectSame("the statement shapes listed", law.STATEMENTS, shapes);
expectSame("the levels of acts a law does not name", law.UNNAMED, json("../format.json").law.unnamed);
const { header, operations, carries } = json("../format.json").lawEntry;
expectSame("the field in which an entry carries a recording", NAMED, carries.field);
expectSame("the fields every law entry has", [...HEADER, "revision", "operation"], header);
for (const [name, { required, optional }] of Object.entries(operations))
  expectSame(`the fields of ${name} listed`, OPERATIONS[name]?.map((l) => [...l].sort()), [required, optional].map((l) => [...l].sort()));
expectSame("the operations listed", Object.keys(OPERATIONS).sort(), Object.keys(operations).sort());
expectSame("what settles a fork", FORK, (({ act, kept }) => ({ act, kept }))(json("../format.json").fork));
expectSame("what is said of rules", RULE, json("../format.json").rule);
expectSame("the fields of a kind listed", KIND, json("../format.json").kind);
expectSame("what an entry says of writing it closes", RETAINED, (({ stays: _, otherEntries: __, ...row }) => row)(json("../format.json").retained));
expectSame("what a suggestion may hold", SUGGESTION, json("../format.json").suggestion);
expectSame("how an import is read", IMPORT, json("../format.json").import);
expectSame("the fields of a record listed", RECORD, json("../format.json").record);
expectSame("the fields of an epoch listed", EPOCH, json("../format.json").epoch);
const format = json("../format.json");
expectSame("the bounds listed", BOUNDS, format.bounds);
expectSame("the engines listed", Object.keys(RULE.engines), Object.keys(format.ruleEngines));
const results = new Set(cases.flatMap((file) => (({ result, setAside }) => [result, ...Object.values(setAside)])(json(`../law/${file}`).expect)));
expectSame("results that are not listed", [...results].filter((r) => !format.results.includes(r)), []);
expectSame("what a record can be", RESULTS, format.recordResults.filter((r) => !format.oneReader.recordResults.includes(r)));
// What this reader leaves to the other one is said, so that nobody takes it for judged twice.
const text = readdirSync(at("./")).filter((f) => f !== "run.mjs").map((f) => readFileSync(at(f), "utf8")).join("\n");
const { parts, answers: left, markers } = format.oneReader;
expectSame("what only one reader judges", [...NOT_READ].sort(), Object.keys(parts).sort());
expectSame("the law's answers only one reader gives", [...unasked].sort(), left);
expectSame("the markers only one reader reads", Object.entries(format.markers)
  .filter(([name, use]) => ["signed", "carried", "derived"].includes(use) && !format.requestCheck.label.startsWith(name) && !text.includes(`"${name}`) && !text.includes(`\`${name}`))
  .map(([name]) => name), markers);
expectSame("the fields of the other entries listed", FIELDS, format.entries.fields);
expectSame("the fields of what else is signed listed", SIGNED, format.signed.fields);
expectSame("the kinds of entry listed", KINDS, json("../format.json").entries.staying);
if (cases.length === 0) wrong.push("no signed case was found");
console.log(`signed: ${cases.length} cases, ${entries} entries`);

// ---- the first entry of a library -------------------------------------------------------------
const founding = json("../founding/genesis.json");
for (const c of founding.cases) expectSame(`founding: ${c.why}`, founds(c.entry, founding.now), c.expect);
if (founding.cases.length === 0) wrong.push("no first entry was found");
expectSame("the policy and the daily limits listed", { policy: POLICY, rate: RATE, rateHours: 24, rateEighths: EIGHTHS, ownSessionsADay: OWN_SESSIONS },
  (({ rateBytes: _, ...listed }) => listed)(json("../format.json").founding));
console.log(`founding: ${founding.cases.length} first entries`);

// ---- the check of a request that someone carried -----------------------------------------------
const { label, rounds, alphabet, bits, groups: sizes, values } = json("../format.json").requestCheck;
expectSame("the checks of requests", values.length, 4);
for (const { why, request, check } of values) {
  const digest = pbkdf2Sync(Buffer.from(request, "base64"), label, rounds, 32, "sha256").toString("hex");
  const letters = BigInt(`0x${digest}`).toString(2).padStart(256, "0").slice(0, bits).match(/.{5}/g)
    .map((five) => alphabet[parseInt(five, 2)]);
  expectSame(`the check of ${why}`, sizes.map((size) => letters.splice(0, size).join("")).join(" "), check);
}

// ---- records and the rules of their kind --------------------------------------------------------
const { documents, folds, suggestions, groups } = json("../records/kinds.json");
for (const c of documents) expectSame(`kind: ${c.why}`, kindAnswer(c.document), c.expect);
for (const c of folds) expectSame(`fold: ${c.why}`, fold(c.kind, c.operations), { records: c.records, refused: c.refused });
for (const c of suggestions) expectSame(`suggestion: ${c.why}`, suggestionAnswer(c.payload, c.declared), c.expect);
for (const c of groups) expectSame(`group: ${c.why}`, foldGroups(c.kinds, c.operations), { records: c.records, refused: c.refused });
if ([documents, folds, suggestions, groups].some((all) => all.length === 0)) wrong.push("no kind, fold or suggestion was found");
console.log(`records: ${documents.length} kinds, ${folds.length} folds, ${suggestions.length} suggestions, ${groups.length} groups`);

// ---- imported records --------------------------------------------------------------------------
const imported = json("../import/written.json").cases;
for (const c of imported) {
  let got = "ok";
  try {
    readWritten(c.written);
  } catch (error) {
    if (!(error instanceof law.Refused)) throw error;
    got = error.code;
  }
  expectSame(`written: ${c.why}`, got, c.expect);
}
const brought = json("../import/batch.json");
for (const c of brought.cases) {
  let got = "ok";
  try {
    readBatch(c.payload, { namespace: brought.namespace, suggested: c.suggested });
  } catch (error) {
    if (!(error instanceof law.Refused)) throw error;
    got = error.code;
  }
  expectSame(`import batch: ${c.why}`, got, c.expect);
}
if (imported.length === 0 || brought.cases.length === 0) wrong.push("no import case was found");
console.log(`imported: ${imported.length + brought.cases.length} cases`);

finish();
