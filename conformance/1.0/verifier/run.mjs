// Runs the JavaScript reader over the law's reference answers and the signed law cases.
//   node conformance/1.0/verifier/run.mjs
import { EPOCH, openEpoch } from "./epochs.mjs";
import { KIND } from "./kinds.mjs";
import { readFileSync, readdirSync } from "node:fs";
import * as law from "./law.mjs";
import { answer, HEADER, KINDS, memberGranted, OPERATIONS, readWritten, RULE, sha, verify } from "./history.mjs";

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
for (const line of readFileSync(at(`${model}vectors.jsonl`), "utf8").split("\n")) {
  if (!line) continue;
  const v = JSON.parse(line);
  if (!answers[v.kind]) {
    passed += 1;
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
  const said = new Map(v.says.map((s) => [law.voiceOf(s), s.says]));
  return law.settle(Object.values(w).flatMap(law.rulesIn), (r) => said.get(law.voiceOf(r)) ?? "unknown",
    (rules) => holds([...v.keys, ...rules]));
};
const ruledAnswers = {
  ruled: (v, w) => settled(v, w, (keys) => law.permits(w, keys, v.target, v.act, v.now)),
  ruledAmend: (v, w) => settled(v, w, (keys) => !!w[v.target] && law.speaks(w, keys, w[v.target].amend)),
};
let asked = 0;
for (const line of readFileSync(at(`${model}rules.jsonl`), "utf8").split("\n")) {
  const v = line && JSON.parse(line);
  if (!ruledAnswers[v?.kind]) continue;
  asked += 1;
  expectSame(line.slice(0, 200), ruledAnswers[v.kind](v, ruled[v.world]), v.expect);
}
if (asked === 0) wrong.push("no answer about a rule was judged");
console.log(`rules: ${asked} reference answers judged`);

// ---- the signed cases -------------------------------------------------------------------------
const cases = readdirSync(at("../law/")).filter((f) => f.endsWith(".json")).sort();
let entries = 0;
for (const file of cases) {
  const c = json(`../law/${file}`);
  entries += c.entries.length;
  let got;
  try {
    const v = verify(c);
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
      newerKinds: Object.keys(s.newerKinds).length > 0 ? s.newerKinds : undefined,
      epochs: Object.keys(s.epochs).length > 0 ? s.epochs : undefined,
      readers: c.expect.readers?.map((q) => ({ ...q, opens: openEpoch(s, q) !== undefined })),
      members: [...s.members.keys()].filter((id) => memberGranted(s, v.world, id, s.issued)).sort(),
      answers: c.expect.answers.map((q) => ({
        ...q, allowed: { yes: true, no: false, unknown: "cannot tell" }[answer(s, v.world, q.act, s.library, Date.parse(q.at),
          (rules) => law.permits(v.world, [...q.keys, ...rules], s.library, q.act, Math.floor(Date.parse(q.at) / 1000)))],
      })),
    };
  } catch (error) {
    wrong.push(`${file}: ${error.stack}`);
    continue;
  }
  for (const field of new Set([...Object.keys(got), ...Object.keys(c.expect)]))
    if (field === "setAside")
      c.entries.forEach((e, i) => {
        const id = sha(law.canonical(e));
        expectSame(`${file}: entry ${i} set aside`, got.setAside[id] ?? null, c.expect.setAside[id] ?? null);
      });
    else expectSame(`${file}: ${field}`, got[field] ?? null, c.expect[field] ?? null);
}
const shapes = Object.fromEntries(Object.entries(json("../format.json").statement.shapes));
expectSame("the statement shapes listed", law.STATEMENTS, shapes);
const { header, operations } = json("../format.json").lawEntry;
expectSame("the fields every law entry has", [...HEADER, "revision", "operation"], header);
for (const [name, { required, optional }] of Object.entries(operations))
  expectSame(`the fields of ${name} listed`, OPERATIONS[name]?.map((l) => [...l].sort()), [required, optional].map((l) => [...l].sort()));
expectSame("the operations listed", Object.keys(OPERATIONS).sort(), Object.keys(operations).sort());
expectSame("what is said of rules", RULE, json("../format.json").rule);
expectSame("the fields of a kind listed", KIND, json("../format.json").kind);
expectSame("the fields of an epoch listed", EPOCH, json("../format.json").epoch);
expectSame("the kinds of entry listed", KINDS, json("../format.json").entries.staying);
if (cases.length === 0) wrong.push("no signed case was found");
console.log(`signed: ${cases.length} cases, ${entries} entries`);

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
if (imported.length === 0) wrong.push("no import case was found");
console.log(`imported: ${imported.length} cases`);

if (wrong.length > 0) {
  console.log(`${wrong.length} wrong:\n${wrong.slice(0, 40).join("\n")}`);
  process.exit(1);
}
console.log("all match");
