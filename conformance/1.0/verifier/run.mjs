// Runs the JavaScript reader over the law's reference answers and the signed law cases.
//   node conformance/1.0/verifier/run.mjs
//   node conformance/1.0/verifier/run.mjs FILE    # cases another program made, one on each line
import { EPOCH, openEpoch } from "./epochs.mjs";
import { readFileSync, readdirSync } from "node:fs";
import * as law from "./law.mjs";
import { KINDS, NotRead, memberGranted, readBatch, readWritten, sha, verify, POLICY, RATE, EIGHTHS, founds } from "./history.mjs";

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

// ---- the signed cases -------------------------------------------------------------------------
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
      epochs: Object.keys(s.epochs).length > 0 ? s.epochs : undefined,
      readers: c.expect.readers?.map((q) => ({ ...q, opens: openEpoch(s, q) !== undefined })),
      members: [...s.members.keys()].filter((id) => memberGranted(s, v.world, id, s.issued)).sort(),
      answers: c.expect.answers.map((q) => ({
        ...q, allowed: law.permits(v.world, q.keys, s.library, q.act, Math.floor(Date.parse(q.at) / 1000)),
      })),
    };
  } catch (error) {
    if (error instanceof NotRead && unread) {
      unread(error.message);
      if (error.message === "a fork") expectSame(`${file}: result`, "fork", c.expect.result);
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
    judge(`line ${i + 1}, from ${c.name}`, c, (why) => unread.set(why, (unread.get(why) ?? 0) + 1));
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
  judge(file, c);
}
const shapes = Object.fromEntries(Object.entries(json("../format.json").statement.shapes));
expectSame("the statement shapes listed", law.STATEMENTS, shapes);
expectSame("the fields of an epoch listed", EPOCH, json("../format.json").epoch);
expectSame("the kinds of entry listed", KINDS, json("../format.json").entries.staying);
if (cases.length === 0) wrong.push("no signed case was found");
console.log(`signed: ${cases.length} cases, ${entries} entries`);

// ---- the first entry of a library -------------------------------------------------------------
const founding = json("../founding/genesis.json");
for (const c of founding.cases) expectSame(`founding: ${c.why}`, founds(c.entry, founding.now), c.expect);
if (founding.cases.length === 0) wrong.push("no first entry was found");
expectSame("the policy and the daily limits listed", { policy: POLICY, rate: RATE, rateHours: 24, rateEighths: EIGHTHS }, json("../format.json").founding);
console.log(`founding: ${founding.cases.length} first entries`);

// ---- the check of a request that someone carried -----------------------------------------------
const { label, alphabet, bits, values } = json("../format.json").requestCheck;
for (const { library, signing, check } of values) {
  const digest = sha(Buffer.concat([Buffer.from(label + library), Buffer.from(signing, "base64")]));
  const letters = BigInt(`0x${digest}`).toString(2).padStart(256, "0").slice(0, bits).match(/.{5}/g)
    .map((five) => alphabet[parseInt(five, 2)]);
  expectSame(`the check of ${signing}`, letters.join("").match(/.{4}/g).join(" "), check);
}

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
