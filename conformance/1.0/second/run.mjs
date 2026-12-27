// The second reader over what conformance/1.0/verifier leaves to the first one:
//   node conformance/1.0/second/run.mjs
// The cases are made and answered by the core too (crates/colophon-core/tests: v1_format, v1_secrets, v1_files).
import { readFileSync, readdirSync } from "node:fs";
import { held, judge as judgeCall } from "./calls.mjs";
import { cedar } from "./cedar.mjs";
import { files as answerFiles } from "./files.mjs";
import { NoStart, linkByAccount, oneFirstEntry, recordsUnderAGrant, takeBack } from "./rest.mjs";
import { secrets } from "./secrets-run.mjs";
import { sessions } from "./session.mjs";
import { terms } from "./terms.mjs";
import { MORE, answer, memberGranted, verify } from "../verifier/history.mjs";
import { canonical, permits, same } from "../verifier/law.mjs";
import { readRecords } from "../verifier/records.mjs";

const json = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const wrong = [];
const expectSame = (name, got, want) => {
  if (!same(got, want)) wrong.push(`${name}\n    is  ${canonical(got)}\n    not ${canonical(want)}`);
};

/** Which part of the reader is asked, and how often: a part that no case reaches is not checked. */
const asked = {};
const parts = { linkByAccount, oneFirstEntry, recordsUnderAGrant, takeBack, terms,
  rules: (source, settings, { act, account, at }) => cedar(source, settings, { act, account, at }) };
for (const [name, part] of Object.entries(parts))
  MORE[name] = Object.assign((...given) => {
    asked[name] = (asked[name] ?? 0) + 1;
    return part(...given);
  }, { results: part.results });

/** What this reader makes of a case, in the fields the case has an answer for. */
function judge(name, c) {
  let v;
  try {
    v = verify(c);
  } catch (error) {
    if (error instanceof NoStart) return expectSame(name, { result: error.message }, c.expect);
    return wrong.push(`${name}: ${error.stack}`);
  }
  const { state: s, world } = v;
  const got = {
    result: v.result, library: s.library, branch: s.branch, setAside: v.setAside, law: s.law, owned: s.owned,
    waiting: [...s.proposals.keys()].sort(),
    members: [...s.members.keys()].filter((id) => memberGranted(s, world, id, s.issued)).sort(),
    records: c.records && readRecords(s, world, c),
    answers: c.expect.answers.map((q) => {
      const said = answer(s, world, q.act, s.library, Date.parse(q.at),
        (rules) => permits(world, [...q.keys, ...rules], s.library, q.act, Math.floor(Date.parse(q.at) / 1000)));
      return { ...q, allowed: { yes: true, no: false, unknown: "cannot tell" }[said] };
    }),
  };
  for (const [field, is] of Object.entries(got)) if (is !== undefined) expectSame(`${name}: ${field}`, is, c.expect[field] ?? null);
}

/** Calls to a service and to a home, each at a moment of a library. */
function answerCalls(name, c) {
  for (const { why, now, heads, audiences, homes, calls } of c.moments) {
    const library = held({ ...c, now, heads });
    const store = new Map();
    for (const { why: which, call, request, says } of calls)
      expectSame(`${name}, ${why}, ${which}`, judgeCall(library, call, { audiences, homes, request }, store), says);
  }
  return c.moments.reduce((sum, { calls }) => sum + calls.length, 0);
}
/** Prints what is wrong and ends. */
function finish() {
  if (wrong.length > 0) {
    console.log(`${wrong.length} wrong:\n${wrong.slice(0, 100).join("\n")}`);
    process.exit(1);
  }
  console.log("all match");
  process.exit(0);
}
// Given a file (scripts/fuzz-format.sh makes them): a library and its calls, or a cell and its frames, on each line.
if (process.argv[2]) {
  let calls = 0;
  for (const line of readFileSync(process.argv[2], "utf8").split("\n").filter(Boolean)) {
    const c = JSON.parse(line);
    calls += c.moments ? answerCalls(c.name, c) : sessions(c, expectSame, true);
  }
  if (calls === 0) wrong.push("nothing was found");
  console.log(`second: ${calls} calls or frames changed at random`);
  finish();
}

const files = (folder) => readdirSync(new URL(folder, import.meta.url)).filter((f) => f.endsWith(".json")).sort();
const cases = files("cases/");
for (const file of cases) judge(file, json(`cases/${file}`));
console.log(`second: ${cases.length} cases of its own`);

// The signed cases that turn on a rule list what the rule says. Here the rules are run.
const ruled = files("../law/").map((file) => [file, json(`../law/${file}`)]).filter(([, c]) => c.engine);
for (const [file, c] of ruled) judge(`${file}, its rules run`, { ...c, engine: [] });
console.log(`second: ${ruled.length} signed cases, their rules run and not looked up`);

// What a rule says: the engine's own cases, and more of them made at random.
let rules = 0;
for (const path of ["../../../crates/colophon-rules/conformance/cedar-4.json", "../../../crates/colophon-rules/conformance/cedar-4-second.json"])
  for (const c of json(path).cases) {
    rules += 1;
    expectSame(`rule: ${c.name ?? c.source}`, cedar(c.source, c.settings, c), c.says);
  }
console.log(`second: ${rules} rules`);

console.log(`second: ${secrets(expectSame)} secrets, codes and ways into a library`);

let calls = 0;
for (const file of files("calls/")) calls += answerCalls(`calls/${file}`, json(`calls/${file}`));
console.log(`second: ${calls} calls`);

console.log(`second: ${answerFiles(json("files.json"), expectSame)} files`);

const frames = sessions(json("../../0.6-sessions/wire/vectors.json"), expectSame);
console.log(`second: ${frames} frames of live sessions`);

for (const name of Object.keys(parts)) if (!asked[name]) wrong.push(`no case asks about ${name}`);
finish();
