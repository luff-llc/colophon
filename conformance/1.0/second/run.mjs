// The second reader over what conformance/1.0/verifier leaves to the first one:
//   node conformance/1.0/second/run.mjs
// The cases in cases/ are made and answered by the core (crates/colophon-core/tests/v1_format).
import { readFileSync, readdirSync } from "node:fs";
import { access } from "./access.mjs";
import { cedar } from "./cedar.mjs";
import { NoStart, linkByAccount, oneFirstEntry, recordsUnderAGrant, takeBack } from "./rest.mjs";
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
const parts = { access, linkByAccount, oneFirstEntry, recordsUnderAGrant, takeBack, terms,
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

const files = (folder) => readdirSync(new URL(folder, import.meta.url)).filter((f) => f.endsWith(".json")).sort();
const cases = files("cases/");
for (const file of cases) judge(file, json(`cases/${file}`));
console.log(`second: ${cases.length} cases of its own`);

// The signed cases that turn on a rule list what the rule says. Here the rules are run.
const ruled = files("../law/").map((file) => [file, json(`../law/${file}`)]).filter(([, c]) => c.engine);
for (const [file, c] of ruled) judge(`${file}, its rules run`, { ...c, engine: [] });
console.log(`second: ${ruled.length} signed cases, their rules run and not looked up`);

// So with the ones that turn on another part.
const others = files("../law/").map((file) => [file, json(`../law/${file}`)]).filter(([, c]) => c.oneReader);
for (const [file, c] of others) judge(file, c);
console.log(`second: ${others.length} signed cases that the other reader leaves`);

// What a rule says: the engine's own cases, and more of them made at random.
let rules = 0;
for (const path of ["../../../crates/colophon-rules/conformance/cedar-4.json", "../../../crates/colophon-rules/conformance/cedar-4-second.json"])
  for (const c of json(path).cases) {
    rules += 1;
    expectSame(`rule: ${c.name ?? c.source}`, cedar(c.source, c.settings, c), c.says);
  }
console.log(`second: ${rules} rules`);

for (const name of Object.keys(parts)) if (!asked[name]) wrong.push(`no case asks about ${name}`);
if (wrong.length > 0) {
  console.log(`${wrong.length} wrong:\n${wrong.slice(0, 100).join("\n")}`);
  process.exit(1);
}
console.log("all match");
