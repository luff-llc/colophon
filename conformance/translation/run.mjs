// Runs the JavaScript reader over the cases every reader must answer the same way.
//   node conformance/translation/run.mjs
//   node conformance/translation/run.mjs FILE    # cases another program made, one on each line
import { existsSync, readFileSync } from "node:fs";
import { canonical, install, make, parseTranslation, read, recordOf, Refused, remove, way, write } from "./reader.mjs";

const at = new URL("cases.json", import.meta.url);
const shared = existsSync(at) ? JSON.parse(readFileSync(at, "utf8")) : { kinds: {}, cases: [] };
const file = process.argv[2];
const cases = file === undefined ? shared.cases
  : readFileSync(file, "utf8").split("\n").filter((line) => line.trim() !== "").map((line) => JSON.parse(line));

const kindOf = (kinds, end) => {
  const name = `${end?.namespace}/${end?.kind}`;
  return Object.hasOwn(kinds, name) ? kinds[name] : undefined;
};
const parts = JSON.parse(readFileSync(new URL("parts.json", import.meta.url), "utf8"));
const partOf = (name) => parts.find(({ namespace, kind }) => `${namespace}/${kind.name}` === name);
const answers = {
  install: ({ text, translations: [t] = [parseTranslation(text)] }, kinds) => install(t, kindOf(kinds, t?.from), kindOf(kinds, t?.to)),
  record: (c) => recordOf(partOf(c.part), c.row),
  read: (c, kinds) => read(c.translations, kinds, c.record),
  write: (c, kinds) => write(c.translations, kinds, c.record, c.change),
  remove: (c, kinds) => remove(c.translations, kinds, c.record),
  make: (c, kinds) => make(c.translations, kinds, c.id, c.value),
  way: (c) => way(c.translations, c.from, c.to),
};
function answer(c) {
  if (!Object.hasOwn(answers, c.do)) return `no such thing to do: ${c.do}`;
  try {
    return answers[c.do](c, c.kinds ?? shared.kinds);
  } catch (error) {
    return error instanceof Refused ? error.code : `threw ${error}`;
  }
}

let wrong = 0;
for (const c of cases) {
  const got = canonical(answer(c));
  const wanted = canonical(c.expect ?? null);
  if (got === wanted) continue;
  wrong += 1;
  console.log(`${c.name}\n    got     ${got}\n    wanted  ${wanted}`);
}
console.log(`translation: ${cases.length} cases, ${wrong} different`);
process.exitCode = wrong > 0 || cases.length === 0 ? 1 : 0;
