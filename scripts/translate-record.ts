// A test tool for spec/colophon/chains/translations.yaml: `colophon` installs translations and has no
// command that applies one. Both readers of conformance/translation answer, and have to agree.
//   bun scripts/translate-record.ts read  DOCUMENT FROM TO RECORD
//   bun scripts/translate-record.ts write DOCUMENT FROM TO RECORD CHANGE
// Each argument is JSON as `colophon` gave it: the installed document, the two kinds, the record.
// The Rust reader is the example `answer` of colophon-translate, named by COLOPHON_TRANSLATE_READER.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Refused, write } from "../conformance/translation/reader.mjs";

const [verb, ...given] = Bun.argv.slice(2);
if (given.length !== (verb === "write" ? 5 : 4) || !["read", "write"].includes(verb))
  throw Error("translate-record: read|write DOCUMENT FROM TO RECORD [CHANGE]");
const [document, from, to, { id, value, updated }, change] = given.map((text) => JSON.parse(text));
const reader = process.env.COLOPHON_TRANSLATE_READER;
if (!reader) throw Error("translate-record: COLOPHON_TRANSLATE_READER names no reader");

const about = {
  translations: [document],
  kinds: {
    [`${document.from.namespace}/${from.name}`]: from,
    [`${document.to.namespace}/${to.name}`]: to,
  },
};
const cases = [
  { name: "install", do: "install", ...about },
  { name: verb, do: verb, ...about, record: { id, value, operation: updated.operation }, change },
].map((c) => {
  const rust = Bun.spawnSync([reader], { stdin: Buffer.from(JSON.stringify(c)) });
  if (rust.exitCode !== 0) throw Error(`the Rust reader: ${rust.stderr}`);
  return { ...c, expect: JSON.parse(rust.stdout.toString()) };
});

// The JavaScript reader's own runner compares: it fails where an answer differs.
const dir = mkdtempSync(join(tmpdir(), "colophon-translate."));
try {
  const file = join(dir, "cases");
  writeFileSync(file, cases.map((c) => JSON.stringify(c)).join("\n"));
  const run = join(import.meta.dir, "../conformance/translation/run.mjs");
  const js = Bun.spawnSync([process.execPath, run, file]);
  if (js.exitCode !== 0) throw Error(`the readers differ: ${js.stdout}${js.stderr}`);
} finally {
  rmSync(dir, { recursive: true });
}

/** Which of the reader's checks said no: the answer both readers share is only one word. */
function why() {
  if (verb !== "write") return undefined;
  const c = cases[1];
  try {
    write(c.translations, c.kinds, c.record, c.change);
  } catch (error) {
    if (error instanceof Refused) return error.message.slice(`${error.code}: `.length);
    throw error;
  }
}

const [installed, { expect }] = cases;
if (typeof installed.expect === "string") throw Error(`not a translation of these kinds: ${installed.expect}`);
if (typeof expect === "string") {
  console.log(JSON.stringify({ ok: false, reason: expect, why: why() }));
  process.exitCode = 3;
} else {
  // `payload` is what `colophon write` takes: the fields to write, with the record's id.
  const payload = verb === "write" ? { payload: JSON.stringify({ id, ...expect.write }) } : {};
  console.log(JSON.stringify({ ok: true, ...expect, ...payload }));
}
