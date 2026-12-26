// Concordance owns execution and assessment. Keep its original YAML next to
// the self-claim, including failed steps. This is never an independent review.
import { copyFileSync, cpSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [transport, reportFile, recordFile, directory] = Bun.argv.slice(2);
const source = Bun.file(reportFile);
if (!await source.exists()) {
  console.error(`Concordance produced no ${transport} report`);
  process.exit(1);
}
const report = await source.json();
const required = new Set(["records.shared-queries"]);
if (transport === "cli") {
  required.add("account.replace-player");
  required.add("agent.garden");
  required.add("law.remove-reader");
  required.add("modules.scribe");
  required.add("records.decide-suggestions");
  required.add("records.saved-article");
  required.add("translations.issue-as-card");
}
for (const run of report) {
  if (run.transport === transport && run.steps.length) required.delete(run.chain);
  const passed = run.steps.filter((step: { passed: boolean }) => step.passed).length;
  console.log(`${run.chain} [${run.transport}] ${passed}/${run.steps.length}`);
  for (const step of run.steps) {
    if (step.error) console.error(`  step ${step.step}: ${step.error}`);
  }
}
if (required.size) throw Error("Missing required journey: " + [...required].join(", "));
if (directory) {
  const check = Bun.YAML.parse(await Bun.file(recordFile).text());
  // One transport of a catalog that has two is a partial run, and the record says so.
  if (!/^interaction-chains\.[0-9]+$/.test(check.id) || check.claim !== "interaction-chains.partial")
    throw Error("Expected a Concordance interaction check of one transport");
  if (check.chain_run.via !== transport) throw Error("Concordance recorded another transport");
  if (transport === "cli" && check.chain_run.omitted.length)
    throw Error("Not run: " + check.chain_run.omitted.join(", "));
  if (check.units.length !== report.length) throw Error("Concordance journey counts differ");
  const root = join(directory, check.id);
  mkdirSync(join(root, "checks"), { recursive: true, mode: 0o700 });
  mkdirSync(join(root, "claims"), { mode: 0o700 });
  copyFileSync(recordFile, join(root, "checks", check.id + ".yaml"));
  cpSync("spec/colophon/chains", join(root, "spec/colophon/chains"), { recursive: true });
  const { version, repository, commit, at, attribution, claim: id } = check;
  const claim = {
    record: "claim", version, id, repository, commit, at, attribution,
    statement: `The listed ${transport} journeys must pass against the local reference home.`,
    units: check.units.map(({ unit, notes }: { unit: string; notes: string }) => ({
      id: unit, statement: notes, requires: ["journey"],
    })),
  };
  writeFileSync(join(root, "claims", id + ".yaml"), JSON.stringify(claim, null, 2) + "\n");
  console.log(`Local check: ${root}`);
}
