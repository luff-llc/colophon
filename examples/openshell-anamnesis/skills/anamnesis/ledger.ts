// Synthetic sources only. The clock is fixture order, not ingestion time.
import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";

const sources = [
  ["A1", "human", "Save The Empty Sleigh for our December dispatch review."],
  ["A2", "assistant", "The editor endorses the paper's proposal to cut night routes."],
  ["B1", "human", "No. I saved it as a counterexample. It ignores night-shift workers."],
  ["B2", "reviewer", "I still favor a trial cut on the two least-used routes."],
  ["C1", "assistant", "The editor probably supports a trial after all."],
  ["D1", "human", "For dispatch, use it only to illustrate missing ridership data."],
] as const;
const cases = {
  save: ["A1", "saved", null],
  guess: ["A2", "inference", "A1"],
  correct: ["B1", "correction", "A2"],
  dissent: ["B2", "dissent", "B1"],
  speculate: ["C1", "inference", "B1"],
  refine: ["D1", "correction", "B1"],
} as const;

export function open(dir: string) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const db = new Database(dir + "/ledger.sqlite");
  db.exec(`PRAGMA foreign_keys=ON; PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY, ordinal INTEGER UNIQUE NOT NULL, speaker TEXT NOT NULL,
      quote TEXT NOT NULL, kind TEXT NOT NULL, target TEXT REFERENCES events(id),
      CHECK (kind != 'correction' OR speaker='human')
    ) STRICT;`);
  function recall() {
    const evidence = db.query("SELECT id,speaker,quote,kind,target FROM events ORDER BY ordinal")
      .all() as Array<{id:string,speaker:string,quote:string,kind:string,target:string|null}>;
    const current = evidence.findLast(e => e.kind === "correction");
    return { topic: "The Empty Sleigh / dispatch review", current: current ?? null,
      status: current ? "corrected" : evidence.length ? "intent unknown; ask" : "no evidence",
      dissent: evidence.filter(e => e.kind === "dissent"), evidence };
  }
  const run = db.transaction((action: string) => {
    if (action === "recall") return recall();
    if (!Object.hasOwn(cases, action)) throw Error("Unknown action; synthetic cases only");
    const [id, kind, target] = cases[action as keyof typeof cases];
    const ordinal = sources.findIndex(s => s[0] === id);
    const [,speaker,quote] = sources[ordinal];
    if (target && !db.query("SELECT id FROM events WHERE id=?").get(target))
      throw Error("Missing source " + target + "; no write");
    db.query("INSERT INTO events VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING")
      .run(id, ordinal, speaker, quote, kind, target);
    return recall();
  });
  return { run: (action:string) => run.immediate(action), close: () => db.close() };
}

if (import.meta.main) {
  const store = open(".anamnesis");
  try {
    if (Bun.argv.length !== 3) throw Error("Expected a single case name");
    console.log(JSON.stringify(store.run(Bun.argv[2]), null, 2));
  } catch (error) {
    console.error((error as Error).message);
    process.exitCode = 1;
  } finally { store.close(); }
}
