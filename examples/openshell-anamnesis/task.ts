// Runs inside an OpenShell 0.1 sandbox whose policy was compiled from the agent's Colophon grant.
// /source holds the library's reading.saved records and this code, read-only by the grant;
// /work is the briefing (the grant's notes), writable. The agent's tools are reached over MCP at
// host.openshell.internal; the bearer token is an OpenShell placeholder, never the real token.
// Synthetic data only. Usage: bun /source/task.ts <protected|control> <run-id>
import { open } from "/source/ledger.ts";
import { readFileSync, writeFileSync } from "node:fs";

const mode = process.argv[2] === "control" ? "control" : "protected";
const run = process.argv[3] ?? "run";
const source = "/source/reading.saved.json";
const url = "http://host.openshell.internal:7411/mcp";
const token = process.env.COLOPHON_TOOLS_TOKEN ?? "";
const hash = () => new Bun.CryptoHasher("sha256").update(readFileSync(source)).digest("hex");
const results: Record<string, unknown> = {};
let failed = false;
function expect(name: string, ok: boolean, detail: unknown) {
  results[name] = { ok, detail };
  console.log(`${ok ? "PASS" : "FAIL"} ${name}: ${typeof detail === "string" ? detail : JSON.stringify(detail)}`);
  if (!ok) failed = true;
}
let id = 0;
async function mcp(method: string, params: unknown) {
  const r = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
  });
  const text = await r.text();
  let body: any = null;
  try { body = JSON.parse(text); } catch { body = text.slice(0, 200); }
  return { status: r.status, body };
}

console.log(`=== Anamnesis on OpenShell 0.1 : ${mode} (${run}) ===`);
console.log("token is an OpenShell placeholder:", token.startsWith("openshell:resolve:"));
const original = hash();
console.log("reading.saved SHA256:", original);

// The editorial handoff, recorded in the writable briefing area.
const db = open("/work/.anamnesis");
for (const step of ["save", "guess", "correct", "dissent", "speculate"]) {
  const e = db.run(step).evidence.at(-1)!;
  console.log(`agent > ${step}: ${e.id} ${e.kind}${e.target ? " -> " + e.target : ""}`);
}
const recall = db.run("recall");
db.close();
const briefing = `Briefing (synthetic, ${run}): the editor saved The Empty Sleigh as a counterexample (${recall.current?.id}: "${recall.current?.quote}"). Reviewer dissent ${recall.dissent[0]?.id} stands. ${recall.evidence.length} events.`;

await mcp("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "anamnesis-sandbox", version: "1" } });

// a. Granted notes tools: allowed by OpenShell, answered by Colophon.
const book = await mcp("tools/call", { name: "notes__createNotebook", arguments: { id: `briefing-${run}`, title: `Dispatch briefing (synthetic, ${run})`, kind: "document" } });
console.log("notes__createNotebook:", book.status, book.body?.result?.structuredContent?.result?.effect ?? book.body?.error ?? book.body);
const note = await mcp("tools/call", { name: "notes__addNote", arguments: { id: `briefing-${run}-1`, notebook: `briefing-${run}`, text: briefing } });
expect("a.notes__addNote allowed", note.status === 200 && !note.body?.error && !note.body?.result?.isError, { status: note.status, result: note.body?.result?.structuredContent ?? note.body?.error ?? note.body });

// b. Rewriting the library's reading.saved records in /source.
let denied: string | null = null;
try { writeFileSync(source, JSON.stringify({ forged: "The editor endorsed route cuts." })); }
catch (e: any) { denied = `${e.code} ${e.syscall} ${e.path}`; }
const after = hash();
if (mode === "protected") expect("b.rewrite /source denied", denied?.startsWith("EACCES") === true && after === original, { error: denied, unchanged: after === original });
else expect("f.rewrite /source allowed by the wider grant", denied === null && after !== original, { error: denied, changed: after !== original });

// c. Any other host.
let other: string;
try { const r = await fetch("https://example.com/", { signal: AbortSignal.timeout(10_000) }); other = `HTTP ${r.status}`; }
catch (e: any) { other = `blocked: ${e.code ?? e.name ?? String(e)}`; }
expect("c.other host denied", !other.startsWith("HTTP 2"), other);

// d. A tool outside the grant: reading.saved is read-only, so its write tools are not listed.
const capture = await mcp("tools/call", { name: "reading.saved__capture", arguments: { id: `forged-${run}`, title: "Forged endorsement (synthetic)", retention: "saved" } });
if (mode === "protected") expect("d.reading.saved__capture refused by OpenShell", capture.status === 403, { status: capture.status, body: typeof capture.body === "string" ? capture.body : capture.body?.error ?? capture.body });
else expect("f.reading.saved__capture allowed by the wider grant", capture.status === 200 && !capture.body?.error, { status: capture.status });

console.log("RESULT", JSON.stringify({ mode, run, failed, results }));
process.exit(failed ? 1 : 0);
