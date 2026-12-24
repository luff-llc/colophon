// A stand-in for an app's program behind `mcp --relay --through`. It uses no library: one JSON message a line.
let next = 0, buffered = "", greeted = 0;
const waiting = new Map(), told = [];
const say = (m) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
const library = (of, tool, input, requestId) =>
  new Promise((done) => {
    const id = `lib-${++next}`;
    waiting.set(id, done);
    say({ id, method: "colophon/call", params: { for: of, tool, input, requestId } });
  });

async function answer({ id, method, params }) {
  if (method === "initialize") {
    greeted += 1;
    return { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "garden", version: "1" } };
  }
  const caller = params._meta["colophon/caller"];
  if (method === "tools/list") {
    const tool = (name, meta) => ({ name, inputSchema: { type: "object" }, _meta: meta });
    return { tools: [tool("look", { ui: { visibility: ["app"] } }), ...(caller.allowed.propose ? [tool("water", {})] : [])] };
  }
  const { name, arguments: a = {} } = params;
  const text = (v) => ({ content: [{ type: "text", text: JSON.stringify(v) }], structuredContent: v, _meta: { kept: true } });
  switch (name) {
    case "who": return text({ meta: params._meta, greeted, id, told, home: process.env.COLOPHON_HOME ?? null });
    case "ask": return text(await library(a.for ?? id, a.tool, a.input, a.requestId));
    case "die": process.exit(1);
    case "sleep": setTimeout(() => say({ id, result: text({ late: true }) }), a.ms); return null;
    case "noise": process.stdout.write("not a message\n"); return text({ ok: true });
  }
  return text({ ok: false });
}

process.stdin.on("data", async (chunk) => {
  buffered += chunk;
  const lines = buffered.split("\n");
  buffered = lines.pop();
  for (const line of lines) {
    const m = JSON.parse(line);
    if (m.method && m.id === undefined) told.push(m);
    else if (m.method) answer(m).then((result) => result && say({ id: m.id, result }));
    else { waiting.get(m.id)?.(m.error ? { error: m.error.message } : m.result); waiting.delete(m.id); }
  }
});
