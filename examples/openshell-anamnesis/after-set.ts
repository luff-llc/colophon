// After `openshell policy set` with a narrowed policy: the removed tool is refused, a kept one works.
const url = "http://host.openshell.internal:7411/mcp";
const token = process.env.COLOPHON_TOOLS_TOKEN ?? "";
let id = 0;
async function call(name: string, args: unknown) {
  const r = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name, arguments: args } }),
  });
  await r.text();
  return r.status;
}
const removed = await call("reading.saved__items", {});
const kept = await call("notes__notes", {});
console.log(`${removed === 403 && kept === 200 ? "PASS" : "FAIL"} e.narrowed policy applied: reading.saved__items now ${removed}, notes__notes still ${kept}`);
process.exit(removed === 403 && kept === 200 ? 0 : 1);
