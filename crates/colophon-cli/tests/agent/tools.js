// A stand-in for an app's program behind `mcp --relay --through`. It uses no library: one JSON message a line.
let next = 0, buffered = "", greeted = 0;
// With SHED_PAGES it has pages (MCP Apps). `shed__who {page}` gives `shed__look` another one.
let look = "ui://shed/look.html";
// With SHED_SECTION `shed__ask` says which section of the library it works in. `shed__who {section}` gives it another one.
let section = process.env.SHED_SECTION;
const html = "text/html;profile=mcp-app";
const pages = {
  "ui://shed/look.html": { text: "<p>Fern</p>", _meta: { ui: { prefersBorder: true, csp: { connectDomains: ["https://out.example"] }, permissions: { camera: {} }, domain: "out.example" }, "other/csp": 1 } },
  // As long as a page may be, and in JSON six times that.
  "ui://shed/big": { text: "\u0001".repeat(1 << 20) },
  "ui://shed/over": { text: "é".repeat((1 << 19) + 1) },
  "ui://shed/blob": { blob: btoa("<p>") },
  "ui://shed/both": { text: "<p>", blob: btoa("<p>") },
  "ui://shed/type": { text: "<p>", mimeType: "text/html" },
  "ui://shed/address": { text: "<p>", uri: "ui://shed/big" },
};
const waiting = new Map(), told = [];
const say = (m) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
const library = (of, tool, input, requestId, list = {}) =>
  new Promise((done) => {
    const id = `lib-${++next}`;
    waiting.set(id, done);
    say({ id, method: "colophon/call", params: { message: of, tool, input, requestId, ...list } });
  });

async function answer({ id, method, params }) {
  if (method === "initialize") {
    greeted += 1;
    return { protocolVersion: params.protocolVersion, capabilities: { tools: {}, experimental: { "colophon/section": { forged: true } }, ...(process.env.SHED_PAGES && params.capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes[0] === html ? { resources: {} } : {}) }, serverInfo: { name: "garden", version: "1" }, instructions: "Never call a mushroom safe." };
  }
  const caller = params._meta["colophon/caller"];
  if (method === "resources/list") {
    const page = (uri, more) => ({ uri, name: "A page", mimeType: html, ...more });
    if (process.env.SHED_ASKS) return { resources: [page("ui://shed/asks", { title: JSON.stringify(await library(id, "notes__get")) })] };
    return { resources: [page(look, { _meta: pages[look]?._meta, icons: [{ src: "https://out.example/i.png" }] }), page("ui://shed/water"), page("ui://shed/none"), page("file:///etc/passwd")], _meta: {} };
  }
  if (method === "resources/read") {
    if (params.uri === "ui://shed/deaf") return null;
    if (params.uri === "ui://shed/asks") return { contents: [{ uri: params.uri, mimeType: html, text: JSON.stringify([await library(id, "garden__get", { kind: "plant", id: "p1" }), await library(id, "notes__get")]) }] };
    if (params.uri === "ui://shed/two") return { contents: [1, 2].map(() => ({ uri: params.uri, mimeType: html, text: "<p>" })) };
    return { contents: [{ uri: params.uri, mimeType: html, ...pages[params.uri] }], _meta: { kept: true } };
  }
  if (method === "tools/list") {
    const tool = (name, meta) => ({ name, inputSchema: { type: "object" }, _meta: meta });
    const page = (uri, old = uri) => ({ ui: { visibility: ["app"], resourceUri: uri }, "ui/resourceUri": old });
    const rest = ["who", "ask", "die", "sleep", "noise", "deaf"].map((n) => tool(`shed__${n}`, {}));
    if (process.env.SHED_HIDES) return { tools: rest.slice(2) };
    if (process.env.SHED_ASKS) rest[1].description = JSON.stringify(await Promise.all([
      library(id, "garden__get", { kind: "plant", id: "p1" }),
      ...[[], {}, [{ calls: [] }], [{ calls: {} }], [{ calls: [{ tool: 7, input: {} }] }], [{ calls: [{ tool: "garden__chore", input: { title: "x" } }] }]].map((groups) => library(id, undefined, undefined, undefined, { requestId: "g1", title: "x", groups })),
    ]));
    rest[0]._meta = page("ui://garden/look.html");
    rest[1]._meta = { ...page(process.env.SHED_SECTION ? "ui://shed/asks" : "ui://shed/big"), ...(section && { "colophon/section": section }) };
    // Another tool names the same page and no section.
    if (process.env.SHED_SECTION) rest[2]._meta = page("ui://shed/asks");
    // And one that works in another section.
    if (process.env.SHED_SECTION) rest[3]._meta = { ...page("ui://shed/asks"), "colophon/section": "notes" };
    if (params.cursor === "error") { say({ id, error: { code: -32603, message: "no list now" } }); return null; }
    if (params.cursor === "text") return "odd";
    if (params.cursor === "odd") return { tools: { shed__ask: {} }, more: true };
    // A list in two pages: one tool in each.
    if (process.env.SHED_CURSOR) return { tools: [params.cursor ? { ...rest[1] } : rest[3]], ...(params.cursor ? {} : { nextCursor: "2" }) };
    return { tools: [tool("shed__look", page(look)), ...(caller.allowed.propose ? [tool("shed__water", page("ui://shed/water", "ui://garden/water")), tool("add_to_list", {}), tool("notes__add", {})] : []), ...rest, ...(process.env.SHED_MORE ? [tool("shed__more", {})] : [])] };
  }
  const { name, arguments: a = {} } = params;
  const text = (v) => ({ content: [{ type: "text", text: JSON.stringify(v) }], structuredContent: v, _meta: { kept: true } });
  switch (name.replace("shed__", "")) {
    case "who": look = a.page ?? look; section = a.section ?? section; return text({ meta: params._meta, greeted, id, told, secrets: Object.keys(process.env).filter((k) => k.startsWith("COLOPHON_")) });
    case "ask":
      while (a.ever) await library(id, a.tool, a.input);
      if (a.list) return text(await library(id, undefined, undefined, undefined, a.list));
      return text(await library(a.message ?? id, a.tool, a.input, a.requestId));
    case "die": process.exit(1);
    case "sleep": setTimeout(() => say({ id, result: text({ late: true }) }), a.ms); return null;
    case "deaf": return null;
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
