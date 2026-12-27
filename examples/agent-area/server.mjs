// A small app behind `colophon mcp --relay <origin> --through "node server.mjs"`: links from a chat, with an agent area,
// a card (MCP Apps) and a showcase. It holds no key and stores nothing. `node server.mjs --page` prints the page alone.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const colophon = process.env.AGENT_AREA_COLOPHON ?? "colophon";
const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const cases = "../../crates/colophon-agent/conformance/";
/** The rules are Colophon's. In Swift, Kotlin and JavaScript with the SDK this is `agentRule`. */
const rule = (name, input) =>
  JSON.parse(execFileSync(colophon, ["--json", "agent", "rule", name, "-"], { input: JSON.stringify(input), encoding: "utf8", stdio: ["pipe", "pipe", "inherit"] }));

const links = JSON.parse(read(`${cases}area-links.json`));
// In a chat the area has two more: one call opens the card with a whole list (`card`), and one looks at it.
const { library, controls: { show_links, look } } = JSON.parse(read(`${cases}area-reading.json`));
Object.assign(links, { library, controls: { ...links.controls, show_links, look } });
links.controls.add_link.inputs = show_links.inputs[0].of;

function page(live) {
  const flow = (short, name) => {
    const area = JSON.parse(read(`${cases}area-${name}.json`));
    const show = rule("play", { area, showcase: JSON.parse(read(`${cases}showcase-${name}.json`)) });
    // What the rule says when the agent calls each action, with an input the showcase used.
    const tries = Object.entries(area.controls).map(([action, { label }]) => {
      const input = show.frames.find((f) => f.action === action)?.input ?? {};
      return { label, answer: rule("press", { area, by: "agent", action, input }) };
    });
    return { short, area, show, tries };
  };
  const data = { live, flows: [flow("Save links", "links"), ...(live ? [] : [flow("Shopping list", "list")])], ...(live ? {} : { yes: oneYes() }) };
  // `<` could end the script the data stands in.
  return read("page.html").replace("/*DATA*/ null /*END*/", () => JSON.stringify(data).replaceAll("<", "\\u003c"));
}

/** A card of changes, and for every way to tick it what `accept` says and what then became of each change. */
function oneYes() {
  const field = (type) => ({ type });
  const kinds = [
    { name: "item", version: 1, fields: { name: field("string"), count: field("integer"), removed: field("boolean") } },
    // Once an order is picked up, that stays so: the app's own rule, so a yes to it can't be undone.
    { name: "order", version: 1, fields: { shop: field("string"), pickedUp: field("boolean"), removed: field("boolean") }, rules: { once: ["pickedUp"] } },
  ];
  const records = { item: { milk: { name: "Milk", count: 1 } }, order: { o1: { shop: "Corner shop", pickedUp: false } } };
  const changes = {
    0: { form: "offer", kind: "item", id: "milk", label: "Milk: two instead of one", set: { count: 2 }, was: { count: 1 }, why: "Pancakes need more." },
    1: { form: "offer", kind: "item", id: "r1.1", label: "Add flour", set: { name: "Flour" }, quote: "get flour if there is a sale", condition: "if there is a sale" },
    2: { form: "offer", kind: "order", id: "o1", label: "Order: picked up", set: { pickedUp: true }, was: { pickedUp: false } },
  };
  const { card } = rule("changesCard", { id: "r1", changes, kinds });
  const ways = {};
  for (let way = 0; way < 8; way++) {
    const ticked = ["0", "1", "2"].filter((place) => way & (1 << place));
    const answer = rule("accept", { card, changes, kinds, records, ticked });
    const now = structuredClone(records), answers = {};
    for (const place of answer.places ?? []) {
      for (const { kind, fields: { id, ...set } } of rule("take", { changes, place, records: now, kinds })) now[kind][id] = { ...now[kind][id], ...set };
      // An app gives the `answer` record, with who wrote it last. Here the person did, on their phone.
      answers[place] = { answer: "accepted", author: "phone" };
    }
    ways[ticked.join()] = { answer, after: rule("replay", { changes, answers, agents: ["helper"], records: now, kinds }).frames };
  }
  return { card, ways };
}

if (process.argv[2] === "--page") {
  process.stdout.write(page(false));
  process.exit();
}

const address = "ui://links/card.html", html = "text/html;profile=mcp-app";
const card = page(true);
// Saving is only the person's, in the reading app: an area gives no tool for it. The page goes only to the tool that opens
// the card, since a chat app opens a page anew at each call of a tool that names one.
const tools = rule("areaTools", { area: links, page: address });

/** Whoever called, the model or the card: a chat app can't show which, so it is always the agent's call, never the person's. */
const press = (action, input) => rule("press", { area: links, by: "agent", action, input });

/** One list for each chat app, by its pairing. */
const lists = new Map();
const web = (url) => { try { return ["http:", "https:"].includes(new URL(url).protocol); } catch { return false; } };
const wrong = (why) => ({ isError: true, content: [{ type: "text", text: why }] });
const said = (list, words) => {
  const { links, sent, last } = list;
  return { content: [{ type: "text", text: `${words}\n${links.map((l) => `${l.on ? "[x]" : "[ ]"} ${l.id}: ${l.title} ${l.url}`).join("\n")}` }], structuredContent: { links, sent, last } };
};

function use(caller, name, input) {
  const action = name.replace("links__", "");
  const answer = press(action, input);
  if (!answer.ok) return wrong(answer.why === "personOnly" ? "Only the person does that, in the reading app." : `Not done: ${answer.why} ${answer.field ?? ""}`.trim());
  if (action === "show_links") {
    const given = answer.step.input.links;
    if (!given.every((l) => web(l.url))) return wrong("One of these isn't a web address.");
    const list = { links: given.map(({ url, title = url }, i) => ({ id: `l${i + 1}`, url, title, on: true })), sent: 0, last: null, n: 0 };
    lists.set(caller.pairing, list);
    return said(list, "The card is open. Let the person pick and send.");
  }
  const list = lists.get(caller.pairing);
  if (!list) return wrong("There is no card yet. Call links__show_links first.");
  if (action === "look") return said(list, list.sent ? "The list is with the reading app as a suggestion." : "Not sent yet.");
  if (answer.step.does === "suggest" && !caller.allowed.propose) return wrong("This chat app may not suggest anything.");
  if (list.sent) return wrong("This list was sent. Open a new one.");
  const { step } = answer;
  let id;
  if (action === "add_link") {
    if (!web(step.input.url)) return wrong("That isn't a web address.");
    if (list.links.length >= 50) return wrong("The card is full.");
    id = `l${list.links.length + 1}`;
    list.links.push({ id, url: step.input.url, title: step.input.title ?? step.input.url, on: true });
  } else if (action === "tick_link") {
    const link = list.links.find((l) => l.id === step.input.link);
    if (!link) return wrong("There is no such link on the card.");
    ({ id } = link);
    link.on = step.input.on;
  } else if (action === "send") {
    list.sent = list.links.filter((l) => l.on).length;
    if (!list.sent) return wrong("Nothing is ticked.");
    // A real app asks for `colophon/call` with `groups` here (docs/agent-access.md §5.1). This one stores nothing.
  }
  list.last = { n: ++list.n, id, ...step };
  return said(list, action === "send" ? `Suggested ${list.sent}. This is an example: they went nowhere.` : "Done on the card. Nothing is saved.");
}

function answer({ method, params }) {
  if (method === "initialize") return { protocolVersion: params.protocolVersion, capabilities: { tools: {}, resources: {} }, serverInfo: { name: "links", version: "1" } };
  const caller = params?._meta?.["colophon/caller"];
  if (!caller) throw new Error("this didn't come through Colophon");
  if (method === "tools/list") return { tools };
  if (method === "tools/call") return use(caller, params.name, params.arguments ?? {});
  if (method === "resources/list") return { resources: [{ uri: address, name: "Links to save", mimeType: html }] };
  if (method === "resources/read" && params.uri === address) return { contents: [{ uri: address, mimeType: html, text: card, _meta: { ui: { prefersBorder: true } } }] };
  throw new Error(`there is no ${method}`);
}

createInterface({ input: process.stdin }).on("line", (line) => {
  const { id, ...message } = JSON.parse(line);
  if (id === undefined || !message.method) return;
  let out;
  try {
    out = { result: answer(message) };
  } catch (e) {
    out = { error: { code: -32600, message: e.message } };
  }
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, ...out })}\n`);
});
