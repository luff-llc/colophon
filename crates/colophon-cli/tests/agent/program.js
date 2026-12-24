// A stand-in for a model: answers a garden job on standard input, or as a signed webhook with --serve.
// Synthetic, and always the same, so that the test checks the rules and not the wording.
function answer(job) {
  const [fern, basil] = ["Fern", "Basil"].map((name) => job.records.plant.find((p) => p.name === name));
  const water = (p) => ({ kind: "plant", record: p.id, is: { name: p.name }, set: { watered: true }, label: `${p.name}: watered` });
  if (!job.request) return { reply: "", changes: [{ ...water(basil), why: "You water it every Thursday." }] };
  if (!job.request.text) return { reply: "", changes: [{ kind: "chore", set: { title: "Look at the plant" }, label: "Look at the plant", quote: "plant" }] };
  if (job.request.text === "be silent") return "nothing";
  return {
    reply: "The basil is repotted. Shall I?",
    changes: [
      { ...water(fern), quote: "watered the fern" },
      { kind: "chore", set: { title: "Repot the basil" }, label: "Repot the basil", why: "It has outgrown its pot." },
      { kind: "chore", set: { done: true }, label: "A chore with no title", why: "A mistake the app must catch." },
      { kind: "plant", record: fern.id, is: { name: "Basil" }, set: { place: "bin" }, label: "Mixed up", quote: "watered the fern" },
    ],
  };
}

if (process.argv[2] === "--serve") {
  const key = Buffer.from(process.argv[3].slice("whsec_".length), "base64");
  const heard = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json(heard);
      const body = await request.text();
      const signed = `${request.headers.get("webhook-id")}.${request.headers.get("webhook-timestamp")}.${body}`;
      const want = `v1,${new Bun.CryptoHasher("sha256", key).update(signed).digest("base64")}`;
      if (request.headers.get("webhook-signature") !== want) return new Response("bad signature", { status: 401 });
      const event = JSON.parse(body);
      heard.push(event);
      return new URL(request.url).pathname === "/wake" ? new Response(null, { status: 202 }) : Response.json(answer(event.data));
    },
  });
  console.log(server.port);
} else {
  console.log(JSON.stringify(answer(JSON.parse(await Bun.stdin.text()))));
}
