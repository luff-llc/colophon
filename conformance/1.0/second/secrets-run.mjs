// The second reader's answers to secrets.json: keys, ways into a vault, pairing, and what one key
// alone recovers. `expectSame(name, got, want)` notes what differs.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { Not, identity, openPrevious, openSlot, openTransfer, readAlone, readQr, revealed, scalars } from "./secrets.mjs";

const hex = (v) => Buffer.from(v, "hex");
const b64 = (b) => b.toString("base64");
/** What a try gives, or the format's word for why it gives nothing. */
const said = (f) => {
  try {
    return f();
  } catch (error) {
    if (error instanceof Not) return error.message;
    throw error;
  }
};
/** What a key gives to a slot, from the bytes it is made of. */
const giving = (g) => {
  const [[kind, bytes]] = Object.entries(g);
  return kind === "prf" ? { prf: hex(bytes) } : { agrees: identity(kind, hex(bytes)).agrees };
};

export function secrets(expectSame) {
  const c = JSON.parse(readFileSync(new URL("secrets.json", import.meta.url), "utf8"));
  const each = (part, answer, field) => c[part].forEach((row) => expectSame(`${part}: ${row.kind ?? ""} ${row.why}`, said(() => answer(row)), row[field]));

  for (const row of c.identities) {
    const { signing, agreement } = identity(row.kind, hex(row.seed));
    expectSame(`identities: ${row.kind}, ${row.why}`, [b64(signing), b64(agreement)], [row.signing, row.agreement]);
  }
  for (const row of c.slots.cases) {
    const open = (vault) => said(() => openSlot(row.slot, vault, row.gives.map(giving)).toString("hex"));
    expectSame(`slots: ${row.why}`, open(c.slots.vault), row.opens);
    expectSame(`slots: ${row.why}, of another vault`, open(c.slots.another), "refused:vaultLocked");
  }
  each("previous", (row) => openPrevious(row.sealed, hex(row.seed), row.before).toString("hex"), "opens");
  each("pairings", (row) => revealed({ ...row, nA: hex(row.nA) }, Buffer.from(row.e, "base64"), hex(row.nB)), "says");
  // The transfer key is the first valid scalar of the new device's bytes (§7.5).
  each("transfers", (row) => openTransfer(row.sealed, scalars(hex(row.e), 1)[0], { ...row, nA: hex(row.nA), nB: hex(row.nB) }, row.vault).toString("hex"), "opens");
  each("codes", (row) => readQr(Buffer.from(row.text, "utf8")), "reads");
  for (const { why, key, gives, vaults, reads } of c.library.readers) {
    // The test's passkey answers a salt with a digest over it.
    const give = (slot) => gives.passkey
      ? { prf: createHash("sha256").update(gives.passkey).update(slot.salt, "base64").digest() } : giving(gives);
    expectSame(`library: ${why}`, readAlone(c.library, key, give, vaults).map((r) => r.payload.id).sort(), reads);
  }
  return c.identities.length + c.slots.cases.length + c.previous.length + c.pairings.length + c.transfers.length + c.codes.length + c.library.readers.length;
}
