// The secrets that recover a library: keys made from bytes, the ways into a vault, and the
// pairing that moves a seed. Written from spec/colophon-0.5.md §7 and §8.3.
import { createDecipheriv, createECDH, createHash, createHmac, createPublicKey, hkdfSync } from "node:crypto";

const b64 = (b) => b.toString("base64");
const sha = (...parts) => parts.reduce((h, p) => h.update(p), createHash("sha256")).digest();
export const keyId = (point) => sha(point).toString("hex").slice(0, 32);

/** Why nothing is opened, in the format's words. */
export class Not extends Error {}
const need = (ok, result) => {
  if (!ok) throw new Not(result);
};
const LOCKED = "refused:vaultLocked";

const text = (s) => Buffer.from(s, "utf8");
const derive = (secret, salt, info) => Buffer.from(hkdfSync("sha256", secret, salt, info, 32));

/** The order of P-256: a scalar is from 1 to one below it. */
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const isScalar = (b) => ((n) => n > 0n && n < ORDER)(BigInt(`0x${b.toString("hex")}`));

/** §7.5: the first valid scalar signs, the next one agrees. */
export function scalars(seed, many = 2) {
  const found = [];
  for (let counter = 0n; found.length < many; counter++) {
    const info = Buffer.alloc(8);
    info.writeBigUInt64BE(counter);
    const scalar = derive(seed, "colophon/entropy/3", info);
    if (isScalar(scalar)) found.push(scalar);
  }
  return found;
}
const pointOf = (scalar) => {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(scalar);
  return ecdh.getPublicKey();
};
const LABELS = { __proto__: null, vault: "colophon/vault/4", kit: "colophon/recovery/3" };
/** The two keys of a software identity, of a recovery kit or of a vault, from its 32 bytes. */
export function identity(kind, seed) {
  const [signs, agrees] = scalars(LABELS[kind] ? derive(seed, LABELS[kind], "identity") : seed);
  return { signs, agrees, signing: pointOf(signs), agreement: pointOf(agrees) };
}

// RFC 9180, base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, one message.
const hmac = (key, ...parts) => parts.reduce((h, p) => h.update(p), createHmac("sha256", key)).digest();
const labelled = (suite) => ({
  extract: (salt, label, ikm) => hmac(salt ?? Buffer.alloc(32), "HPKE-v1", suite, label, ikm),
  expand: (prk, label, info, length) =>
    hmac(prk, Buffer.from([0, length]), "HPKE-v1", suite, label, info, Buffer.from([1])).subarray(0, length),
});
const KEM = labelled(Buffer.from("KEM\x00\x10", "latin1"));
const HPKE = labelled(Buffer.from("HPKE\x00\x10\x00\x01\x00\x02", "latin1"));

function decrypt(key, nonce, sealed, aad) {
  const aead = createDecipheriv("aes-256-gcm", key, nonce);
  aead.setAAD(aad);
  aead.setAuthTag(sealed.subarray(-16));
  try {
    return Buffer.concat([aead.update(sealed.subarray(0, -16)), aead.final()]);
  } catch {
    throw new Not(LOCKED);
  }
}
function unseal(scalar, { enc, ciphertext }, info) {
  const [point, sealed] = [enc, ciphertext].map((v) => Buffer.from(v, "base64"));
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(scalar);
  const shared = KEM.expand(KEM.extract(undefined, "eae_prk", ecdh.computeSecret(point)), "shared_secret",
    Buffer.concat([point, ecdh.getPublicKey()]), 32);
  const context = Buffer.concat([Buffer.from([0]), HPKE.extract(undefined, "psk_id_hash", ""), HPKE.extract(undefined, "info_hash", info)]);
  const secret = HPKE.extract(shared, "secret", "");
  return decrypt(HPKE.expand(secret, "key", context, 32), HPKE.expand(secret, "base_nonce", context, 12), sealed, info);
}

/** §7.1: what was opened is the vault's seed only if both of the vault's keys come out of it. */
function isSeedOf(plain, vault) {
  need(plain.length === 32, LOCKED);
  const made = identity("vault", plain);
  need(b64(made.signing) === vault.signing && b64(made.agreement) === vault.agreement, LOCKED);
  return plain;
}
const idOf = (vault) => keyId(Buffer.from(vault.signing, "base64"));

/** §7.2: the seed, through one slot. `secrets` has what each of its keys gives, in the slot's order:
 *  `{agrees}`, the scalar it agrees with, or `{prf}`, what the passkey answers to the salt. */
export function openSlot(slot, vault, secrets) {
  const id = idOf(vault);
  const whole = text(`colophon/vault-slot/4\n${id}\n${slot.kind}\n${slot.controllers.join(",")}`);
  const one = (way, i, info, plain) => {
    if (way.kind === "sealed") {
      need(secrets[i]?.agrees, LOCKED);
      return unseal(secrets[i].agrees, way.sealed, info);
    }
    need(secrets[i]?.prf, LOCKED);
    return plain(derive(secrets[i].prf, Buffer.from(way.salt, "base64"), info));
  };
  const unbox = (key) => ((box) => decrypt(key, box.subarray(0, 12), box.subarray(12), whole))(Buffer.from(slot.box, "base64"));
  if (slot.kind !== "combined") return isSeedOf(one(slot, 0, whole, unbox), vault);
  const parts = slot.parts.map((part, i) =>
    one(part, i, text(`colophon/vault-part/4\n${id}\n${i}\n${part.kind}\n${slot.controllers[i]}`), (key) => key));
  need(parts.every((p) => p.length === 32), LOCKED);
  return isSeedOf(unbox(derive(Buffer.concat(parts), "", whole)), vault);
}

/** §8.3: the seed of the vault before, sealed to the vault that took its place. */
export const openPrevious = (sealed, seed, before) => {
  const now = identity("vault", seed);
  return isSeedOf(unseal(now.agrees, sealed, text(`colophon/vault-previous/5\n${keyId(now.signing)}\n${idOf(before)}`)), before);
};

/** §11.1: the key of an epoch, sealed to the vault in the entry that makes it. */
export function openEpochOfVault(library, epoch, seed) {
  const { agrees, signing } = identity("vault", seed);
  const to = keyId(signing);
  const key = unseal(agrees, epoch.seals[to], text(`colophon/epoch/3\n${library.slice(0, 32)}\n${epoch.namespace}\n${epoch.epoch}\n${to}`));
  need(sha(`colophon/epoch-check/1\n${library}\n${epoch.namespace}\n${epoch.epoch}\n`, key).toString("hex") === epoch.check, LOCKED);
  return key;
}

const isPoint = (b) => {
  if (b.length !== 65 || b[0] !== 4) return false;
  const part = (from) => b.subarray(from, from + 32).toString("base64url");
  try {
    createPublicKey({ format: "jwk", key: { kty: "EC", crv: "P-256", x: part(1), y: part(33) } });
    return true;
  } catch {
    return false;
  }
};

/** §7.3: what the joining side commits to, and the six digits both sides show. */
export const commitment = (account, e, nB) => sha("colophon/pair/5", account, e, nB).toString("hex");
export const code = (account, e, nA, nB) =>
  String(sha("colophon/pair-code/5", account, e, nA, nB).readUInt32BE(0) % 1_000_000).padStart(6, "0");
/** What the existing side makes of a reveal. */
export function revealed({ account, commitment: held, nA }, e, nB) {
  need(isPoint(e), "malformed");
  need(commitment(account, e, nB) === held, "abort");
  return code(account, e, nA, nB);
}

/** §7.4: the seed on its way to a device that was paired. */
export const openTransfer = (sealed, agrees, { account, nA, nB }, vault) => {
  const e = keyId(pointOf(agrees));
  return isSeedOf(unseal(agrees, sealed, text(`colophon/vault-transfer/5\n${account}\n${e}\n${nA.toString("hex")}${nB.toString("hex")}`)), vault);
};

/** §7.3: the text in a QR code is one spelling of four members, or nothing. */
export function readQr(raw) {
  const got = (() => {
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw));
    } catch {
      throw new Not("malformed");
    }
  })();
  const { account, e, nB, protocol } = got ?? {};
  need([account, e, nB].every((v) => typeof v === "string") && protocol === "colophon/pair-qr/5" && /^[0-9a-f]{64}$/.test(account), "malformed");
  const [point, nonce] = [e, nB].map((v) => Buffer.from(v, "base64"));
  need(isPoint(point) && nonce.length === 32, "malformed");
  // The one spelling: nothing else in it, nothing twice, nothing in another order or another base64.
  const only = `{"account":"${account}","e":"${b64(point)}","nB":"${b64(nonce)}","protocol":"${protocol}"}`;
  need(text(only).equals(raw), "malformed");
  return { account, e: b64(point), nB: b64(nonce) };
}

/** §11.2: a record under its epoch's key. */
export function openRecord(env, keys) {
  const h = JSON.parse(Buffer.from(env.body, "base64"));
  const key = keys.get(`${h.namespace}/${h.epoch}`);
  if (!key) return undefined;
  const { nonce, ciphertext, live: _, ...aad } = h;
  const sorted = Object.fromEntries(Object.keys(aad).sort().map((f) => [f, aad[f]]));
  return JSON.parse(decrypt(key, Buffer.from(nonce, "base64"), Buffer.from(ciphertext, "base64"), text(JSON.stringify(sorted))));
}

/** The epochs' keys that one key alone gets from a library's own files, by section and epoch: in
 *  through its slot of whichever vault has one, and back through the vaults before. `last` is how
 *  many of the last vaults its slots are looked for in. */
export function keysAlone(entries, key, gives, last = Infinity) {
  const bodies = entries.map((e) => Buffer.from(e.body, "base64"));
  const read = bodies.map((b) => JSON.parse(b));
  const library = sha(bodies[0]).toString("hex");
  const vaults = [];
  for (const e of read) {
    if (e.kind === "genesis") vaults.push({ vault: e.keyring.vault, slots: e.keyring.slots });
    if (e.kind === "vault") vaults.push(e);
  }
  const seeds = new Map();
  vaults.forEach(({ vault, slots }, at) => {
    const mine = slots.find((s) => s.controllers.length === 1 && s.controllers[0] === key);
    if (!mine || at < vaults.length - last) return;
    let seed = openSlot(mine, vault, [gives(mine)]);
    seeds.set(idOf(vault), seed);
    for (let i = at; i > 0 && vaults[i].previousVault; i--) {
      seed = openPrevious(vaults[i].previousVault, seed, vaults[i - 1].vault);
      seeds.set(idOf(vaults[i - 1].vault), seed);
    }
  });
  const keys = new Map();
  for (const epoch of read.flatMap((e) => e.epochs ?? []))
    for (const [to, seed] of seeds)
      if (epoch.seals[to]) keys.set(`${epoch.namespace}/${epoch.epoch}`, openEpochOfVault(library, epoch, seed));
  return { library, keys };
}
/** What one key alone reads of a library. */
export const readAlone = ({ entries, records }, key, gives, last) => {
  const { keys } = keysAlone(entries, key, gives, last);
  return records.map((r) => openRecord(r, keys)).filter(Boolean);
};
