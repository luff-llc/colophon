// The keys that seal records: how an entry names one, and how a member opens its share.
import { createDecipheriv, createECDH, createHash, createHmac } from "node:crypto";
import { closed, isObject, need } from "./law.mjs";

/** The fields of an epoch in the entry that makes it, of a share, and of one seal in either. */
export const EPOCH = {
  made: ["namespace", "epoch", "seals", "check"], share: ["namespace", "epoch", "seals"],
  seal: ["enc", "ciphertext"], check: "colophon/epoch-check/1", info: "colophon/epoch/3",
};
const NAMESPACE = /^(?=.{1,128}$)[a-z0-9][a-z0-9_]*(\.[a-z0-9][a-z0-9_]*)*$/;
export const isNamespace = (name) => typeof name === "string" && NAMESPACE.test(name);

export const isNamed = (value) => typeof value?.check === "string" && /^[0-9a-f]{64}$/.test(value.check);

/**
 * `made` says whether the entry makes the epoch, which it then names, or shares one. A field this
 * version does not have is malformed, or with a list to put it in, `unknown`, is put there. */
export function readEpoch(value, made, readSeal, unknown) {
  const only = (v, fields) => {
    closed(v, fields, unknown ? Object.keys(v) : []);
    unknown?.push(...Object.keys(v).filter((f) => !fields.includes(f)));
  };
  need(isObject(value) && (made || !Object.hasOwn(value, "check")), "an epoch, and named only where it is made");
  only(value, made ? EPOCH.made : EPOCH.share);
  need(isNamespace(value.namespace), "namespace");
  need(Number.isSafeInteger(value.epoch) && value.epoch >= 1, "epochs start at 1");
  need(!made || isNamed(value), "check");
  need(value.seals !== null && typeof value.seals === "object" && !Array.isArray(value.seals), "seals");
  return Object.entries(value.seals).map(([to, seal]) => {
    need(/^[0-9a-f]{32}$/.test(to), "sealed to a key ID");
    need(isObject(seal), "a seal");
    only(seal, EPOCH.seal);
    return { to, namespace: value.namespace, epoch: value.epoch, ...readSeal(seal) };
  });
}

const checkOf = (library, namespace, epoch, key) =>
  createHash("sha256").update(`${EPOCH.check}\n${library}\n${namespace}\n${epoch}\n`).update(key).digest("hex");

// RFC 9180 base mode: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, one message.
const KEM = Buffer.from("KEM\x00\x10", "latin1");
const SUITE = Buffer.from("HPKE\x00\x10\x00\x01\x00\x02", "latin1");
const hmac = (key, ...parts) => parts.reduce((h, p) => h.update(p), createHmac("sha256", key)).digest();
const extract = (suite, salt, label, ikm) =>
  hmac(salt.length > 0 ? salt : Buffer.alloc(32), "HPKE-v1", suite, label, ikm);
/** At most 32 bytes, so one block. */
const expand = (suite, prk, label, info, length) =>
  hmac(prk, Buffer.from([0, length]), "HPKE-v1", suite, label, info, Buffer.from([1])).subarray(0, length);

function openSeal(ecdh, { enc, ciphertext }, info) {
  const dh = extract(KEM, "", "eae_prk", ecdh.computeSecret(enc));
  const shared = expand(KEM, dh, "shared_secret", Buffer.concat([enc, ecdh.getPublicKey()]), 32);
  const context = Buffer.concat([Buffer.from([0]), extract(SUITE, "", "psk_id_hash", ""), extract(SUITE, "", "info_hash", info)]);
  const secret = extract(SUITE, shared, "secret", "");
  const aead = createDecipheriv("aes-256-gcm", expand(SUITE, secret, "key", context, 32),
    expand(SUITE, secret, "base_nonce", context, 12));
  aead.setAAD(Buffer.from(info));
  aead.setAuthTag(ciphertext.subarray(32));
  try {
    return Buffer.concat([aead.update(ciphertext.subarray(0, 32)), aead.final()]);
  } catch {
    return undefined;
  }
}

/** The key of an epoch, from the first share sent to `member` that holds the one the epoch names. */
export function openEpoch(s, { member, agreement, namespace, epoch }) {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(agreement, "base64"));
  const info = `${EPOCH.info}\n${s.library.slice(0, 32)}\n${namespace}\n${epoch}\n${member}`;
  return s.sent.filter((x) => x.to === member && x.namespace === namespace && x.epoch === epoch)
    .map((seal) => openSeal(ecdh, seal, info))
    .find((key) => key && checkOf(s.library, namespace, epoch, key) === s.epochs[namespace][epoch - 1]);
}
