// The files of a library, from the rule in files.json: which chunks make one, how a chunk is sealed,
// and when a reader may say that it has the file. The way in is the recovery kit alone.
import { createDecipheriv } from "node:crypto";
import { readFile, sha } from "../verifier/history.mjs";
import { canonical } from "../verifier/law.mjs";
import { identity, keysAlone, openRecord } from "./secrets.mjs";

/** Chunk `at` of a manifest, or undefined where the bytes are not that chunk. */
function openChunk({ library, namespace, key }, manifest, at, sealed) {
  const { path, digest, size, nonce } = manifest.chunks[at];
  if (path !== `blobs/${sha(sealed)}` || sealed.length < 16) return undefined;
  const aead = createDecipheriv("aes-256-gcm", key, Buffer.from(nonce));
  aead.setAAD(Buffer.from(canonical(["colophon/blob/1", library.slice(0, 32), namespace, manifest.epoch, manifest.upload, at])));
  aead.setAuthTag(sealed.subarray(-16));
  try {
    const plain = Buffer.concat([aead.update(sealed.subarray(0, -16)), aead.final()]);
    return plain.length === size && sha(plain) === digest ? plain : undefined;
  } catch {
    return undefined;
  }
}

/** The bytes of a file in base64, or "missing" or "invalid", by the first chunk that is not good. */
function readWhole(place, payload, chunks) {
  const { manifest } = payload;
  const parts = [];
  for (const [at, { path }] of manifest.chunks.entries()) {
    if (!Object.hasOwn(chunks, path)) return "missing";
    const plain = openChunk(place, manifest, at, Buffer.from(chunks[path], "base64"));
    if (!plain) return "invalid";
    parts.push(plain);
  }
  const whole = Buffer.concat(parts);
  const { digest, size } = manifest.descriptor;
  return whole.length === size && sha(whole) === digest ? { bytes: whole.toString("base64") } : "invalid";
}

/** Answers files.json; how many files. */
export function files(c, expectSame) {
  const { agrees } = identity("kit", Buffer.from(c.kit.seed, "hex"));
  const { library, keys } = keysAlone(c.entries, c.kit.key, () => ({ agrees }));
  const published = new Map();
  for (const { kind, payload } of c.records.map((r) => openRecord(r, keys)).filter((r) => r?.kind === "colophon.blobPublish")) {
    readFile(kind, payload);
    published.set(payload.manifest.descriptor.digest, payload);
  }
  for (const { why, digest, says } of c.files) {
    const payload = published.get(digest);
    const key = payload && keys.get(`${c.namespace}/${payload.manifest.epoch}`);
    expectSame(`files: ${why}`, key ? readWhole({ library, namespace: c.namespace, key }, payload, c.chunks) : "no such file", says);
  }
  // Every nonce is the one the rule names, but where the case changed it or the upload.
  const named = ({ upload, chunks }) => chunks.every(({ nonce }, at) => sha(canonical([upload, at])).startsWith(Buffer.from(nonce).toString("hex")));
  const others = c.files.filter(({ digest }) => !named(published.get(digest).manifest)).map(({ why }) => why);
  expectSame("files: nonces", others, ["two chunks in the other order", "a chunk of another upload", "a chunk under another nonce"]);
  return c.files.length;
}
