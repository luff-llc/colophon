// App Store proofs of purchase for a paid home (operator behaviour, not protocol). An app sends the
// library's proofs (`X-Colophon-Entitlement`: App Store transaction JWS, each optionally followed by
// `~` and its renewal JWS, separated by spaces); the home checks Apple's signature chain itself, the
// product against its table of kinds, expiry and revocation, and that the purchase's
// `appAccountToken` is the library's own (`purchaseToken`), so a purchase made for one library opens
// no other. Design: an app purchase covers its kind of data for the whole library, a rented home
// (checked by luff.works, not here) covers every kind. Ported from luff-mcp-relay's verifier.
// Dependency-free: WebCrypto only.
import { createHash } from 'node:crypto';

/** SHA-256 of Apple Root CA - G3 (DER), from apple.com/certificateauthority. */
export const APPLE_ROOT_G3_SHA256 = '63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179';
const OID_APPLE_LEAF = '2a864886f76364060b01'; // 1.2.840.113635.100.6.11.1
const OID_APPLE_INTERMEDIATE = '2a864886f76364060201'; // 1.2.840.113635.100.6.2.1
const MAX_PROOFS = 8;

const fromB64url = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const hex = (bytes) => Buffer.from(bytes).toString('hex');

/** The `appAccountToken` an app sets on a purchase for `library`: the first 16 bytes of
 * SHA-256("luff-library:" + library), as a lower-case UUID. */
export function purchaseToken(library) {
  const h = createHash('sha256').update(`luff-library:${library}`).digest('hex').slice(0, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function derAt(bytes, start) {
  const tag = bytes[start];
  let length = bytes[start + 1];
  let header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count < 1 || count > 4) throw new Error('der');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start + 2 + i];
    header += count;
  }
  if (start + header + length > bytes.length) throw new Error('der');
  return { tag, start, header, length };
}
function derChildren(bytes, node) {
  const out = [];
  let offset = node.start + node.header;
  const end = offset + node.length;
  while (offset < end) { const c = derAt(bytes, offset); out.push(c); offset = c.start + c.header + c.length; }
  return out;
}
const derValue = (b, n) => b.slice(n.start + n.header, n.start + n.header + n.length);
const derWhole = (b, n) => b.slice(n.start, n.start + n.header + n.length);
function derTime(b, n) {
  const text = new TextDecoder().decode(derValue(b, n));
  const full = n.tag === 0x17 ? (Number(text.slice(0, 2)) < 50 ? '20' : '19') + text : text;
  return Date.UTC(Number(full.slice(0, 4)), Number(full.slice(4, 6)) - 1, Number(full.slice(6, 8)),
    Number(full.slice(8, 10)), Number(full.slice(10, 12)), Number(full.slice(12, 14)));
}
function parseCertificate(der) {
  const root = derAt(der, 0);
  const [tbsNode, algorithm, signatureNode] = derChildren(der, root);
  const fields = derChildren(der, tbsNode);
  const offset = fields[0].tag === 0xa0 ? 1 : 0;
  const validity = derChildren(der, fields[offset + 3]);
  const spkiNode = fields[offset + 5];
  const curveOID = hex(derValue(der, derChildren(der, derChildren(der, spkiNode)[0])[1]));
  const algorithmOID = hex(derValue(der, derChildren(der, algorithm)[0]));
  const signatureHash = algorithmOID === '2a8648ce3d040303' ? 'SHA-384' : algorithmOID === '2a8648ce3d040302' ? 'SHA-256' : null;
  const curve = curveOID === '2b81040022' ? 'P-384' : curveOID === '2a8648ce3d030107' ? 'P-256' : null;
  if (!signatureHash || !curve) throw new Error('alg');
  return { der, tbs: derWhole(der, tbsNode), spki: derWhole(der, spkiNode), signature: derValue(der, signatureNode).slice(1),
    signatureHash, curve, notBefore: derTime(der, validity[0]), notAfter: derTime(der, validity[1]) };
}
function rawSignature(der, size) {
  const [r, s] = derChildren(der, derAt(der, 0)).map((n) => derValue(der, n));
  const fit = (v) => { const t = v.slice(Math.max(0, v.length - size)); const o = new Uint8Array(size); o.set(t, size - t.length); return o; };
  const out = new Uint8Array(size * 2); out.set(fit(r), 0); out.set(fit(s), size); return out;
}
async function issuedBy(child, issuer) {
  const key = await crypto.subtle.importKey('spki', issuer.spki, { name: 'ECDSA', namedCurve: issuer.curve }, false, ['verify']);
  return crypto.subtle.verify({ name: 'ECDSA', hash: child.signatureHash }, key, rawSignature(child.signature, issuer.curve === 'P-384' ? 48 : 32), child.tbs);
}

/** Verifies an App Store signed transaction (or renewal) and returns its payload, or a reason. */
export async function verifyAppStoreJws(jws, { rootSha256 = APPLE_ROOT_G3_SHA256, environments = ['Production', 'Sandbox'] } = {}, now = Date.now()) {
  try {
    const parts = jws.split('.');
    if (parts.length !== 3 || parts.some((p) => !p)) return { reason: 'not a signed transaction' };
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return { reason: 'not an App Store payload' };
    const environment = payload.environment ?? payload.data?.environment;
    if (!environments.includes(environment)) return { reason: 'App Store environment not accepted' };
    if (header.alg !== 'ES256' || !Array.isArray(header.x5c) || header.x5c.length !== 3) return { reason: 'unexpected signature format' };
    const chain = header.x5c.map((c) => parseCertificate(new Uint8Array(Buffer.from(c, 'base64'))));
    const leaf = chain[0];
    if (hex(new Uint8Array(await crypto.subtle.digest('SHA-256', chain[2].der))) !== rootSha256) return { reason: 'not signed by Apple' };
    if (!hex(leaf.der).includes(OID_APPLE_LEAF) || !hex(chain[1].der).includes(OID_APPLE_INTERMEDIATE)) return { reason: 'not an App Store signing certificate' };
    const signedAt = typeof payload.signedDate === 'number' ? payload.signedDate : now;
    if (chain.some((c) => signedAt < c.notBefore || signedAt > c.notAfter)) return { reason: 'certificate not valid when signed' };
    for (let i = 0; i < chain.length; i++) {
      if (!(await issuedBy(chain[i], chain[Math.min(i + 1, chain.length - 1)]))) return { reason: 'certificate chain does not verify' };
    }
    const leafKey = await crypto.subtle.importKey('spki', leaf.spki, { name: 'ECDSA', namedCurve: leaf.curve }, false, ['verify']);
    const signed = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, leafKey, fromB64url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
    if (!signed) return { reason: 'signature does not verify' };
    return { payload };
  } catch {
    return { reason: 'could not read the signed transaction' };
  }
}

/** The kind a product covers, from `products` (product ID prefix -> kind), or null. */
function kindOf(productId, products) {
  if (typeof productId !== 'string') return null;
  for (const [prefix, kind] of Object.entries(products)) if (productId.startsWith(prefix)) return kind;
  return null;
}

/**
 * The kinds of data `header` (the `X-Colophon-Entitlement` value) covers for `library` now: each
 * proof verified, its bundle in `bundles`, its product in `products`, not revoked, not expired
 * (or within the renewal's grace period), and its `appAccountToken` the library's own. Returns a
 * Set of kinds (empty when nothing covers).
 */
export async function coveredKinds(header, library, settings, now = Date.now()) {
  const kinds = new Set();
  if (typeof header !== 'string' || !header.trim() || typeof library !== 'string' || !library) return kinds;
  const token = purchaseToken(library);
  const proofs = header.trim().split(/ +/).slice(0, MAX_PROOFS);
  for (const proof of proofs) {
    const [tx, renewal] = proof.split('~');
    const verified = await verifyAppStoreJws(tx, settings, now);
    if (!verified.payload) continue;
    const p = verified.payload;
    if (!settings.bundles.includes(p.bundleId)) continue;
    const kind = kindOf(p.productId, settings.products);
    if (!kind) continue;
    if (p.revocationDate) continue;
    if (typeof p.appAccountToken !== 'string' || p.appAccountToken.toLowerCase() !== token) continue;
    let until = typeof p.expiresDate === 'number' ? p.expiresDate : Infinity;
    if (until <= now && renewal) {
      const r = await verifyAppStoreJws(renewal, settings, now);
      const grace = r.payload?.gracePeriodExpiresDate;
      if (r.payload && r.payload.originalTransactionId === p.originalTransactionId && typeof grace === 'number') until = grace;
    }
    if (until > now) kinds.add(kind);
  }
  return kinds;
}
