// Whether a member takes a frame of a live session: steps 1 to 7 of docs/colophon-0.6-sessions-wire.md
// §4, written from that text. What a member does with a frame it took, the claims and the timers, is
// not read here: nothing of it stays in the library.
import { createDecipheriv, createPublicKey, hkdfSync, verify } from "node:crypto";
import { bytes, sha } from "../verifier/history.mjs";
import { Refused, isObject, need } from "../verifier/law.mjs";
import { date } from "../verifier/terms.mjs";
import { canonicalJson, write } from "./json.mjs";

const MOST = 2n ** 53n - 1n;
const [HEX64, HEX32, CELL, ID, REASON] = [/^[0-9a-f]{64}$/, /^[0-9a-f]{32}$/, /^[a-z0-9.-]{1,64}$/, /^[A-Za-z0-9_-]{22}$/, /^[a-z0-9-]{0,64}$/];
const like = (form) => (v) => typeof v === "string" && form.test(v);
const isCount = (v) => typeof v === "bigint" && v >= 0n && v <= MOST;
const isPositive = (v) => isCount(v) && v > 0n;
const isBool = (v) => typeof v === "boolean";
const isId = (v) => like(ID)(v) && Buffer.from(v, "base64url").toString("base64url") === v;
const isNamespace = like(/^[a-z0-9._-]{1,128}$/);

/** Exactly these fields, `optional` ones left out or well formed too. */
function fields(v, required, optional = {}) {
  need(isObject(v) && Object.keys(required).every((f) => Object.hasOwn(v, f)), "fields");
  for (const [f, x] of Object.entries(v)) need((required[f] ?? optional[f])?.(x), f);
  return true;
}
const ok = (check) => (v) => {
  try {
    return check(v);
  } catch (error) {
    if (error instanceof Refused) return false;
    throw error;
  }
};
const inBase64 = (most) => ok((v) => typeof v === "string" && bytes(v).length <= most);
const signature = ok((v) => typeof v === "string" && bytes(v).length === 64);

function signs(point, over, sig) {
  const der = Buffer.concat([Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"), point]);
  try {
    return verify("sha256", over, { key: createPublicKey({ key: der, format: "der", type: "spki" }), dsaEncoding: "ieee-p1363" }, sig);
  } catch {
    return false; // no point of the curve
  }
}

// ---- §3.3: what a frame says ------------------------------------------------------------------

const claimAnd = (more) => (c) => fields(c, { term: isPositive, rank: (r) => r === 0n || r === 1n, holder: like(HEX32), ...more }, { via: like(HEX32) }) &&
  Object.hasOwn(c, "via") === (c.rank === 1n);
const claim = ok(claimAnd({}));
const seen = ok((v) => v === null || claimAnd({ seq: (s) => s === null || isCount(s) })(v));
function kinds(maxPayload) {
  const payload = inBase64(maxPayload);
  return {
    hello: [{ echo: (e) => Array.isArray(e) && e.length <= 8 && e.every(isId), fresh: isId, lapsed: isBool, seen }],
    state: [{ claim, seq: isCount, snapshot: payload }],
    beat: [{ claim, seq: isCount }],
    msg: [{ claim, id: isId, origin: like(HEX32), payload, seq: isCount }],
    submit: [{ id: isId, payload }],
    refuse: [{ id: isId, reason: like(REASON) }],
    presence: [{ payload }],
    ask: [{ claim }], decline: [{ claim }], take: [{ claim }],
    pass: [{ claim, next: claim, seq: isCount, snapshot: payload }],
    ping: [{ t: isCount }],
    pong: [{ echo: isCount, hold: isCount, t: isCount }],
    yielded: [{ claim, seq: isCount, snapshot: payload }],
    ack: [{}, { yielded: claim, passed: claim }],
    bye: [{ leaving: isBool }, { claim }],
  };
}
function readPlaintext(raw, maxPayload) {
  const said = canonicalJson(raw);
  need(isObject(said) && typeof said.kind === "string", "a kind");
  const kind = Object.entries(kinds(maxPayload)).find(([name]) => name === said.kind);
  need(kind, "a kind nobody knows");
  const { kind: _, ...rest } = said;
  const [required, optional] = kind[1];
  fields(rest, required, optional);
  if (said.kind === "ack") need(Object.keys(rest).length === 1, "one of the two");
}

// ---- §2: the session key ----------------------------------------------------------------------

const DELEGATION = { account: like(HEX64), expires: ok(date), key: inBase64(65), member: like(HEX32), namespace: isNamespace,
  notBefore: ok(date), protocol: (v) => v === "colophon/session-key/6", session: isCount };
function readDelegation(env) {
  const raw = bytes(env.body);
  need(raw.length <= 1024, "too long");
  const body = canonicalJson(raw);
  fields(body, DELEGATION);
  const [from, until] = [date(body.notBefore), date(body.expires)];
  need(from <= until && until - from <= 86_400_000, "its time");
  return { env: write(env), raw, body, from, until, point: bytes(body.key) };
}

const FRAME = { protocol: (v) => v === "colophon/session/6", account: like(HEX64), namespace: isNamespace, cell: like(CELL),
  from: like(HEX32), key: like(HEX32), n: isPositive, epoch: isPositive, ciphertext: inBase64(16_384), signature };
const ENVELOPE = ok((v) => fields(v, { body: inBase64(1024), signature }));

/** A member of one cell, and what it remembers: `members` by ID at the head it accepted. */
export class Receiver {
  constructor({ account, namespace, cell, me, epochs }) {
    Object.assign(this, { account, namespace, cell, me, epochs, keys: new Map() });
  }
  /** A new head: the members whose keys are all dropped, and the keys that ended. */
  setMembers(members) {
    const [forgotten, ended] = [new Set(), []];
    for (const [name, { body, member }] of [...this.keys].map(([name, k]) => [name, { ...k, member: k.body.member }])) {
      const now = members.get(member);
      if (!now) forgotten.add(member);
      else if (BigInt(now.session) !== body.session) ended.push(name.split(" "));
      else continue;
      this.keys.delete(name);
    }
    this.members = members;
    return { forgottenMembers: [...forgotten], closedKeys: ended };
  }
  /** Rules 3 to 5 of §2, asked of every frame. */
  stands({ body, from, until }, now) {
    const member = this.members.get(body.member);
    return member && BigInt(member.session) === body.session && now >= from - 60_000 && now <= until + 60_000;
  }
  /** `{plaintext, writer, …}`, or the step at which the frame is dropped and whom to greet. */
  open(raw, now, maxPayload) {
    let step = 1;
    try {
      need(raw.length <= 16_384, "too long");
      const f = canonicalJson(raw);
      fields(f, FRAME, { to: like(HEX32), retain: (v) => v === true, delegation: ENVELOPE });
      step = 2;
      need(f.account === this.account && f.namespace === this.namespace && f.cell === this.cell && f.from !== this.me, "another cell, or my own");
      step = 3;
      const name = `${f.from} ${f.key}`;
      let known = this.keys.get(name);
      if (f.delegation && known?.env !== write(f.delegation)) {
        const d = readDelegation(f.delegation);
        need(d.body.member === f.from && sha(d.point).slice(0, 32) === f.key, "another key");
        need(d.body.account === this.account && d.body.namespace === this.namespace, "another library or section");
        const member = this.members.get(f.from);
        need(member && signs(bytes(member.signing), d.raw, bytes(f.delegation.signature)), "not signed by the member");
        need(this.stands(d, now), "it doesn't stand");
        known = { ...d, taken: known?.taken ?? new Set(), high: known?.high ?? 0n };
      }
      step = 4;
      if (!known || !this.stands(known, now)) return { step, helloTo: this.members.has(f.from) ? f.from : null };
      step = 5;
      const { signature: signed, delegation: _, ...body } = f;
      need(signs(known.point, Buffer.from(write(body)), bytes(signed)), "signature");
      step = 6;
      need(!known.taken.has(f.n) && f.n >= known.high - 128n, "seen, or too old");
      step = 7;
      const epoch = this.epochs.get(Number(f.epoch));
      need(epoch, "an epoch it doesn't have");
      const { ciphertext, ...over } = body;
      const info = ["colophon/session-frame/6", f.account, f.namespace, f.cell, f.key].join("\n");
      const nonce = Buffer.alloc(12);
      nonce.writeBigUInt64BE(f.n, 4);
      const sealed = bytes(ciphertext);
      need(sealed.length >= 16, "no tag");
      const open = createDecipheriv("aes-256-gcm", Buffer.from(hkdfSync("sha256", epoch, "", info, 32)), nonce);
      open.setAAD(Buffer.from(write(over))).setAuthTag(sealed.subarray(-16));
      let plaintext;
      try {
        plaintext = Buffer.concat([open.update(sealed.subarray(0, -16)), open.final()]);
      } catch {
        need(false, "another key sealed it");
      }
      readPlaintext(plaintext, maxPayload);
      known.taken.add(f.n);
      known.high = f.n > known.high ? f.n : known.high;
      this.keys.set(name, known);
      return { plaintext: plaintext.toString("utf8"), writer: this.members.get(f.from).access === "write", n: Number(f.n), to: f.to ?? null };
    } catch (error) {
      if (error instanceof Refused) return { step };
      throw error;
    }
  }
}

/** The step of §4 that each word of the vectors belongs to. */
const STEPS = { oversize: 1, malformed: 1, account: 2, namespace: 2, cell: 2, fromSelf: 2, delegation: 3, noKey: 4, keyWindow: 4, signature: 5, replay: 6, tooOld: 6,
  noEpoch: 7, open: 7, plaintext: 7, unknownKind: 7, range: 7 };

/** Answers the frames of `v`, a file like conformance/0.6-sessions/wire/vectors.json; how many. Of a
 *  frame changed at random (`loosely`) it asks only what others can see: whether it is dropped, and
 *  at step 4, where a greeting follows. Which other check fails first shows nowhere. */
export function sessions(v, expectSame, loosely = false) {
  const table = (list) => new Map(list.map((m) => [m.id, m]));
  const start = (me = v.receiver, members = v.members) => {
    const epochs = new Map(v.epochs.map((e) => [e.epoch, Buffer.from(e.key, "hex")]));
    const r = new Receiver({ account: v.account, namespace: v.namespace, cell: v.cell, me, epochs });
    r.setMembers(table(members));
    return r;
  };
  const open = (r, frame, { clockMs = v.clockMs, maxPayload = v.maxPayload } = {}) => r.open(Buffer.from(frame), clockMs, maxPayload);
  const dropped = (drop) => (drop ? { step: need(STEPS[drop], `what is ${drop}`) ?? STEPS[drop] } : {});
  let count = 0;
  const one = start();
  for (const f of v.frames) {
    count += 1;
    expectSame(`frame ${f.name}`, open(one, f.frame), { plaintext: f.plaintext, writer: f.writer, n: f.n, to: f.to });
  }
  for (const { name, receiver, steps } of v.scenarios) {
    const r = start(receiver, v.views.default);
    steps.forEach((s, at) => {
      count += 1;
      if (s.setView) return expectSame(`${name}, ${at}`, r.setMembers(table(v.views[s.setView])), s.expect);
      const got = open(r, s.open, s);
      const { drop, ...more } = s.expect; // what a step doesn't say of `writer` or `helloTo` is not asked
      for (const [field, x] of Object.entries({ step: null, ...dropped(drop), ...more })) expectSame(`${name}, ${at}: ${field}`, got[field] ?? null, x);
    });
  }
  for (const n of v.negative) {
    count += 1;
    const r = start();
    for (const f of n.accept) if (open(r, f).step) expectSame(`${n.name}, a frame before it`, "dropped", "taken");
    const { step } = open(r, n.frame, n);
    const shown = ({ step }) => ({ step: loosely && step && step !== 4 ? "another" : (step ?? null) });
    expectSame(`frame ${n.name}`, shown({ step }), shown(dropped(n.drop)));
  }
  return count;
}
