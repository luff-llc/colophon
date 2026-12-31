// Colophon 0.5 home (spec §13, §14) for the relay. I/O only.
//
// Every decision (admit or refuse an object, what to receipt, which recording entry to append
// and its bytes, whether a head may be signed and which head to serve, which class a path is,
// whether a request is authorized, whether a caller is over its share of the replay table,
// whether a peer's answer delivered a forwarded object) is made by the Rust home module
// (`crates/colophon-home-wasm`, a plain C-ABI WebAssembly module). This file does what a host
// does: sockets, files, a clock, the home's signing key, timers, and calls to other homes. It
// holds no verifier rule. It signs only what the module asks it to sign.
//
// Storage follows state: every mutation commits the module's new state, then stores the files the
// module lists, under one lock; at start-up the files are reconciled with the state before
// anything is served.
import { createHash, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { constants as fsc, promises as fsp, writeSync } from 'node:fs';
import https from 'node:https';
import { isIP } from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import { isDiskFull } from './disk.js';
import { appendLines, readLogRows, replayRow, writeAll } from './files.js';
import { isPublicPeerAddress, kindsAdmit } from './provision.js';
import { PushQueue } from './push.js';
import { Readers } from './readers.js';
import { HomeStream } from './stream.js';

// A Buffer is encoded as it is; anything else is viewed as bytes first (no copy of a Buffer).
const b64 = (bytes) => (Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes)).toString('base64');
const unb64 = (text) => Buffer.from(text, 'base64');
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');

/**
 * Whether a request that must carry no body carries none. A declared length other than 0 is a
 * body. A chunked request is read: a proxy in front of the home (Cloudflare does) can forward an
 * empty POST as `Transfer-Encoding: chunked` with no `Content-Length`, and that is still no body.
 * Reading stops at the first byte (the refusal then closes the connection), so a sender cannot
 * make the home buffer anything.
 */
export async function carriesNoBody(req) {
  const declared = req.headers['content-length'];
  if (declared !== undefined && declared !== '0') return false;
  if (!req.headers['transfer-encoding']) {
    req.resume(); // Framing establishes an empty body.
    return true;
  }
  return await new Promise((resolve) => {
    const done = (empty) => {
      req.off('data', onData); req.off('end', onEnd); req.off('error', onError);
      resolve(empty);
    };
    const onData = (chunk) => { if (chunk.length > 0) { req.pause(); done(false); } };
    const onEnd = () => done(true);
    const onError = () => done(false);
    req.on('data', onData); req.on('end', onEnd); req.on('error', onError);
    if (req.readableEnded) done(true);
  });
}

/** Make a rename or a new name in `dir` durable. Any error is an error: what a home slot renames
 * into place (its checkpoint above all) is acknowledged only once the rename is durable, so a
 * file system that cannot sync a directory cannot hold a home. */
async function syncDir(dir) {
  const handle = await fsp.open(dir, fsc.O_RDONLY);
  try { await handle.sync(); } finally { await handle.close(); }
}

function colophonCall(req) {
  const match = /^Colophon ([A-Za-z0-9_-]+)$/.exec(req.headers.authorization ?? '');
  return match ? b64(Buffer.from(match[1], 'base64url')) : null;
}

function routedPath(section, rest) {
  return (section ? `/${section}` : '') + (rest ? `/${rest}` : '');
}

export function isCanonicalHomePath(pathname) {
  return !pathname.endsWith('/') && !/[%\\]|\/\/|(?:^|\/)\.{1,2}(?:\/|$)/.test(pathname);
}

/** The module's replay retention rule, `retained(at, now)`: kept while `now - at <= retentionMs`
 * (inclusive; a row from a clock that later stepped back is kept). `at` is read as the module
 * reads it from JSON: anything but an integer in the 64-bit signed range is never retained. */
export function retainedAt(at, now, retentionMs) {
  return Number.isInteger(at) && at >= -(2 ** 63) && at < 2 ** 63 && now - at <= retentionMs;
}

const ROUTE_BODY_BYTES = 4096;
/** The largest join request the inbox or a meeting takes (the module's bound, `inbox::INBOX_REQUEST_BYTES`). */
export const JOIN_REQUEST_BYTES = 16 * 1024;

/** The error for an inbox or meeting answer the module refused (`{allowed: false, status,
 * result, error, retryAfter}`), with its `Retry-After` and result code. */
export function inboxRefusal(HttpError, r) {
  const headers = r.retryAfter ? { 'retry-after': String(r.retryAfter) } : {};
  return new HttpError(r.status ?? 404, r.error ?? 'Not found', headers, r.result ? { result: r.result } : undefined);
}
/** The directories the history's own files (§13.4) lie in, by the module's path grammar
 * (authority, pending and receipt files): a read under one is judged and selected
 * under the slot's lock, as the history pages are. A path there that is not a history file is
 * refused by the module either way, so no module call is needed to choose. */
const HISTORY_DIRS = new Set(['authority', 'transitions', 'vetoes', 'receipts']);
const NOTICE_COMMIT = 'notice-commit.json';

/** The slot's suspension (operator behaviour, not protocol): while this file is in the slot's
 * directory the slot's data is read-only, every data write answering 403
 * `refused:subscriptionLapsed` (the authority history is still taken). Its
 * presence is the state; its body (`{"suspended":true,"at":<ms>}`) only says since when. Written
 * like every durable file of a slot (staged, fsynced, renamed, the directory fsynced), removed on
 * resume, and gone with the slot's directory only when the slot itself is released. */
export const SUSPENSION_FILE = 'suspended.json';
/** The answer to a write while the slot is suspended. */
export const LAPSED = 'refused:subscriptionLapsed';

// Forwarding (§13.1), per peer: each request's own time limit, a pass's wall-time budget, how many
// newly listed objects and how many backlog objects one pass offers, and how soon the same
// entries or a head refused with 422 are offered again. PASS_MS bounds all network request
// wait times in a pass; local lock/state commits always finish atomically to avoid torn state.
const PEER_TIMEOUT_MS = 5000;
const PASS_MS = 15000;
const NEW_PER_PASS = 64;
const RETRY_PER_PASS = 16;
const RESEND_MS = 2000;
const waitingToResend = (at, now = Date.now()) => now >= at && now - at < RESEND_MS;

/** The module memory (MiB) past which an instance is dropped after a call, by default. A
 * WebAssembly memory never shrinks: an instance that grew for one big request keeps that memory
 * until it is replaced. 128 MiB leaves room on a 1 GiB machine for the relay's own heap, request
 * bodies, and the old memory until it is collected. */
export const MODULE_MEMORY_MB = 128;
/** State strings the host remembers a ref for (the module keeps fewer when they are large). */
const STATE_REFS = 64;

/** `COLOPHON_MODULE_MEMORY_MB` (or the config's `home.moduleMemoryMB`) as bytes: an integer of
 * MiB, at least 16. Unset or empty is the default. */
export function moduleMemoryBytes(value) {
  if (value === undefined || value === null || String(value).trim() === '') return MODULE_MEMORY_MB * 1024 * 1024;
  const text = String(value).trim();
  if (!/^\d+$/.test(text) || Number(text) < 16 || !Number.isSafeInteger(Number(text) * 1024 * 1024)) {
    throw new Error(`COLOPHON_MODULE_MEMORY_MB must be a whole number of MiB, at least 16, not ${JSON.stringify(value)}`);
  }
  return Number(text) * 1024 * 1024;
}

/** A peer's answer was over its bound: the read was cancelled. */
export class PeerAnswerTooLarge extends Error {
  constructor(max) { super(`the answer is over ${max} bytes`); this.max = max; }
}

/**
 * The body of a peer's answer, read as a stream and bounded in decoded bytes (what fetch hands
 * over after any content coding): over `max`, the read is cancelled and PeerAnswerTooLarge is
 * thrown, so a peer cannot make this home hold more than `max` bytes for one answer. A declared
 * `Content-Length` over `max` is refused before anything is read.
 */
export async function readCapped(response, max) {
  const declared = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > max) {
    await response.body?.cancel().catch(() => {});
    throw new PeerAnswerTooLarge(max);
  }
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks = []; let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) { await reader.cancel().catch(() => {}); throw new PeerAnswerTooLarge(max); }
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
  }
  return Buffer.concat(chunks, size);
}

/** At most this much of a refusal's text is read, for a note. */
const NOTE_BYTES = 4096;
const noteText = async (r) => {
  try { return (await readCapped(r, NOTE_BYTES)).toString('utf8').slice(0, 200); }
  catch (error) { return error instanceof PeerAnswerTooLarge ? '(an answer over its bound)' : `(unreadable: ${error.message})`; }
};

/** A loaded home module. The module is pure: an instance that traps is dropped and replaced. */
export class HomeModule {
  /** `resetBytes`: the memory size past which the instance is dropped after a call. */
  constructor(module, { resetBytes = moduleMemoryBytes() } = {}) {
    this.module = module; this.instance = null; this.resetBytes = resetBytes; this.resets = 0;
    // States named by ref (`stateRef`): the module keeps a state it was sent with a ref, so a
    // request over a state it holds carries the ref alone, not the state (8 MB at 124 entries).
    // `refs` maps recent state strings to their ref, most recent last; `held` is the refs this
    // instance was sent (a new instance holds none).
    this.refs = []; this.nextRef = 0; this.held = new Set();
    this.sentStates = 0;
  }

  /** The ref of a state string: the same string (by value) gets the same ref while it is recent. */
  refOf(state) {
    const at = this.refs.findIndex((r) => r.state === state);
    const found = at >= 0 ? this.refs.splice(at, 1)[0] : { state, ref: `s${++this.nextRef}` };
    this.refs.push(found);
    if (this.refs.length > STATE_REFS) this.held.delete(this.refs.shift().ref);
    return found.ref;
  }

  static async load(file, options) {
    return new HomeModule(await WebAssembly.compile(await fsp.readFile(file)), options);
  }

  /** The current instance's memory, in bytes (0 with no instance). */
  memoryBytes() { return this.instance?.exports.memory.buffer.byteLength ?? 0; }

  /** One request, one response, both JSON. A response with `ok: false` throws a ModuleError. */
  call(request) {
    if (typeof request.state !== 'string') return this.send(request);
    const ref = this.refOf(request.state);
    if (this.held.has(ref)) {
      const { state, ...rest } = request;
      try { return this.send({ ...rest, stateRef: ref }); } catch (error) {
        // The module let it go (its own budget): send it again.
        if (!(error instanceof ModuleError && error.unknownState)) throw error;
        this.held.delete(ref);
      }
    }
    const instance = this.instance;
    const out = this.send({ ...request, stateRef: ref });
    this.sentStates += 1;
    // Held by the instance that answered, unless that instance was dropped after the call.
    if (this.instance && (this.instance === instance || instance === null)) this.held.add(ref);
    return out;
  }

  send(request) {
    if (!this.instance) { this.instance = new WebAssembly.Instance(this.module, {}); this.held.clear(); }
    const { colophon_alloc: alloc, colophon_free: free, colophon_home: home, memory } = this.instance.exports;
    const text = JSON.stringify(request);
    const size = Buffer.byteLength(text);
    try {
      const inPtr = alloc(size);
      // Encoded straight into the module's memory (`alloc` may grow it: the view is taken after).
      Buffer.from(memory.buffer, inPtr, size).write(text, 'utf8');
      let outPtr;
      try { outPtr = home(inPtr, size); } finally { free(inPtr, size); }
      const length = new DataView(memory.buffer).getUint32(outPtr, true);
      // Decoded straight from the module's memory (a view, not a copy), before it is freed.
      const answer = Buffer.from(memory.buffer, outPtr + 4, length).toString('utf8');
      free(outPtr, length + 4);
      // A page of memory that grew for one big request is not kept for ever.
      if (memory.buffer.byteLength > this.resetBytes) { this.instance = null; this.resets += 1; this.held.clear(); }
      const out = JSON.parse(answer);
      if (!out.ok) throw new ModuleError(out.error);
      return out;
    } catch (error) {
      if (error instanceof WebAssembly.RuntimeError) { this.instance = null; this.resets += 1; this.held.clear(); }
      throw error;
    }
  }
}

/** The module refused or could not answer a request (not an I/O failure of the host). */
export class ModuleError extends Error {
  constructor(message) {
    super(`home module: ${message}`);
    /** The request named a state by a ref the module does not hold. */
    this.unknownState = message === 'unknown stateRef';
  }
}

/** The home's signing key: a P-256 private JWK, imported non-extractable. Never logged. */
export class HomeKey {
  constructor(key, memberId, point) { this.key = key; this.memberId = memberId; this.point = point; }

  static async fromJwk(jwk, module) {
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.d || !jwk.x || !jwk.y) {
      throw new Error('The home key must be a private P-256 JWK');
    }
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    // The public half must be the private key's: sign once and verify under x, y. A mismatch
    // would make every receipt and head fail the module's check.
    const pub = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const probe = Buffer.from('colophon home key check');
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, probe);
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, sig, probe)) {
      throw new Error('The home key\'s x and y are not the public half of its d');
    }
    const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
    const { id } = module.call({ op: 'identity', signing: b64(point) });
    return new HomeKey(key, id, point);
  }

  /** `raw` signature (§4.2): 64 bytes r ‖ s over exactly these bytes. */
  async sign(bytes) {
    return Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.key, bytes));
  }
}

/** Per-address request counting (a host's defence against floods; §12.4 replay shares are the
 * module's). Rows whose minute has passed are dropped, never the whole table. */
export class RateLimit {
  constructor(perMinute) { this.perMinute = perMinute; this.rows = new Map(); }
  take(address, now) {
    if (!this.perMinute) return true;
    if (this.rows.size > 10_000) {
      for (const [a, row] of this.rows) if (now - row.start >= 60_000) this.rows.delete(a);
    }
    const row = this.rows.get(address);
    if (!row || now - row.start >= 60_000) {
      if (this.rows.size > 10_000) return false; // too many live addresses: refuse new ones
      this.rows.set(address, { start: now, count: 1 });
      return true;
    }
    row.count += 1;
    return row.count <= this.perMinute;
  }
}

const DAY_MS = 86_400_000;
/** What a home took within a day of the records that the law refuses, or whose writer may not write there
 * now (`check_record`'s `charged`): from each writer, from each member that handed them in (4 times as much)
 * and in all (16 times). Not kept: a restart starts the day again. */
export class DayLimits {
  constructor(bytes, records) { this.max = { bytes, records }; this.rows = new Map(); }
  parts(author, by) { return [[`author ${author}`, 1], [`by ${by}`, 4], ['all', 16]]; }
  row(key, now) {
    const row = this.rows.get(key);
    return row && now - row.start < DAY_MS ? row : { start: now, bytes: 0, records: 0 };
  }
  /** Milliseconds until one more of `bytes` fits, 0 when it does now. The first of a day always does. */
  wait(author, by, bytes, now) {
    const over = (max, times, used) => max > 0 && used > max * times;
    return Math.max(...this.parts(author, by).map(([key, times]) => {
      const row = this.row(key, now);
      const full = row.records > 0 && (over(this.max.bytes, times, row.bytes + bytes) || over(this.max.records, times, row.records + 1));
      return full ? row.start + DAY_MS - now : 0;
    }));
  }
  add(author, by, bytes, now) {
    for (const [key] of this.parts(author, by)) {
      const row = this.row(key, now);
      this.rows.set(key, { start: row.start, bytes: row.bytes + bytes, records: row.records + 1 });
    }
  }
}

/** A promise-chain lock. */
function chain() {
  let tail = Promise.resolve();
  return (fn) => {
    const run = tail.then(fn, fn);
    tail = run.catch(() => {});
    return run;
  };
}

/** One account's home, on one library slot provisioned for that account. */
export class HomeSlot {
  /**
   * @param {object} o `slot` (the relay's Slot), `wasm` (HomeModule), `key` (HomeKey), `base` (the
   * URL accounts name as this home's endpoint, also the call audience), `account` (the account ID
   * the operator provisioned the slot for), `clock`, `resolve` (maps another home's endpoint to
   * the URL to reach it), `deps` (the relay's HttpError, send, readBody, clampInt), `limits`,
   * `sender` (the relay's PushSender, when it has a push key), `stream` (HomeStream options) and `scheduled` (whether the relay's scheduler ticks).
   */
  constructor(o) {
    Object.assign(this, o);
    this.allowPrivatePeers = process.env.COLOPHON_PEER_ALLOW_PRIVATE === '1';
    this.lock = chain();
    this.replayLock = chain();
    this.state = null;
    this.rows = new Map(); // replay key -> { digest, at, signer }
    this.inFlight = new Map(); // replay key -> the effect a reserved write has not ended yet
    this.bySigner = new Map(); // principal -> Set of keys
    this.logLines = 0;
    this.forward = { peers: {} };
    this.rate = new RateLimit(o.limits.requestsPerMinute);
    this.day = new DayLimits(o.limits.refusedBytesPerDay, o.limits.refusedRecordsPerDay);
    this.said = new Map();
    this.routes = new Map();
    this.noticeSeq = 0;
    this.commits = 0; // committed state changes, for long polls judged before one
    this.lastHead = null;
    // Scheduling only (the module decides when a head is due): when this home's stored head was
    // issued (ms; -Infinity with none), and the earliest time a request may ask for a settle
    // again after one that left the head due.
    this.headIssued = -Infinity;
    this.headRetryAt = -Infinity;
    this.stream = new HomeStream(this, o.stream ?? {});
    this.readers = new Readers(this);
    this.suspended = false; // read-only (SUSPENSION_FILE); read at open
    // Aborted at shutdown: a forwarding pass's waits on other homes end at once.
    this.stopping = new AbortController();
  }

  file(name) { return path.join(this.slot.root, name); }

  /** Say something once per distinct message per topic, not once per tick. */
  note(topic, message) {
    if (this.said.get(topic) === message) return;
    this.said.set(topic, message);
    // Each line names the home that says it (several homes may share one log).
    if (message) console.error(`[home ${this.key.memberId.slice(0, 8)} @${this.clock()}] ${message}`);
  }

  async open() {
    // Validate before Slot.open: even its log repair and tmp cleanup must not touch a slot
    // whose checkpoint is lost or damaged. Retained files are never a fresh home.
    let fresh = false;
    let files;
    try {
      let stat;
      try { stat = await fsp.lstat(this.file('home-state.json')); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      if (stat) {
        if (!stat.isFile()) throw new Error('not a regular file');
        this.state = JSON.parse(await fsp.readFile(this.file('home-state.json'), 'utf8'));
      } else {
        if (await this.hasPriorStorage()) throw new Error('missing while the slot retains storage');
        this.state = this.wasm.call({ op: 'init', home: this.key.memberId, account: this.account }).state;
        fresh = true;
      }
      const st = this.status();
      if (st.error) throw new Error(st.error);
      if (st.home !== this.key.memberId) throw new Error('state belongs to another home key');
      if (st.account !== this.account) throw new Error(`state belongs to account ${st.account}, not ${this.account}`);
      this.appointed = st.appointed;
      this.testCopyExpiry = st.testCopyExpiry;
      files = this.wasm.call({ op: 'objects', state: this.state, now: this.clock() }).files;
    } catch (error) {
      throw new Error(`Home slot ${this.slot.name}: cannot open ${this.file('home-state.json')}: ${error.message}; restore the state file from a backup`);
    }
    await this.slot.open();
    if (fresh) await this.writeJson('home-state.json', this.state);
    await this.loadRoutes();
    this.inbox = (await this.readOptionalJson('inbox.json'))?.inbox ?? null;
    await this.readers.open();
    this.noticeCommit = await this.readOptionalJson(NOTICE_COMMIT);
    await this.flushNotices();
    this.noticeSeq = await this.lastNoticeSeq();
    if (this.sender) {
      this.push = new PushQueue(this, this.sender);
      await this.push.open();
    }
    // Any entry of that name is a suspension: a damaged one never reopens the slot to writes.
    const suspension = await fsp.lstat(this.file(SUSPENSION_FILE)).catch((error) => { if (error.code === 'ENOENT') return null; throw error; });
    if (suspension && !suspension.isFile()) throw new Error(`Home slot ${this.slot.name}: ${this.file(SUSPENSION_FILE)} is not a regular file`);
    this.suspended = Boolean(suspension);
    // Reconcile storage with the state before serving: a crash between a commit and its files
    // (a missing entry, a head file older than the committed head) heals here, not later.
    // A full disk leaves the store uncertain, healed before the first commit or head served.
    try { await this.materialize(files); } catch (error) { if (!isDiskFull(error)) throw error; this.note('store', `files could not all be stored: ${error.message}`); }
    this.lastHead = await this.ownHeadMark();
    this.headIssued = this.headIssuedOf(await this.headEnvelope().catch(() => null));
    // Every change-log entry is pushed to the stream with the cursor `/changes` gives it.
    this.slot.onEntry = (index) => this.stream.change(index);
    await this.openReplay();
    this.forward = await this.readJson('forward.json', { peers: {} });
    // Serving intervals (§13.1). The module decides from the last lease recorded (the home may
    // have served until its end, never after) whether the interval it had open closes. Then a
    // new lease is written durably before the reopened interval is committed and before the
    // relay listens: a kill at any later instant leaves a lease that covers all real uptime.
    const alive = await this.readJson('alive.json', null);
    const until = alive && typeof alive.until === 'number' ? alive.until : null;
    const now = this.clock();
    const r = this.wasm.call({ op: 'resume', state: this.state, now, alive: until });
    await this.renewLease(now);
    if (r.changed) await this.commit(r.state);
  }

  /** A missing checkpoint is safe only when nothing that could outlive it remains. Check the
   * raw directory and log, not Slot's reconstructed index (which omits deleted records). */
  async hasPriorStorage() {
    const stat = async (name) => {
      try { return await fsp.lstat(this.file(name)); }
      catch (error) { if (error.code !== 'ENOENT') throw error; return null; }
    };
    for (const name of ['replay.log', 'alive.json', 'forward.json', 'routes.json', 'notices.jsonl', 'push.json', NOTICE_COMMIT]) if (await stat(name)) return true;
    const log = await stat('log.jsonl');
    if (log && (!log.isFile() || log.size > 0)) return true;
    const records = await stat('records');
    if (!records) return false;
    if (!records.isDirectory()) return true;
    const holdsFile = async (dir) => {
      for (const entry of await fsp.readdir(dir, { withFileTypes: true })) {
        if (!entry.isDirectory() || await holdsFile(path.join(dir, entry.name))) return true;
      }
      return false;
    };
    return holdsFile(this.file('records'));
  }

  /** Record that this home may serve until the module's lease end, durably, before serving
   * past the previous one. */
  async renewLease(now) {
    const l = this.wasm.call({ op: 'lease', now });
    await this.writeJson('alive.json', { until: l.until });
    this.lease = l;
  }

  /** Before any work at a clock reading: renew the lease when the module says it is due. */
  async keepLease() {
    const now = this.clock();
    if (this.lease && now < this.lease.renewAt) return;
    await (this.leaseLock ??= chain())(async () => {
      if (!this.lease || this.clock() >= this.lease.renewAt) await this.renewLease(this.clock());
    });
  }

  async readJson(name, fallback) {
    try { return JSON.parse(await fsp.readFile(this.file(name), 'utf8')); } catch { return fallback; }
  }
  async readOptionalJson(name) {
    let handle;
    try { handle = await fsp.open(this.file(name), fsc.O_RDONLY | fsc.O_NOFOLLOW); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    try {
      if (!(await handle.stat()).isFile()) throw new Error(`${name} must be a regular file`);
      return JSON.parse(await handle.readFile('utf8'));
    } finally { await handle.close(); }
  }

  async writeJson(name, value) {
    const staged = path.join(this.slot.root, 'tmp', `${name}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}`);
    const handle = await fsp.open(staged, 'wx', 0o600);
    // A part written before a full disk stopped it is removed, not left to hold the space; the
    // file it would have replaced is untouched.
    try { await handle.writeFile(JSON.stringify(value)); await handle.sync(); }
    catch (error) { await handle.close().catch(() => {}); await fsp.rm(staged, { force: true }); throw error; }
    await handle.close();
    try { await fsp.rename(staged, this.file(name)); } catch (error) { await fsp.rm(staged, { force: true }); throw error; }
    // The rename must be durable too: in particular, a refused unknown-format entry's
    // stop has no stored entry to replay if a crash were to lose the checkpoint update.
    await syncDir(this.slot.root);
  }

  async commit(state, notices = []) {
    // Files a commit before could not store (a full disk) are stored before anything else
    // commits: no state is committed over one whose files are missing.
    await this.healStore();
    await this.flushNotices();
    if (!state || state === this.state) return;
    if (notices.length) {
      const file = this.file('notices.jsonl');
      const stat = await fsp.lstat(file).catch((error) => { if (error.code !== 'ENOENT') throw error; });
      if (stat && !stat.isFile()) throw new Error('notices.jsonl must be a regular file');
      const offset = stat?.size ?? 0;
      // One line per notice, numbered (increasing, never reused; a failed commit may skip a
      // number), naming the routes registered when it was queued. A sender keeps its own
      // cursor per route; the stream's `notice` frames carry the same number.
      const routes = [...this.routes.keys()];
      const lines = notices.map((notice) => {
        notice.seq = ++this.noticeSeq;
        return JSON.stringify({ seq: notice.seq, account: this.account, ...notice, routes }) + '\n';
      }).join('');
      // A restart finishes the append only if the corresponding checkpoint committed.
      // The offset makes replay safe after a torn or already completed append.
      const journal = { state: sha(state), offset, lines };
      await this.writeJson(NOTICE_COMMIT, journal);
      this.noticeCommit = journal;
    }
    await this.writeJson('home-state.json', state);
    this.state = state;
    // A long poll of the change feed was judged against the state before: it ends now.
    this.commits += 1;
    for (const waiter of [...this.slot.waiters ?? []]) waiter.wake();
    await this.flushNotices();
    // Every authority commit re-checks every open stream (§S9: only current, entitled members)
    // and the owners of notice routes.
    this.stream.revalidate();
    await this.pruneRoutes();
  }

  /** The number of the last notice queued (0 for none). */
  async lastNoticeSeq() {
    let text;
    try { text = await fsp.readFile(this.file('notices.jsonl'), 'utf8'); } catch (error) { if (error.code === 'ENOENT') return 0; throw error; }
    const lines = text.split('\n').filter(Boolean);
    if (!lines.length) return 0;
    try {
      const seq = JSON.parse(lines[lines.length - 1]).seq;
      if (Number.isSafeInteger(seq) && seq > 0) return seq;
    } catch { /* an older line without a number */ }
    return lines.length;
  }

  /** `{seq, digest}` of the head this home last stored, for the stream's hello. */
  async ownHeadMark() {
    return this.headMark(await this.headEnvelope().catch(() => null));
  }

  headIssuedOf(head) {
    if (!head) return -Infinity;
    try {
      const at = Date.parse(JSON.parse(unb64(head.body)).issued);
      return Number.isFinite(at) ? at : -Infinity;
    } catch { return -Infinity; }
  }

  headMark(head) {
    if (!head) return null;
    try {
      const { seq, digest } = JSON.parse(unb64(head.body)).authority;
      return { seq, digest };
    } catch { return null; }
  }

  /** Routes and the slot's secret route key (route IDs are keyed by it, so a listed ID reveals
   * no address). `routes.json` is `{"key","routes":[[id, route]…]}`. */
  async loadRoutes() {
    const held = await this.readOptionalJson('routes.json');
    if (held === null) {
      this.routeKey = randomBytes(32).toString('hex');
      this.routes = new Map();
      return;
    }
    if (typeof held.key !== 'string' || !/^[0-9a-f]{64}$/.test(held.key) || !Array.isArray(held.routes)) {
      throw new Error('routes.json is damaged');
    }
    this.routeKey = held.key;
    this.routes = new Map(held.routes);
  }

  async saveRoutes(routes) {
    await this.writeJson('routes.json', { key: this.routeKey, routes: [...routes] });
  }

  /** Drop the routes of principals that are no longer principals of the account (the module
   * decides), so a revoked device's routes neither linger nor hold the slot's capacity. False when
   * that could not be judged. */
  async pruneRoutes() {
    if (!this.routes.size) return true;
    const owners = [...new Set([...this.routes.values()].map((r) => r.by))];
    let current;
    try { ({ current } = this.wasm.call({ op: 'principals_current', state: this.state, now: this.clock(), principals: owners })); }
    catch (error) { this.note('routes', `route owners could not be checked: ${error.message}`); return false; }
    const gone = new Set(owners.filter((_, i) => !current[i]));
    if (!gone.size) return true;
    const routes = new Map([...this.routes].filter(([, r]) => !gone.has(r.by)));
    await this.saveRoutes(routes);
    const dropped = [...this.routes.keys()].filter((id) => !routes.has(id));
    this.routes = routes;
    for (const id of dropped) this.stream.route(id, 'delete');
    return true;
  }

  /** `pruneRoutes` before a push: an access may have expired since the last commit. Never fails. */
  async checkRoutes() {
    try { return await this.lock(() => (this.slot.released ? false : this.pruneRoutes())); }
    catch (error) { this.note('routes', `routes could not be dropped: ${error.message}`); return false; }
  }

  async flushNotices() {
    if (!this.noticeCommit) return;
    const { state, offset, lines } = this.noticeCommit;
    if (state === sha(this.state)) {
      const handle = await fsp.open(this.file('notices.jsonl'), fsc.O_WRONLY | fsc.O_APPEND | fsc.O_CREAT | fsc.O_NOFOLLOW, 0o600);
      try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size < offset) throw new Error('Invalid notices.jsonl at the committed offset');
        await handle.truncate(offset);
        await handle.writeFile(lines);
        await handle.sync();
      } finally { await handle.close(); }
      await syncDir(this.slot.root);
    }
    await fsp.unlink(this.file(NOTICE_COMMIT));
    this.noticeCommit = null;
    this.push?.wake();
  }

  /** The notices in the queue file numbered after `after`, in order. A last line with no end is an
   * append still under way: it is read once whole. */
  async queuedNotices(after) {
    let text;
    try { text = await fsp.readFile(this.file('notices.jsonl'), 'utf8'); } catch (error) { if (error.code === 'ENOENT') return []; throw error; }
    // A damaged line holds up none of the others.
    const read = (line) => { try { return JSON.parse(line); } catch { return null; } };
    return text.split('\n').slice(0, -1).map(read).filter((notice) => notice?.seq > after);
  }

  /** Forget a push route whose device no longer has that address, unless it was registered again
   * since (`route` is what the push was sent by). */
  async dropRoute(id, route) {
    await this.lock(async () => {
      if (this.routes.get(id) !== route) return;
      const routes = new Map(this.routes);
      routes.delete(id);
      await this.saveRoutes(routes);
      this.routes = routes;
      this.stream.route(id, 'delete');
    });
  }

  publishNotices(notices) {
    for (const notice of notices ?? []) this.stream.notice(notice);
  }

  /** A WebSocket upgrade of `GET {base}/stream?ticket=…[&after=<cursor>]` (0.6 draft). */
  async upgrade(req, url, connect) {
    // The ticket is burnt first: no later refusal (a body, the rate, a bad parameter) leaves a
    // presented ticket usable.
    const taken = this.stream.take(url);
    const { HttpError } = this.deps;
    if (req.headers['transfer-encoding'] || (req.headers['content-length'] ?? '0') !== '0') {
      throw new HttpError(400, 'A stream request takes no body');
    }
    await this.rateGate(req);
    await this.stream.connect(url, taken, connect);
  }

  /** Store the files the module listed. A path the module marks `replace` (a head; an entry
   * whose seq another candidate now stands at, §8.6) is replaced; any other path is written once
   * (§14: the home keeps the envelope it stored), and a different file already there is
   * corruption, not something to overwrite. */
  async materialize(files) {
    try { await this.storeFiles(files); } catch (error) {
      // The state is committed and some of its files may be missing (a full disk): uncertain
      // until every file the state lists is stored (healStore), before the next commit and
      // before a head is served. A different file on disk is damage, not this.
      if (!error.differs) this.storeUncertain = true;
      throw error;
    }
  }

  /** Store every file the committed state lists, when a store before failed part way. Under the
   * lock (commit, settle). Throws, still uncertain, while that fails too. */
  async healStore() {
    if (!this.storeUncertain) return;
    const { files } = this.wasm.call({ op: 'objects', state: this.state, now: this.clock() });
    await this.storeFiles(files);
    this.storeUncertain = false;
    this.note('store', '');
  }

  async storeFiles(files) {
    for (const { path: p, bytes, replace } of files ?? []) {
      const body = unb64(bytes);
      const have = this.slot.current.get(p);
      if (have && have.sha256 === sha(body)) continue;
      if (replace) await this.slot.replaceRequest(p, body);
      else if (!have) await this.slot.putImmutable(p, body);
      else throw Object.assign(new Error(`Home slot ${this.slot.name}: ${p} on disk differs from the state`), { differs: true });
      if (p === `heads/${this.key.memberId}.json`) {
        const signed = JSON.parse(body);
        const { seq, digest } = JSON.parse(unb64(signed.body)).authority;
        this.lastHead = { seq, digest };
        this.headIssued = this.headIssuedOf(signed);
        this.stream.head(seq, digest);
      }
    }
  }

  /** Sign what the module asked for, give each signature back, commit, and store the results.
   * A request the module no longer accepts (its window ended, or it was signed already) yields
   * nothing; an I/O failure is not swallowed. */
  async signReceipts(list) {
    const envelopes = [];
    for (const item of list ?? []) {
      const signature = b64(await this.key.sign(unb64(item.body)));
      let r;
      try {
        r = this.wasm.call({ op: 'finish_receipt', state: this.state, object: item.object, body: item.body, signature, now: this.clock() });
      } catch (error) {
        if (error instanceof ModuleError) continue;
        throw error;
      }
      await this.commit(r.state);
      await this.materialize(r.store);
      envelopes.push(JSON.parse(unb64(r.envelope).toString('utf8')));
    }
    return envelopes;
  }

  /** A fresh head when the module says one is due (§13.3): guard, sign, verify, store. Returns
   * `signed`, `fresh` (nothing was due), or `due` (a head is due and the module could not
   * produce one now: the guard refused, the clock has not passed the latest head's `issued`, or
   * the history stops at a fork). */
  async ensureHead(now = this.clock()) {
    const r = this.wasm.call({ op: 'head_request', state: this.state, now });
    await this.commit(r.state);
    this.note('head', r.sign || !r.due ? '' : `home ${this.key.memberId}: a head is due and cannot be signed now: ${r.why}`);
    // When no head is due, the module says from when one could be over this same state.
    this.headWake = !r.sign && !r.due && Number.isFinite(r.wakeAt) && r.wakeAt > now ? r.wakeAt : null;
    if (!r.sign) return r.due ? 'due' : 'fresh';
    const signature = b64(await this.key.sign(unb64(r.sign.body)));
    const f = this.wasm.call({ op: 'finish_head', state: this.state, now, seq: r.sign.seq, digest: r.sign.digest, issued: r.sign.issued, signature });
    await this.commit(f.state);
    await this.materialize(f.store);
    return 'signed';
  }

  /** Bring the home's history up to its clock, then its head (under the lock): the determined
   * recording entries due now are appended first (`record_due`), and only then is a due head
   * signed. A head signed at clock T is therefore over everything due at T: never a head at T
   * over the history before an entry that is due at T, which would leave the head over that entry
   * unsignable until the clock passes T (heads have strictly increasing `issued`, §13.3). */
  async settle() {
    await this.healStore(); // never a head over a state whose files are missing
    const now = this.clock();
    // Quiet: the module said nothing can come due over this state before `until` (no recording
    // entry, no head), so nothing is asked of it. A changed state or a clock that went back
    // asks again; so does reaching `until`.
    if (this.isQuiet(now)) return 'fresh';
    this.quiet = null;
    const asked = this.state;
    // One clock reading for the whole pass: the quiet it may leave certifies exactly the reading
    // every module call of the pass was asked at.
    const st = this.status(now);
    this.lastStatus = st; // for the operator's metrics (stopped)
    this.testCopyExpiry = st.testCopyExpiry;
    if (!st.appointed) {
      // An unappointed slot's answers change only with its state.
      this.quiet = { state: asked, now, until: Infinity, status: st };
      return 'fresh';
    }
    let recordWake = null;
    // record_due is a pure function of (state, now): an unchanged pair would give the same
    // answer, so it is not asked again (it verifies the whole history each time).
    if (!(this.lastDue && this.lastDue.state === this.state && this.lastDue.now === now)) {
      this.trace('record_due start');
      const r = this.wasm.call({ op: 'record_due', state: this.state, now });
      const said = r.result === 'ok' && !r.note ? '' : `recording entries for slot ${this.slot.name}: ${r.result} ${r.note ?? ''}`;
      this.note('record', said);
      await this.commit(r.state, r.notify);
      await this.materialize(r.store);
      this.publishNotices(r.notify);
      await this.signReceipts(r.sign);
      this.trace('record_due end');
      if (r.state) this.testCopyExpiry = this.status(now).testCopyExpiry;
      // When what is due now could not be determined, no head is produced now (it stays due:
      // a GET is answered 503, a peer is sent none) and the next pass asks again.
      if (r.settled === false) return 'due';
      this.lastDue = { state: this.state, now };
      if (Number.isFinite(r.wakeAt) && r.wakeAt > now && this.state === asked) recordWake = r.wakeAt;
    }
    const outcome = await this.ensureHead(now);
    // Quiet only when this pass changed nothing and both answers gave a time: an entry recorded,
    // a receipt or a head signed may make something else due at once (a `final` over the new
    // head), so the next pass asks again.
    if (outcome === 'fresh' && this.state === asked && recordWake !== null && this.headWake !== null) {
      this.quiet = { state: asked, now, until: Math.min(recordWake, this.headWake), status: st };
    }
    return outcome;
  }

  /** Whether this home's head may be due at clock `now`, for ordering only: false while the last
   * settle's quiet holds or the module's last `wakeAt` for the head has not come; true when no
   * answer is known (a slot not settled since it opened, or one whose head was just signed). The
   * module still decides, at the settle, whether a head is due. */
  headMayBeDue(now = this.clock()) {
    if (this.isQuiet(now)) return false;
    return !(this.headWake !== null && this.headWake !== undefined && now < this.headWake);
  }

  /** After a call was refused because this home's head is due (with too few fresh heads the module
   * verifies no call): settle this slot now, ahead of the scheduler's round, so the caller's retry
   * finds a fresh head. Not awaited: the refusal may be judged under the slot's lock, and the
   * settle queues behind it. Only when the head may be due (a settle that left the head fresh
   * would not help), one at a time, and not again within a second of one that left it due. */
  kickHead(now = this.clock()) {
    if (this.headSettling || !this.headMayBeDue(now) || now < this.headRetryAt) return;
    this.headSettling = this.lock(() => this.settleForRead())
      .then((outcome) => { if (outcome === 'due') this.headRetryAt = this.clock() + 1_000; })
      .catch((error) => this.note('head kick', `home ${this.key.memberId}: a settle after a refusal failed: ${error.message}`))
      .finally(() => { this.headSettling = null; });
  }

  /** Whether the last settle's quiet still holds at clock `now`: same state, and `now` in
   * [the reading it was given at, the earliest time anything can come due). */
  isQuiet(now = this.clock()) {
    const q = this.quiet;
    return Boolean(q && q.state === this.state && now >= q.now && now < q.until);
  }

  /** Serve this home's own head (`GET {base}/head`, `records/heads/<this home>.json`). §13.3:
   * the due head is produced and stored first; a due head that cannot be produced fails the
   * request (503, retryable) and the older head is never served. */
  async serveOwnHead(res) {
    const { HttpError, send } = this.deps;
    const outcome = await this.lock(() => this.settleForRead());
    if (outcome === 'due') throw new HttpError(503, 'The head is due and cannot be signed yet', { 'retry-after': '1' }, { result: 'unavailable' });
    const head = await this.headEnvelope();
    if (!head) throw new HttpError(404, 'No head');
    send(res, 200, head);
  }

  /** The stored head, only when no other head is due (§13.3); null otherwise. Under the lock. */
  async headIfFresh() {
    const outcome = await this.settleForRead();
    return outcome === 'due' ? null : this.headEnvelope();
  }

  async settleForRead() {
    try { return await this.settle(); }
    catch (error) { if (!(error instanceof ModuleError)) throw error; return 'due'; }
  }

  async headEnvelope() {
    const p = `heads/${this.key.memberId}.json`;
    if (!this.slot.current.has(p)) return null;
    return JSON.parse((await this.slot.readFile(p)).toString('utf8'));
  }

  status(now = this.clock()) { return this.wasm.call({ op: 'status', state: this.state, now }); }

  // -------------------------------------------------------------------------------------------
  // Suspension (operator behaviour): the slot's data is read-only. Every data write is refused
  // under the slot's lock, where every write commits, after its call (if it needs one) is
  // judged: a record, live value or blob chunk put, a forwarded head, and a
  // delete. A suspension is itself taken under that lock, so a write admitted before it ends
  // before it is answered, and none commits after it. The account's authority history is never
  // held back: history uploads (POST authority) and pending objects (POST pending: transitions,
  // vetoes, receipts) are taken as always, so the account can still appoint another home or
  // revoke this one, and this home keeps receipting. Reads (GET and HEAD: the slot, its head,
  // history and pending objects, records and blob chunks, the change feed and its long poll) and
  // the home's own upkeep (recording due entries, signing heads, forwarding) go on. Nothing is
  // deleted.

  /** A history write (an upload, pending objects, a forwarded head) of
   * `added` bytes, refused before the module is asked when the slot's history would pass
   * `historyBytes`: 507 `refused:historyQuota`. Checked before anything commits, so the state and
   * its files never part; what the home itself appends (entries, receipts, heads) is never
   * refused. Real histories are far below the default. */
  refuseIfHistoryFull(added) {
    const max = this.limits?.historyBytes ?? 0;
    if (!(max > 0)) return;
    const used = this.slot.bytes - (this.slot.dataBytes ?? 0);
    if (used + added > max) throw new this.deps.HttpError(507, 'Library history quota exceeded', {}, { result: 'refused:historyQuota' });
  }

  /** A write of `kind` (`data`, `history`) the disk has no room for: 507 `refused:diskFull`
   * (relay/disk.js), asked before the body is read or the lock taken, so nothing is stored. */
  async refuseIfDiskLow(kind) {
    await this.deps.disk?.refuse(kind, this.deps.HttpError);
  }

  /** Under the slot's lock. While the suspension's state on disk is uncertain (a write of it
   * failed part way), data writes stay refused: the state is reconciled first, and a write is
   * answered 503 `unavailable` if that fails too. */
  async refuseIfSuspended() {
    const { HttpError } = this.deps;
    if (this.suspensionUncertain) {
      try { await this.reconcileSuspensionLocked(); } catch (error) {
        this.note('suspension', `the suspension's state could not be read: ${error.message}`);
        throw new HttpError(503, 'The library is unavailable', { 'retry-after': '1' }, { result: 'unavailable' });
      }
    }
    if (this.suspended) throw new HttpError(403, 'This library is read-only', {}, { result: LAPSED });
  }

  /** Read the marker's presence from disk and make the directory durable, so what is on disk now
   * is what a restart reads; only then is the state certain again. Under the slot's lock. */
  async reconcileSuspensionLocked() {
    const st = await fsp.lstat(this.file(SUSPENSION_FILE)).catch((error) => { if (error.code === 'ENOENT') return null; throw error; });
    if (st && !st.isFile()) throw new Error(`${this.file(SUSPENSION_FILE)} is not a regular file`);
    await syncDir(this.slot.root);
    this.suspended = Boolean(st);
    this.suspensionUncertain = false;
  }

  /** Whether the marker is on disk now, whatever memory says (a release consults it). */
  async suspensionOnDisk() {
    const st = await fsp.lstat(this.file(SUSPENSION_FILE)).catch((error) => { if (error.code === 'ENOENT') return null; throw error; });
    return Boolean(st);
  }

  /** The operator's read of the state: reconciled first when it is uncertain. */
  async reconcileSuspension() {
    if (!this.suspensionUncertain) return;
    await this.lock(() => this.reconcileSuspensionLocked());
  }

  /**
   * Suspend (`on`) or resume the slot, durably before it is answered, under the slot's lock. The
   * marker is staged, fsynced and renamed into place (or removed), and the directory fsynced. If
   * any step fails the state is uncertain: data writes stay refused until it is reconciled, and the
   * request fails (a retry redoes every step, whatever the state in memory says, so a 204 always
   * means the intended state is durable).
   */
  async setSuspended(on) {
    await this.lock(async () => {
      if (on === this.suspended && !this.suspensionUncertain) return;
      this.suspensionUncertain = true;
      if (on) {
        const staged = path.join(this.slot.root, 'tmp', `${SUSPENSION_FILE}.${randomBytes(12).toString('hex')}`);
        const handle = await fsp.open(staged, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW, 0o600);
        try { await writeAll(handle, JSON.stringify({ suspended: true, at: this.clock() })); await handle.sync(); }
        catch (error) { await handle.close().catch(() => {}); await fsp.rm(staged, { force: true }); throw error; }
        await handle.close();
        try { await fsp.rename(staged, this.file(SUSPENSION_FILE)); } catch (error) { await fsp.rm(staged, { force: true }); throw error; }
      } else {
        await fsp.rm(this.file(SUSPENSION_FILE), { force: true });
      }
      await this.deps.reach?.(on ? 'suspension renamed' : 'suspension removed'); // a test hook (traced builds only)
      await syncDir(this.slot.root);
      this.suspended = on;
      this.suspensionUncertain = false;
    });
  }

  // -------------------------------------------------------------------------------------------
  // The replay table (§12.4). The module decides; this keeps the rows durable: an append-only
  // log, a reservation line (fsynced) before any effect, a completion line after it, and
  // recovery at start-up from the effect's own record.

  async openReplay() {
    // Fails closed: a log that cannot be read, or holds a damaged complete line, is never
    // compacted as if it were empty (the calls it holds would become new again).
    const entries = await readLogRows(this.file('replay.log'), replayRow((e) => typeof e.path === 'string'), 'The replay log');
    const pending = new Map();
    for (const e of entries) {
      this.logLines += 1;
      if (e.r) {
        this.addRow(e.r, { digest: e.d, at: e.at, signer: e.s, t: e.t });
        if (e.e && !e.t) pending.set(e.r, e.e); else pending.delete(e.r);
      } else if (e.c) {
        pending.delete(e.c);
        const row = this.rows.get(e.c);
        if (row) row.t = e.t;
      }
    }
    // A reservation left pending (by a crash, or a write that failed): completed if its effect
    // is there, else abandoned. Either way the row stays and the call is a replay.
    const rows = [...pending].map(([key, effect]) => {
      const now = this.slot.current.get(effect.path)?.sha256 ?? null;
      return { key, present: now !== null && now !== (effect.prior ?? null) };
    });
    if (rows.length) for (const s of this.wasm.call({ op: 'replay_recover', rows }).states) this.rows.get(s.key).t = s.state;
    await this.compactReplay();
  }

  addRow(key, row) {
    this.rows.set(key, row);
    let set = this.bySigner.get(row.signer);
    if (!set) this.bySigner.set(row.signer, (set = new Set()));
    set.add(key);
  }
  dropRows(keys) {
    for (const key of keys ?? []) {
      const row = this.rows.get(key);
      if (!row) continue;
      this.rows.delete(key);
      this.inFlight?.delete(key);
      const set = this.bySigner.get(row.signer);
      set?.delete(key);
      if (set && set.size === 0) this.bySigner.delete(row.signer);
    }
  }

  /** Rewrite the log with the rows the module keeps (§12.4 retention), plus `extra` lines. Each
   * row keeps its outcome; a write whose effect has not ended keeps its reservation line (its
   * effect, no outcome), so it is recovered from the effect's own record. The new log replaces
   * the old durably, like every append to it. */
  async compactReplay(extra = []) {
    const all = [...this.rows].map(([key, r]) => ({ key, at: r.at }));
    const keep = new Set(this.wasm.call({ op: 'replay_keep', now: this.clock(), rows: all }).keep);
    this.dropRows(all.map((r) => r.key).filter((k) => !keep.has(k)));
    const lines = [...this.rows].map(([key, r]) => {
      const effect = this.inFlight?.get(key);
      return JSON.stringify({ r: key, d: r.digest, s: r.signer, at: r.at, ...(effect ? { e: effect } : { t: r.t ?? 'completed' }) });
    });
    for (const e of extra) lines.push(JSON.stringify(e));
    const staged = path.join(this.slot.root, 'tmp', `replay.${randomBytes(12).toString('hex')}`);
    const handle = await fsp.open(staged, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW, 0o600);
    try { await writeAll(handle, lines.map((l) => l + '\n').join('')); await handle.sync(); }
    catch (error) { await handle.close().catch(() => {}); await fsp.rm(staged, { force: true }); throw error; }
    await handle.close();
    try { await fsp.rename(staged, this.file('replay.log')); }
    catch (error) { await fsp.rm(staged, { force: true }); throw error; }
    await syncDir(this.slot.root);
    // The append handle names the replaced file: the next append opens the new one.
    await this.closeReplay();
    this.logLines = lines.length;
  }

  /** Append to the log through one handle the slot keeps open (opened at the first append, and
   * again after a compaction replaces the file). Under the replay lock, or before serving. */
  async appendReplay(entry, durable) {
    if (this.replayBroken) throw this.replayBroken; // a part of a line could not be cut back
    this.replayHandle ??= await fsp.open(this.file('replay.log'), fsc.O_WRONLY | fsc.O_APPEND | fsc.O_CREAT | fsc.O_NOFOLLOW, 0o600);
    try { await appendLines(this.replayHandle, JSON.stringify(entry) + '\n', durable); }
    catch (error) {
      if (error.unrepaired) this.replayBroken = error;
      await this.closeReplay().catch(() => {}); // the next append opens the file afresh
      throw error;
    }
    this.logLines += 1;
  }

  /** Close the log's append handle (at compaction, release and shutdown). */
  async closeReplay() {
    const handle = this.replayHandle;
    this.replayHandle = null;
    await handle?.close();
  }

  /** The reservation, durable before any effect. A read's effect is not durable, so its
   * reservation is written completed (`completed(result, none)`); a write's names its effect
   * (the path and what was there before), so recovery can tell whether it happened. */
  async reserve(row, effect) {
    const line = { r: row.key, d: row.digest, s: row.signer, at: row.at, ...(effect ? { e: effect } : { t: 'completed' }) };
    await this.appendReplay(line, true);
    this.addRow(row.key, { digest: row.digest, at: row.at, signer: row.signer, t: effect ? undefined : 'completed' });
    if (effect) (this.inFlight ??= new Map()).set(row.key, effect);
    if (this.logLines > 2 * this.rows.size + 1024) await this.compactReplay();
  }
  /** The completion line of a reservation (under the replay lock, so a compaction never drops
   * it). Only once it is written is the reservation no longer pending. */
  async complete(key, t) {
    await this.replayLock(async () => {
      await this.appendReplay({ c: key, t }, false);
      this.inFlight?.delete(key);
      const row = this.rows.get(key);
      if (row) row.t = t;
    });
  }

  // -------------------------------------------------------------------------------------------
  // Who may do what (§13.4, §14): the module's `access` decision, all of it.

  /** `digest` and `keyInfo`: the body's SHA-256 and the call's replay key, when already computed. */
  async access(req, section, rest, effect, body, call = colophonCall(req), digest = null, keyInfo = null) {
    const { HttpError } = this.deps;
    return this.replayLock(async () => {
      let existing = null; let signerRows = [];
      if (call) {
        const k = keyInfo ?? this.wasm.call({ op: 'call_key', call });
        if (k.parsed) {
          const row = this.rows.get(k.key);
          existing = row ? { at: row.at, digest: row.digest } : null;
          signerRows = [...(this.bySigner.get(k.signer) ?? [])].map((key) => ({ key, at: this.rows.get(key).at }));
        }
      }
      // One clock reading, after the call's key and rows are looked up, for the count and the call.
      const now = this.clock();
      const share = this.signerShare(signerRows, now);
      const query = req.url.indexOf('?');
      const r = this.wasm.call({
        op: 'access', state: this.state, now, method: req.method, section, rest,
        call, existing, ...(share ? { signerLive: share.live, signerOldest: share.oldest } : { signerRows }),
        replayRows: this.limits.replayRows, base: this.base,
        path: routedPath(section, rest) + (query < 0 ? '' : req.url.slice(query)),
        ...(section === 'records' && rest === 'batch'
          ? { batchBody: b64(body) }
          : { bodySha256: digest ?? sha(body ?? Buffer.alloc(0)) }),
        reads: req.headers['colophon-reads'],
      });
      // With counts, the module answers `drop` where it would have listed the expired rows.
      if (r.drop) this.dropRows(share ? [...r.drop, ...share.expired] : r.drop);
      if (r.allowed) {
        if (r.reserve) await this.reserve(r.reserve, effect);
        this.readers?.note(r);
        return r;
      }
      if (r.retryAfter && r.result === 'unavailable') this.kickHead(now);
      switch (r.status) {
        case 401: throw new HttpError(401, 'A Colophon call is required', { 'www-authenticate': 'Colophon' });
        case 403: throw new HttpError(403, 'Forbidden', {}, { result: r.result, ...(r.why ? { why: r.why } : {}) });
        case 503: throw new HttpError(503, 'The home is unavailable', r.retryAfter ? { 'retry-after': String(r.retryAfter) } : {}, { result: r.result });
        case 429: throw new HttpError(429, 'Too many requests', { 'retry-after': String(r.retryAfter ?? 60) }, { result: r.result });
        case 405: throw new HttpError(405, 'Method not allowed', { allow: r.allow });
        case 400: throw new HttpError(400, r.error ?? 'Bad request');
        default: throw new HttpError(r.status ?? 404, 'Not found');
      }
    });
  }

  /** Judge a release while the slot is locked, before the relay takes it out of dispatch. */
  async authorizeCopyRelease(req) {
    const { HttpError } = this.deps;
    await this.rateGate(req, 'release');
    if (!this.status().testCopyClosed && await this.settleForRead() === 'due') {
      throw new HttpError(503, 'The home is unavailable');
    }
    await this.access(req, 'release', undefined, null, Buffer.alloc(0));
  }

  /** A principal's replay rows (`{key, at}`) as the module counts them at `now` (§12.4): how many
   * are retained, the oldest `at` among those, and the keys of the rest. Null when the rows must
   * be sent as they are: the loaded module does not say it takes counts (`limits.replayCounts`),
   * or the clock or a row's time is an integer JavaScript cannot subtract exactly. */
  signerShare(rows, now) {
    this.replayLimits ??= this.wasm.call({ op: 'limits' });
    const { retentionMs, replayCounts } = this.replayLimits;
    if (replayCounts !== true || !Number.isSafeInteger(now)) return null;
    let live = 0; let oldest = null; const expired = [];
    for (const { key, at } of rows) {
      if (Number.isInteger(at) && !Number.isSafeInteger(at)) return null;
      if (retainedAt(at, now, retentionMs)) { live += 1; if (oldest === null || at < oldest) oldest = at; } else expired.push(key);
    }
    return { live, oldest, expired };
  }

  // -------------------------------------------------------------------------------------------
  // HTTP. Returns true when it answered; false to let the relay's generic code serve the file,
  // the change feed or `GET {base}` (after the module allowed it).

  async rateGate(req, section, rest) {
    const { HttpError } = this.deps;
    await this.keepLease();
    if (section === 'records' && rest === 'batch' && !this.appointed) {
      throw new HttpError(404, 'Not found');
    }
    if (!this.rate.take(this.deps.clientAddress(req), this.clock())) {
      throw new HttpError(429, 'Too many requests', { 'retry-after': '60' });
    }
  }

  /** `carriesNoBody`, without a turn while a body that came in pieces has yet to say whether it is empty. */
  noBody(req) {
    const wait = req.headers['transfer-encoding'] && this.deps.withoutTurn;
    return wait ? wait(req, () => carriesNoBody(req)) : carriesNoBody(req);
  }

  /** `work` is the relay's record of this request: an allowed read of a record gets its `kind`. */
  async handle(req, res, url, section, rest, work) {
    const { HttpError, send, readBody, clampInt } = this.deps;
    const rawPath = req.url.split('?', 1)[0];
    if (rawPath !== `/v1/libraries/${this.slot.name}${routedPath(section, rest)}` || !isCanonicalHomePath(rawPath)) {
      throw new HttpError(400, 'Noncanonical home path');
    }
    await this.rateGate(req, section, rest);
    if (section === 'requests') {
      if (req.url.includes('?')) throw new HttpError(400, 'Join request URLs take no query');
      await this.handleRequests(req, res, rest);
      return true;
    }
    if (section === 'readers') {
      if (req.url.includes('?')) throw new HttpError(400, 'The list of readers takes no query');
      await this.handleReaders(req, res, rest);
      return true;
    }
    if (section === 'routes') {
      if (req.url.includes('?')) {
        throw new HttpError(400, 'Invalid notice route URL');
      }
      await this.handleRoutes(req, res, rest);
      return true;
    }
    if (section === 'records' && rest === 'batch') {
      const call = colophonCall(req);
      if (req.method === 'POST' && !call) {
        throw new HttpError(401, 'A Colophon call is required', { 'www-authenticate': 'Colophon' });
      }
      const body = await this.deps.readBatchBody(req, url);
      const validation = this.wasm.call({ op: 'validate_batch', batchBody: b64(body) });
      if (!validation.allowed) throw new HttpError(validation.status, validation.error ?? 'Record exceeds the relay limit');
      await this.lock(async () => {
        const { records } = await this.access(req, section, rest, null, body, call);
        const ownHead = records.find((r) => r.status === 200 && r.path === `heads/${this.key.memberId}.json`);
        if (ownHead && await this.settleForRead() === 'due') ownHead.status = 503;
        await this.deps.serveBatch(res, this.slot, records);
      });
      return true;
    }
    if (section === 'stream') {
      if (rest === undefined) throw new HttpError(426, 'WebSocket upgrade required', { upgrade: 'websocket' });
      if (rest !== 'ticket' || req.url.includes('?')) throw new HttpError(404, 'Not found');
      if (req.method !== 'POST') throw new HttpError(405, 'Method not allowed', { allow: 'POST' });
      if (!await this.noBody(req)) throw new HttpError(400, 'A ticket request takes no body', { connection: 'close' });
      // Mint under the lock: the standing the module judged is the committed state's.
      await this.lock(async () => {
        const allowed = await this.access(req, section, rest, null, Buffer.alloc(0));
        try {
          if (this.slot.closing) throw new HttpError(503, 'Home unavailable');
          send(res, 200, this.stream.mint(allowed), { 'cache-control': 'no-store' });
        } finally { await this.complete(allowed.reserve.key, 'completed'); }
      });
      return true;
    }
    const method = req.method;
    const writing = section === 'records' && method === 'PUT';
    // Final authorization binds the write to the received bytes under the slot lock.
    const recordWrite = writing && typeof rest === 'string' && !rest.startsWith('heads/');
    if (recordWrite) {
      const call = colophonCall(req);
      const keyInfo = call ? this.wasm.call({ op: 'call_key', call }) : null;
      if (!keyInfo?.parsed || !keyInfo.hasBodyDigest) {
        // Preserve the module's challenge, method and pre-genesis decisions.
        await this.access(req, section, rest, null, null, call, null, keyInfo);
        throw new HttpError(401, 'A Colophon write call is required');
      }
      await this.refuseIfDiskLow('data'); // before the body is read, the lock taken or anything stored
      const body = await readBody(req, rest?.startsWith('blobs/') ? this.limits.blobBytes : this.limits.recordBytes);
      await this.lockedWrite(req, res, url, section, rest, body, call, keyInfo);
      return true;
    }
    // Reads of the change feed and of the history (pages, and the history's own files):
    // judged and selected over one state.
    const historyFile = (method === 'GET' || method === 'HEAD') && section === 'records'
      && typeof rest === 'string' && rest !== `heads/${this.key.memberId}.json` && !url.search
      && HISTORY_DIRS.has(rest.split('/')[0]);
    if (historyFile || section === 'changes' || (section === 'authority' && method === 'GET') || (section === 'pending' && method !== 'POST')) {
      await this.lockedRead(req, res, url, section, rest);
      return true;
    }
    // The account's history is taken inside the disk's reserve, refused only when even it has
    // no room (and then the answer says nothing was stored): before the call is reserved.
    if (writing || ((section === 'authority' || section === 'pending') && method === 'POST')) await this.refuseIfDiskLow('history');
    // Heads (anyone may forward one; the module checks it) record their own effect, or none.
    const effect = writing ? { path: rest, prior: this.slot.current.get(rest)?.sha256 ?? null } : null;
    const allowed = await this.access(req, section ?? '', rest ?? null, effect, null);
    await this.deps.reach?.(`access ${section ?? ''}`); // a test hook (traced builds only)
    // A write the relay's own code would serve (a delete) is refused here; the others are
    // refused under the lock where they commit.
    if (method !== 'GET' && method !== 'HEAD' && section === 'records' && !writing) await this.lock(() => this.refuseIfSuspended());
    if (!section) return false;
    if (section === 'head') { await this.serveOwnHead(res); return true; }
    if (section === 'authority') {
      const body = await readBody(req, this.limits.authorityBodyBytes, 'history');
      // A test marker (traced builds only): the upload holds the slot's lock. The provisioning
      // door holds the operator slot's lock from a grant's verification to its durable write,
      // so an upload (a revocation) to that slot is ordered before or after it, never between.
      // A test may pause the upload here, holding the lock.
      await this.lock(async () => {
        if (this.deps.reach) await this.deps.reach('authority locked'); else this.trace('authority locked');
        return this.postAuthority(res, body);
      });
      return true;
    }
    if (section === 'pending') {
      const body = await readBody(req, this.limits.pendingBodyBytes, 'history');
      await this.lock(() => this.postPending(res, body));
      return true;
    }
    if (section === 'records') {
      if (!writing && rest === `heads/${this.key.memberId}.json` && (method === 'GET' || method === 'HEAD')) { await this.serveOwnHead(res); return true; }
      if (!writing) { if (work) work.kind = allowed.kind; return false; } // a read the module allowed: the relay serves the file
      if (url.search) throw new HttpError(400, 'Record URLs take no query');
      await this.putHead(req, res, rest);
      return true;
    }
    throw new HttpError(404, 'Not found');
  }

  /**
   * The operator's read of this library's authority, for a checker that verifies calls of the
   * library's members (a membership proof) without the history being public: `head` (this home's
   * signed head), `authority` and `pending` pages, as `GET {base}/head|authority|pending` serve
   * them. Only what any member could read; admitted by the operator token in relay.js.
   */
  async operatorRead(req, res, url, section) {
    if (section === 'head') { await this.serveOwnHead(res); return; }
    await this.lockedRead(req, res, url, section, undefined, true);
  }

  /** `GET {base}/changes`, `GET {base}/authority`, `GET {base}/pending[/<digest>]`. The call is
   * judged and what it reads is selected under the slot's lock, over one state: a revocation
   * commits wholly before both or wholly after. A long poll then waits outside the lock, and
   * ends when the state changes (relay.js, serveChanges). */
  async lockedRead(req, res, url, section, rest, operator = false) {
    const { HttpError, send, clampInt } = this.deps;
    let judged = null;
    await this.lock(async () => {
      // The operator's own read (relay.js, `operatorLibrary`) was admitted by its token already.
      if (!operator) await this.access(req, section, rest ?? null, null, null);
      await this.deps.reach?.(`access ${section}`); // a test hook (traced builds only)
      if (section === 'changes') {
        judged = { commits: this.commits, page: this.deps.firstChanges(req, url, rest, this.slot) };
        return;
      }
      if (section === 'records') { await this.deps.serveRecord(req, res, this.slot, rest); return; }
      const after = () => clampInt(url.searchParams.get('after'), 0, 0, Number.MAX_SAFE_INTEGER);
      const limit = () => clampInt(url.searchParams.get('limit'), 64, 1, 64);
      if (section === 'authority') {
        let page;
        try { page = this.wasm.call({ op: 'authority_page', state: this.state, now: this.clock(), after: after(), limit: limit() }); }
        catch (error) { if (error instanceof ModuleError) throw new HttpError(503, 'The home cannot serve its history now'); throw error; }
        const envelopes = (list) => list.map((e) => JSON.parse(unb64(e)));
        const body = { entries: envelopes(page.entries), receipts: envelopes(page.receipts ?? []), more: page.more };
        if (page.displaced) body.displaced = envelopes(page.displaced);
        send(res, 200, body);
        return;
      }
      if (rest === undefined || rest === null) {
        let page;
        try { page = this.wasm.call({ op: 'pending_page', state: this.state, now: this.clock(), after: after(), limit: limit() }); }
        catch (error) { if (error instanceof ModuleError) throw new HttpError(503, 'The home cannot list its pending objects now'); throw error; }
        send(res, 200, {
          objects: page.objects.map((o) => ({ seq: o.seq, digest: o.digest, kind: o.kind, envelope: JSON.parse(unb64(o.envelope)) })),
          more: page.more,
        });
        return;
      }
      const r = this.wasm.call({ op: 'pending_object', state: this.state, now: this.clock(), digest: rest });
      if (!r.found) throw new HttpError(404, 'Not found');
      send(res, 200, { envelope: JSON.parse(unb64(r.envelope)), receipts: r.receipts.map((x) => JSON.parse(unb64(x))) });
    });
    if (judged) await this.deps.serveChanges(req, res, url, this.slot, rest, judged);
  }

  /** `PUT {base}/records/<path>` (not a head). The call is
   * judged, and its reservation names the effect (what is at the path now), under the slot's
   * lock, which the write holds until it is stored: an upload that revokes the writer is ordered
   * wholly before the judgement or wholly after the write, never between them. */
  async lockedWrite(req, res, url, section, rest, body, call, keyInfo) {
    const { HttpError } = this.deps;
    await this.deps.reach?.(`${section} locking`); // a test hook (traced builds only)
    await this.lock(async () => {
      const effect = { path: rest, prior: this.slot.current.get(rest)?.sha256 ?? null };
      const digest = sha(body); // once, for the call, the index and the ETag
      const allowed = await this.access(req, section, rest, effect, body, call, digest, keyInfo);
      await this.deps.reach?.(`access ${section}`); // a test hook (traced builds only)
      const key = allowed.reserve?.key;
      if (this.suspended || this.suspensionUncertain) {
        // Judged first, so the caller's own call is what is refused (a request with no call is
        // challenged, as always); the reservation ends with no effect, and the call is spent.
        try { await this.refuseIfSuspended(); } catch (error) { if (key) await this.complete(key, 'completed'); throw error; }
      }
      if (!kindsAdmit(this.deps.kinds?.(), rest)) {
        // A paid slot covers some kinds of data (its plan); a write of another kind is refused after
        // the judgement, like a suspension, so the call is spent and the reservation ends unused.
        if (key) await this.complete(key, 'completed');
        throw new HttpError(403, "This kind of data is not part of this library's plan", {}, { result: 'refused:noEntitlement' });
      }
      let ended = false;
      try {
        if (url.search) throw new HttpError(400, 'Record URLs take no query');
        await this.putRecord(req, res, rest, body, digest, allowed.signer);
        ended = true;
      } finally {
        // A write that ended with an error may still have stored its file (its index line could
        // not be logged, say): it stays pending, and the next start decides by what is on disk.
        if (key && ended) await this.complete(key, 'completed');
      }
    });
  }

  async handleRoutes(req, res, id) {
    const { HttpError, send, readBody, isJsonType } = this.deps;
    const posting = req.method === 'POST' && id === undefined;
    let body;
    if ((req.method === 'GET' || req.method === 'DELETE') && !await this.noBody(req)) {
      throw new HttpError(400, 'This request takes no body', { connection: 'close' });
    }
    if (posting) {
      if (!isJsonType(req.headers['content-type'])) throw new HttpError(415, 'Content-Type must be application/json');
      await this.refuseIfDiskLow('data');
      body = await readBody(req, ROUTE_BODY_BYTES);
    }
    await this.lock(async () => {
      const allowed = await this.access(req, 'routes', id ?? null, null, body);
      const key = allowed.reserve.key;
      try {
        if (req.method === 'GET') {
          const routes = Array.from(this.routes, ([id, { kind, reaches, by }]) => ({ id, kind, reaches, by }));
          send(res, 200, { routes });
          return;
        }
        // The keyed ID, ownership, caps and the route's form are the module's.
        const principal = allowed.signer;
        const r = this.wasm.call({
          op: 'route_change', method: req.method, key: this.routeKey, principal,
          routes: Array.from(this.routes, ([id, { by }]) => ({ id, by })),
          ...(posting ? { body: b64(body) } : { id }),
        });
        if (!r.allowed) {
          if (r.status === 400) throw new HttpError(400, r.error ?? 'Invalid notice route');
          if (r.status === 404) throw new HttpError(404, 'Route not found');
          throw new HttpError(r.status, 'Refused', {}, { result: r.result });
        }
        const routes = new Map(this.routes);
        if (posting) routes.set(r.id, { ...r.route, by: principal });
        else routes.delete(r.id);
        await this.saveRoutes(routes);
        this.routes = routes;
        this.stream.route(r.id, posting ? 'put' : 'delete', posting ? routes.get(r.id) : null);
        if (posting) send(res, r.created ? 201 : 200, { id: r.id });
        else { res.writeHead(204); res.end(); }
      } finally { await this.complete(key, 'completed'); }
    });
  }

  /**
   * The inbox of devices asking to join this library (`colophon_core::v05::inbox`): `POST
   * /requests` (a device's own signed request, open), `GET /requests/<id>` (its answer, open),
   * `GET /requests` and `POST /requests/<id>/decline` (the library's own keys and devices, with a
   * call). Who may do what, and every bound, is the module's; the inbox is kept in `inbox.json`.
   */
  async handleRequests(req, res, rest) {
    const { HttpError, send, readBody, isJsonType } = this.deps;
    const posting = req.method === 'POST' && rest === undefined;
    const declining = typeof rest === 'string' && rest.endsWith('/decline');
    let body = Buffer.alloc(0);
    if (posting) {
      if (!isJsonType(req.headers['content-type'])) throw new HttpError(415, 'Content-Type must be application/json');
      await this.refuseIfDiskLow('data');
      body = await readBody(req, JOIN_REQUEST_BYTES);
    } else if (!await this.noBody(req)) {
      throw new HttpError(400, 'This request takes no body', { connection: 'close' });
    }
    await this.lock(async () => {
      const allowed = await this.access(req, 'requests', rest ?? null, null, body);
      const key = allowed.reserve?.key;
      try {
        const action = posting ? 'post' : declining ? 'decline' : rest === undefined ? 'list' : 'status';
        const id = rest === undefined ? undefined : declining ? rest.slice(0, -'/decline'.length) : rest;
        const r = this.wasm.call({
          op: 'inbox', action, state: this.state, inbox: this.inbox, now: this.clock(),
          ...(posting ? { body: b64(body), caller: this.deps.clientAddress(req), reads: req.headers['colophon-reads'] } : {}), ...(id ? { id } : {}),
        });
        if (typeof r.inbox === 'string') {
          await this.writeJson('inbox.json', { inbox: r.inbox });
          this.inbox = r.inbox;
        }
        if (!r.allowed) throw inboxRefusal(HttpError, r);
        const nostore = { 'cache-control': 'no-store' };
        if (action === 'list') send(res, 200, { requests: r.requests }, nostore);
        else if (action === 'post') send(res, r.created ? 201 : 200, { id: r.id, ...r.status }, nostore);
        else send(res, 200, r.status, nostore);
      } finally { if (key) await this.complete(key, 'completed'); }
    });
  }

  /** `GET /readers`: who follows this library, as this home noted it (readers.js), for the
   * library's own keys and devices, with a call. */
  async handleReaders(req, res, rest) {
    const { HttpError, send } = this.deps;
    if (!await this.noBody(req)) throw new HttpError(400, 'This request takes no body', { connection: 'close' });
    await this.lock(async () => {
      const allowed = await this.access(req, 'readers', rest ?? null, null, Buffer.alloc(0));
      try { send(res, 200, this.readers.list(), { 'cache-control': 'no-store' }); }
      finally { await this.complete(allowed.reserve.key, 'completed'); }
    });
  }

  /** A head forwarded by another current home (§13.1). Anyone may send one: the module checks
   * it, and says which head to serve for that home. */
  async putHead(req, res, recordPath) {
    const { readBody } = this.deps;
    const body = await readBody(req, 8192);
    await this.lock(async () => {
      await this.refuseIfSuspended();
      await this.deps.reach?.('head write locked'); // a test hook (traced builds only)
      this.refuseIfHistoryFull(body.length);
      const r = this.wasm.call({ op: 'admit_one', state: this.state, now: this.clock(), bytes: b64(body), path: recordPath });
      await this.commit(r.state);
      await this.materialize(r.store);
      if (r.outcome !== 'ok') { await this.answerOutcome(res, r); return; }
      res.writeHead(200, { 'content-length': 0 });
      res.end();
    });
  }

  /** Store a record write the module allowed. Under the lock (see lockedWrite). `by`: who signed the call. */
  async putRecord(req, res, recordPath, body, digest, by) {
    const { HttpError, send } = this.deps;
    const conditional = req.headers['if-none-match'];
    // A file whose name is taken is compared, not judged again: it stays or it conflicts, also while the library is stopped here.
    if (conditional === '*' && this.slot.current.has(recordPath)) {
      const status = await this.slot.putImmutable(recordPath, body, digest);
      res.writeHead(status, { etag: `"${digest}"`, 'content-length': 0 });
      res.end();
      return;
    }
    const check = this.wasm.call({ op: 'check_record', state: this.state, now: this.clock(), path: recordPath, bytes: b64(body), by });
    if (!check.allowed) {
      // A stopped home says nothing about the record, and has no time to name: it works again once it is updated.
      if (check.code === 'unavailable') throw new HttpError(503, 'The library is unavailable', {}, { result: 'unavailable' });
      send(res, 422, { result: check.code, ...(check.why ? { why: check.why } : {}) }); return;
    }
    const wait = check.charged ? this.day.wait(check.author, by, body.length, this.clock()) : 0;
    if (wait) throw new HttpError(429, 'Too many records without effect today', { 'retry-after': String(Math.ceil(wait / 1000)) }, { result: 'refused:overQuota' });
    let status;
    if (conditional === '*') status = await this.slot.putImmutable(recordPath, body, digest);
    else if (conditional !== undefined) throw new HttpError(400, 'Only If-None-Match: * is supported');
    else if (recordPath.startsWith('state/')) {
      const expected = req.headers['if-match'];
      if (!expected || !/^"[0-9a-f]{64}"$/.test(expected)) throw new HttpError(428, 'Live replacement requires If-Match');
      status = await this.slot.replaceRequest(recordPath, body, expected, digest);
    } else throw new HttpError(428, 'Immutable records require If-None-Match: *');
    if (check.charged) this.day.add(check.author, by, body.length, this.clock());
    if (check.result) { // stored, for the clocks of later ones; the law gives it no effect
      send(res, status, { result: check.result, ...(check.why ? { why: check.why } : {}) }, { etag: `"${digest}"` });
      return;
    }
    res.writeHead(status, { etag: `"${digest}"`, 'content-length': 0 });
    res.end();
  }

  async answerOutcome(res, r) {
    const { send } = this.deps;
    if (r.outcome === 'conflict') return send(res, 409, (await this.headIfFresh()) ?? null);
    if (r.outcome === 'primary') return send(res, 421, { endpoints: r.endpoints });
    if (r.result === 'newerFormat' && typeof r.unreadableKind === 'string') {
      const kind = /^[A-Za-z0-9._-]{1,80}$/.test(r.unreadableKind) ? r.unreadableKind : 'authority entry';
      const upgrade = r.requiredVersion ? `Colophon ${r.requiredVersion} or later` : 'a newer Colophon';
      const storage = r.nothingStored ? 'Nothing was stored.' : 'The refused entry was not stored.';
      const cannot = r.why ? `cannot judge this ${kind}: ${r.why}` : `runs an older Colophon and cannot read this ${kind}`;
      return send(res, 422, { result: r.result, ...(r.why ? { why: r.why } : {}) }, {
        'Colophon-Diagnostic': `Home ${new URL(this.base).origin} ${cannot}. Upgrade the home to ${upgrade}. ${storage} Upload the entry again after upgrading.`,
        ...(r.requiredVersion ? { 'Colophon-Required-Version': r.requiredVersion } : {}),
        ...(Number.isSafeInteger(r.refusedSeq) ? { 'Colophon-Refused-Seq': String(r.refusedSeq) } : {}),
      });
    }
    return send(res, 422, { result: r.result });
  }

  async postAuthority(res, body) {
    const { send } = this.deps;
    this.refuseIfHistoryFull(body.length);
    const r = this.wasm.call({ op: 'post_authority', state: this.state, now: this.clock(), body: b64(body) });
    await this.commit(r.state, r.notify); // even a refusal changes state (§13.1)
    await this.deps.reach?.('authority committed'); // a test hook (traced builds only)
    // The first successful appointment in a committed upload is permanent for this slot.
    if (r.appointed) this.appointed = true;
    await this.materialize(r.store);
    this.publishNotices(r.notify);
    const receipts = await this.signReceipts(r.sign);
    const head = r.appointed ? await this.settle() : 'fresh';
    if (r.outcome !== 'ok') return this.answerOutcome(res, r);
    // A due head that could not be produced yet is not answered with the older one (§13.3).
    return send(res, 200, { head: head === 'due' ? null : await this.headEnvelope(), receipts });
  }

  async postPending(res, body) {
    const { send } = this.deps;
    this.refuseIfHistoryFull(body.length);
    const r = this.wasm.call({ op: 'post_pending', state: this.state, now: this.clock(), body: b64(body) });
    await this.commit(r.state, r.notify);
    await this.materialize(r.store);
    this.publishNotices(r.notify);
    const receipts = await this.signReceipts(r.sign);
    if (r.outcome !== 'ok') return send(res, 422, r.results);
    return send(res, 200, { receipts });
  }

  // -------------------------------------------------------------------------------------------
  // The scheduler: recording entries when due (§8.7), heads (§13.3), and forwarding to the
  // account's other homes (§13.1). Driven by the relay's clock; the module decides, this runs it.

  async tick() {
    if (this.ticking) return; // one scheduler pass at a time
    this.ticking = true;
    try { await this.tickOnce(); } finally { this.ticking = false; }
  }

  /** Test builds only (`--test-clock` with COLOPHON_RELAY_TRACE=1): a synchronous marker on
   * stderr, so a test that kills the process can tell where it was. */
  trace(what) { if (this.tracing) writeSync(2, `trace ${what}\n`); }

  async tickOnce() {
    this.push?.run(); // never waited for: a push service delays nothing else
    await this.lock(async () => {
      await this.keepLease();
      await this.settle();
    });
    // Calls to other homes happen outside the lock (two homes forwarding to each other would
    // otherwise wait on one another), and each peer has its own pass: the tick starts them and
    // does not wait, so one slow or silent peer delays neither this home's settling nor its
    // forwarding to any other peer. (Shutdown waits for the start: quiesce.)
    this.forwarding = this.forwardAll().catch((error) => this.note('forward', `forwarding could not start: ${error.message}`));
  }

  /** Start a forwarding pass to every peer that has none running (§13.1). */
  async forwardAll() {
    if (this.stopping?.signal.aborted) return; // shutting down: no new pass
    // One start at a time: a tick that comes while the last start still waits for the lock adds
    // nothing to the lock's queue (a queue growing every tick would delay every request).
    if (this.startingPasses) return;
    this.startingPasses = true;
    let st;
    // While quiet, the status settle read for this same state is still the module's answer.
    try { st = await this.lock(async () => (this.isQuiet() ? this.quiet.status : this.status())); } catch (error) {
      this.note('forward', `forwarding could not start: ${error.message}`);
      return;
    } finally { this.startingPasses = false; }
    if (this.stopping?.signal.aborted) return;
    const resolve = typeof this.resolve === 'function' ? this.resolve() : this.resolve;
    this.passes ??= new Map();
    // Bounded: at most `forwardPeersPerSlot` passes run for this slot, and `forwardPasses` for the
    // whole home (`deps.forwarding`, shared by every slot). A peer left out gets its pass at a
    // later tick, when one has ended.
    const budget = this.deps?.forwarding ?? (this.ownForwarding ??= { running: 0, max: Infinity });
    const perSlot = this.limits?.forwardPeersPerSlot ?? Infinity;
    // Round robin: each start begins after the last peer the previous one started, so peers early
    // in the list cannot take every pass while the bounds are full.
    const peers = st.peers ?? [];
    const first = peers.length ? (this.forwardCursor ?? 0) % peers.length : 0;
    let lastStarted = -1;
    for (let i = 0; i < peers.length; i += 1) {
      const at = (first + i) % peers.length;
      const peer = peers[at];
      const endpoint = (peer.endpoints ?? [])[0];
      if (!endpoint || this.passes.has(peer.id)) continue; // its last pass is still running
      if (this.passes.size >= perSlot || budget.running >= budget.max) {
        this.note('forward budget', `forwarding passes are at their bound (${this.passes.size} here, ${budget.running} in all); the rest wait for a later tick`);
        break;
      }
      // Nothing was due on the last pass. A refused head can come due before quiet ends.
      // The marker holds for the state and the very quiet it was set in: a clock that stepped
      // back makes a new quiet (settle asks again), and the peer gets a pass at that reading.
      const idle = this.forwardIdle?.get(peer.id);
      if (idle && idle.state === this.state && idle.quiet === this.quiet && this.isQuiet()
          && (idle.refusedAt == null || waitingToResend(idle.refusedAt))) continue;
      const base = (resolve?.[endpoint.replace(/\/$/, '')] ?? endpoint).replace(/\/$/, '');
      const row = (this.forward.peers[peer.id] ??= { after: 0, retry: [], head: '' });
      row.retry ??= [];
      budget.running += 1;
      lastStarted = at;
      const pass = this.forwardTo(base, row, peer.id)
        .then(() => this.note(`forward ${peer.id}`, ''))
        .catch((error) => this.note(`forward ${peer.id}`, `forwarding to home ${peer.id} failed (it will be retried): ${error.message}`))
        .finally(() => { this.passes.delete(peer.id); budget.running -= 1; });
      this.passes.set(peer.id, pass);
    }
    if (lastStarted >= 0) this.forwardCursor = lastStarted + 1;
  }

  async fetchPeer(target, init) {
    const url = new URL(target);
    if (url.username || url.password || url.hash || url.search ||
        (url.protocol !== 'https:' && !(this.allowPrivatePeers && url.protocol === 'http:')) ||
        (!this.allowPrivatePeers && (url.port || isIP(url.hostname) || url.hostname.startsWith('[')))) {
      throw new Error('Invalid peer endpoint: a home sends to another over https, to a host name with no port');
    }
    let response;
    if (this.allowPrivatePeers) {
      response = await fetch(url.href, { ...init, redirect: 'manual' });
    } else {
      // Dial the checked IP directly. Keep the appointed name for HTTP Host, TLS SNI
      // and certificate verification, so a second DNS answer cannot redirect a request.
      const { signal } = init;
      signal.throwIfAborted();
      let abort;
      const interrupted = new Promise((_, reject) => {
        abort = () => reject(signal.reason);
        signal.addEventListener('abort', abort, { once: true });
      });
      let addresses;
      try {
        addresses = await Promise.race([(this.lookupPeer ?? lookup)(url.hostname, { all: true }), interrupted]);
      } finally { signal.removeEventListener('abort', abort); }
      if (!addresses.length || !addresses.every(({ address }) => isPublicPeerAddress(address))) {
        throw new Error('Refused peer address');
      }
      signal.throwIfAborted();
      // node:https returns the first HTTP response and never follows a Location header.
      response = await new Promise((resolve, reject) => {
        const req = https.request({ hostname: addresses[0].address, servername: url.hostname,
          path: url.pathname, method: init.method, agent: false, rejectUnauthorized: true, signal,
          headers: { ...init.headers, host: url.host, 'content-length': Buffer.byteLength(init.body) } }, res => {
          resolve({ status: res.statusCode, headers: new Headers(res.headers), body: Readable.toWeb(res) });
        });
        req.on('error', reject);
        req.end(init.body);
      });
    }
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => {});
      throw new Error('Peer redirect refused');
    }
    return response;
  }

  /** A request to another home: its own time limit, or shutdown, whichever comes first. */
  peerSignal(timeout) {
    const limit = AbortSignal.timeout(timeout);
    return this.stopping ? AbortSignal.any([limit, this.stopping.signal]) : limit;
  }

  /** At shutdown or release: no new forwarding pass or push, and the running ones stop waiting. */
  stop() {
    this.stopping ??= new AbortController();
    if (!this.stopping.signal.aborted) this.stopping.abort(new Error('the relay is closing'));
  }

  /**
   * At shutdown, after the requests in flight on the slot have ended: no new forwarding pass;
   * the passes running stop waiting on other homes (each request is aborted) and are waited
   * for, with the forwarding state they save; then whatever is queued on the slot's locks.
   * What a pass commits under the lock finishes, as always: state is never left torn.
   */
  async quiesce() {
    this.stop();
    await this.forwarding;
    await Promise.allSettled([...(this.passes?.values() ?? [])]);
    await this.push?.running;
    await this.saving;
    await this.lock(async () => {});
    await this.replayLock?.(async () => {});
    await this.saving;
    await this.readers?.flush();
    await (this.replayLock ? this.replayLock(() => this.closeReplay()) : this.closeReplay());
  }

  /** Persist the forwarding rows, one write at a time (passes to several peers run at once). */
  saveForward() {
    // A snapshot taken under the lock when the save is asked for, not the live rows at write time.
    const snapshot = this.lock(async () => JSON.parse(JSON.stringify(this.forward)));
    this.saving = (this.saving ?? Promise.resolve()).then(async () => this.writeJson('forward.json', await snapshot)).catch((error) => {
      this.note('forward.json', `the forwarding state could not be saved: ${error.message}`);
      return false;
    });
    return this.saving;
  }

  /** Offer one listed object to a peer, with what the module sends with it (its receipts).
   * Returns whether it was delivered (the module reads the peer's answer); receipts the peer
   * returns are admitted like any forwarded receipt. */
  async offer(base, objects, peerId, deadline) {
    const timeout = Math.min(PEER_TIMEOUT_MS, deadline - Date.now());
    if (timeout <= 0) return false;
    const r = await this.fetchPeer(`${base}/pending`, { signal: this.peerSignal(timeout), method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ objects }) });
    // Bounded: a peer's answer (its receipts) is read up to `peerAnswerBytes`, and an answer over
    // it counts as not delivered (offered again later), never held whole.
    const body = await readCapped(r, this.limits?.peerAnswerBytes ?? 1024 * 1024);
    const a = this.wasm.call({ op: 'peer_answer', status: r.status, body: b64(body) });
    if (a.receipts?.length) {
      await this.lock(async () => {
        const back = this.wasm.call({ op: 'post_pending', state: this.state, now: this.clock(), body: b64(Buffer.from(JSON.stringify({ objects: a.receipts.slice(0, 16) }))) });
        await this.commit(back.state, back.notify);
        await this.materialize(back.store);
        this.publishNotices(back.notify);
      });
    }
    if (!a.delivered) this.note(`offer ${peerId}`, `home ${peerId} did not take a forwarded object yet (${a.why}); it will be offered again`);
    return a.delivered;
  }

  /** An offer that counts a failed request as not delivered. */
  async tryOffer(base, objects, peerId, deadline) {
    try { return await this.offer(base, objects, peerId, deadline); } catch (error) {
      this.note(`offer ${peerId}`, `home ${peerId} could not be reached (${error.message}); the object will be offered again`);
      return false;
    }
  }

  /** What to forward for the object this home still lists at exactly `seq` (the module says:
   * the object and its receipts), or null when it lists nothing there. */
  async listed(seq) {
    const r = await this.lock(async () => this.wasm.call({ op: 'forward_objects', state: this.state, now: this.clock(), seq }));
    return r.objects.length ? r.objects.map((o) => JSON.parse(unb64(o))) : null;
  }

  /** One forwarding pass to one peer (§13.1: a home MUST forward), bounded in requests and
   * network wait time (local lock/state commits finish atomically), in this order: (1) objects
   * newly listed since the last pass, transitions and vetoes before receipts, so an in-window
   * transition or veto never waits behind a backlog; (2) this
   * home's entries the peer lacks and its head; (3) the backlog of objects the peer has not taken
   * (`retry`), the oldest first, a bounded number per pass, those still not taken going to the
   * back. Requests time out on their own, so a peer that never answers holds only its own pass. */
  async forwardTo(base, row, peerId) {
    const save = () => this.saveForward();
    const deadline = Date.now() + PASS_MS;
    (this.forwardIdle ??= new Map()).delete(peerId);
    let seen; let quiet;
    // (1) New objects, at most a page per pass.
    const page = await this.lock(async () => {
      seen = this.state; quiet = this.quiet;
      return this.wasm.call({ op: 'pending_page', state: this.state, now: this.clock(), after: row.after, limit: NEW_PER_PASS });
    });
    const urgent = (o) => (o.kind === 'transition' || o.kind === 'veto' ? 0 : 1);
    const fresh = [...page.objects].sort((x, y) => urgent(x) - urgent(y) || x.seq - y.seq);
    // The cursor moves past the page only together with the page's misses, so no saved state
    // has the one without the other.
    const missed = [];
    for (const o of fresh) {
      const objects = Date.now() < deadline ? await this.listed(o.seq) : null;
      if (Date.now() >= deadline) { missed.push(o.seq); continue; }
      if (objects && !await this.tryOffer(base, objects, peerId, deadline)) missed.push(o.seq);
    }
    if (page.objects.length) { row.after = page.objects[page.objects.length - 1].seq; row.retry.push(...missed); }
    await save();
    // (2) Entries and the head.
    const sent = Date.now() < deadline ? await this.forwardEntries(base, row, peerId, deadline) : true;
    // (3) The backlog.
    const todo = [...new Set(row.retry)];
    const now = todo.slice(0, RETRY_PER_PASS);
    const rest = todo.slice(RETRY_PER_PASS);
    const again = [];
    for (const seq of now) {
      if (Date.now() >= deadline) { again.push(seq); continue; }
      const object = await this.listed(seq);
      if (!object) continue; // recorded or expired: no longer listed, nothing left to forward
      if (!await this.tryOffer(base, object, peerId, deadline)) again.push(seq);
    }
    row.retry = [...rest, ...again];
    await save();
    // Nothing was there to send, over a state nothing changed during the pass.
    if (!page.objects.length && !missed.length && !todo.length && !row.retry.length && sent === false && this.state === seen && this.quiet === quiet) {
      this.forwardIdle.set(peerId, { state: seen, quiet, refusedAt: row.refusedHead?.at });
    }
  }

  /** §13.1: the entries of this home's history after the peer's latest head (a recording entry
   * the peer has not appended, above all), ahead of the head, so the peer can sign a head over
   * them; when the homes are on different branches (the module says `exchange`), this home's
   * branch from the last shared entry, after its head, so the peer holds the head that covers
   * them and keeps them as evidence. The same suffix is offered again at most every 2 s while the
   * peer's head lags (the time is kept with the forwarding state; a clock that moved back offers
   * it again at once); an immediate entry a non-primary peer refused (421) for want of this
   * home's head is offered again right after the head. */
  async forwardEntries(base, row, peerId, deadline) {
    if (Date.now() >= deadline) return true;
    const { fwd, head } = await this.lock(async () => {
      // Settling can append entries. Capture the head first, then the entries from that
      // same state, so an append during the network request cannot advance this head.
      const head = await this.headIfFresh();
      const fwd = this.wasm.call({ op: 'forward_entries', state: this.state, now: this.clock(), peer: peerId });
      return { fwd, head };
    });
    const sendEntries = async (force) => {
      if (!fwd.entries.length) return 0;
      const mark = `${fwd.from}:${fwd.entries.length}:${sha(fwd.entries[fwd.entries.length - 1])}`;
      const now = Date.now();
      const at = row.entriesAt ?? 0;
      if (!force && mark === row.entries && waitingToResend(at, now)) return 0;
      if (now >= deadline) return 0;
      row.entries = mark; row.entriesAt = now;
      await this.saveForward();
      const status = await sendBatch(fwd.from, fwd.entries.map((e) => JSON.parse(unb64(e))));
      // The peer may now have the history it lacked at its last refusal.
      if (status >= 200 && status < 300) delete row.refusedHead;
      return status;
    };
    const receipts = (fwd.receipts ?? []).map((r) => JSON.parse(unb64(r)));
    const sendBatch = async (from, entries, attached = receipts) => {
      const body = JSON.stringify({ from, entries, receipts: attached });
      const timeout = Math.min(PEER_TIMEOUT_MS, deadline - Date.now());
      if (timeout <= 0) return 0;
      const r = await this.fetchPeer(`${base}/authority`, { signal: this.peerSignal(timeout), method: 'POST', headers: { 'content-type': 'application/json' }, body });
      if (r.status === 413 && entries.length > 1) {
        await r.body?.cancel().catch(() => {});
        const half = Math.floor(entries.length / 2);
        const first = await sendBatch(from, entries.slice(0, half), attached);
        if (!(first >= 200 && first < 300) && !(fwd.exchange && first === 409)) return first;
        return sendBatch(from + half, entries.slice(half), attached);
      }
      const said = r.status === 200 ? '' : await noteText(r);
      if (r.status === 200) await r.body?.cancel().catch(() => {});
      this.note(`entries ${peerId}`, r.status === 200 ? '' : `home ${peerId} did not take this home's entries from ${from}: ${r.status} ${said}`);
      return r.status;
    };
    // A peer may have recorded this home's removal before this home learns of it.
    // Pace a repeated 422 like an entry suffix, without acknowledging the head.
    const text = head && JSON.stringify(head);
    const mark = head && sha(text);
    const waiting = () => row.refusedHead?.mark === mark && waitingToResend(row.refusedHead.at);
    const putHead = async (force = false) => {
      if (Date.now() >= deadline) return;
      // §13.3: a head the home is due to replace never leaves it, to a peer either.
      if (!head || mark === row.head || (!force && waiting())) return;
      // A peer can take our head but miss its entry. Once both branches
      // converge, the normal suffix no longer contains that evidence.
      // Offer only the exact displaced body verified by the module.
      const next = this.headMark(head);
      const old = row.offered;
      if (next && old?.digest !== next.digest) {
        if (old) {
          const page = await this.lock(async () => this.wasm.call({
            op: 'authority_page', state: this.state, now: this.clock(), after: old.seq - 1, limit: 1,
          }));
          const entry = page.displaced?.map((e) => JSON.parse(unb64(e)))
            .find((e) => sha(unb64(e.body)) === old.digest);
          if (entry) {
            const status = await sendBatch(old.seq, [entry], []);
            // §13.1 answers 409 even when retaining a losing candidate.
            if (status !== 200 && status !== 409) return;
          }
        }
        // Remember the offer before PUT: the peer may commit it even
        // when we time out. A failed re-offer above leaves it due.
        row.offered = next;
        if (await this.saveForward() === false) {
          row.offered = old;
          return;
        }
      }
      const timeout = Math.min(PEER_TIMEOUT_MS, deadline - Date.now());
      if (timeout <= 0) return;
      const r = await this.fetchPeer(`${base}/records/heads/${this.key.memberId}.json`, { signal: this.peerSignal(timeout), method: 'PUT', headers: { 'content-type': 'application/json' }, body: text });
      if (r.status === 200) {
        await r.body?.cancel().catch(() => {});
        row.head = mark;
        delete row.refusedHead;
        await this.saveForward();
        this.note(`head ${peerId}`, '');
      } else {
        if (r.status === 422) row.refusedHead = { mark, at: Date.now() };
        this.note(`head ${peerId}`, `home ${peerId} refused this home's head: ${r.status} ${await noteText(r)}`);
      }
    };
    // No entry the peer lacks, and this head was taken or is waiting for its retry.
    if (!fwd.entries.length && head && (mark === row.head || waiting())) return false;
    if (fwd.exchange) {
      await putHead();
      await sendEntries(false);
      return true;
    }
    const status = await sendEntries(false);
    // A rejected or throttled upload cannot be followed by a head covering missing entries.
    // 421 deliberately needs the covering head first; exchange mode already sent it above.
    if (!fwd.entries.length || (status >= 200 && status < 300) || status === 421) {
      await putHead(status === 421);
      if (status === 421) await sendEntries(true);
    }
    return true;
  }
}
