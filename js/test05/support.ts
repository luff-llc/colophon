// Shared by the Bun run and the browser run: nothing here touches Node, Bun or the DOM.
import {
  ColophonSession, FetchHomeTransport, glue, MemoryDeviceSecrets, MemoryMedium, MemoryPrivateStore, plain, SecretBytes, WebCryptoKeyProvider,
  type AdditionalController, type AsyncKeyProvider, type DeviceSecretStore, type HistoryAccess, type HomeConfiguration, type HomeTransport, type KeyAssertion, type KeyDescriptor, type PublicKeys,
  type AccessRequest, type PrivateStore, type ServiceTerms, type RecordMedium, type RequestInfo, type SigningStep, type WriteReceipt,
} from '../src/session/index.js';

export function assert(condition: unknown, message: string | (() => string)): asserts condition {
  if (!condition) throw new Error(`assertion failed: ${typeof message === 'function' ? message() : message}`);
}
export function equal<T>(actual: T, expected: T, message: string): void {
  assert(actual === expected, () => `${message}: expected ${String(expected)}, got ${String(actual)}`);
}
export const sleep = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms));
export const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** One device of a test account: a session over its own medium, with WebCrypto keys and private state in memory. */
export class Device {
  readonly session: ColophonSession;
  private constructor(readonly medium: RecordMedium, readonly member: AsyncKeyProvider, readonly owner: AsyncKeyProvider, session: ColophonSession) { this.session = session; }
  static async make(options: {
    medium?: RecordMedium; member?: AsyncKeyProvider; owner?: AsyncKeyProvider; homes?: HomeConfiguration[]; createWithoutHome?: boolean;
    additional?: AdditionalController[]; namespaces?: string[]; services?: ServiceTerms[]; libraryNamespaces?: string[]; now?: () => number; history?: HistoryAccess; headQuorum?: number; secrets?: DeviceSecretStore;
    privateStore?: PrivateStore; exchangeTimeMs?: number; memberKind?: glue.AccountMemberKind; label?: string;
  } = {}): Promise<Device> {
    const medium = options.medium ?? new MemoryMedium();
    const member = options.member ?? await WebCryptoKeyProvider.generate();
    const owner = options.owner ?? await WebCryptoKeyProvider.generate();
    const session = new ColophonSession({
      memberLabel: options.label ?? 'Test device', namespaces: options.namespaces ?? ['notes'], services: options.services, libraryNamespaces: options.libraryNamespaces, now: options.now, medium, privateStore: options.privateStore ?? new MemoryPrivateStore(),
      keys: member, ownerController: owner, homes: options.homes ?? [], createWithoutHome: options.createWithoutHome ?? (options.homes === undefined),
      additionalControllers: options.additional ?? [], deviceSecrets: options.secrets ?? new MemoryDeviceSecrets(), history: options.history,
      headQuorum: options.headQuorum, exchangeTimeMs: options.exchangeTimeMs, memberKind: options.memberKind,
    });
    return new Device(medium, member, owner, session);
  }
  close(): void { this.session.shutdown(); }
  describe(): string {
    const s = this.session.state;
    return `phase ${JSON.stringify(s.phase)} error ${s.lastError ?? '-'} issues ${JSON.stringify(s.homeIssues)} faults ${JSON.stringify(s.homeFaults.map(f => [glue.ExchangeFaultKind[f.fault.kind], f.fault.status, f.fault.code, f.fault.what, f.fault.why]))} sync ${JSON.stringify(s.syncState)}`;
  }
}

/** A passkey in software: it signs the way an authenticator does and counts how often a person was asked. */
export class SoftPasskey implements AsyncKeyProvider {
  readonly form = glue.SignForm.Webauthn;
  asked = 0;
  private constructor(private readonly keys: CryptoKeyPair, private readonly signing: Uint8Array) {}
  static async make(): Promise<SoftPasskey> {
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    return new SoftPasskey(keys, new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)));
  }
  async publicKeys(): Promise<PublicKeys> { return { signing: this.signing.slice(), agreement: new Uint8Array() }; }
  async keyDescriptor(): Promise<KeyDescriptor> {
    return { form: this.form, signing: this.signing.slice(), rp: 'id.example.com', credential: this.signing.slice(1, 17), origins: [], authorityOrigins: [] };
  }
  async sign(): Promise<Uint8Array> { throw new Error('a passkey signs no raw bytes'); }
  async sharedSecret(): Promise<SecretBytes> { throw new Error('a passkey agrees on no secret'); }
  assert(challenge: string, prfSalt?: Uint8Array): Promise<KeyAssertion> { return this.answer(challenge, prfSalt); }
  /** An answer that says only that someone was there, not who. */
  assertUnverified(challenge: string): Promise<KeyAssertion> { return this.answer(challenge, undefined, 1); }
  /** An answer to the same question on a page at another address. */
  assertAt(origin: string, challenge: string): Promise<KeyAssertion> { return this.answer(challenge, undefined, 5, origin); }
  private async answer(challenge: string, prfSalt?: Uint8Array, flags = 5, origin = 'https://id.example.com'): Promise<KeyAssertion> {
    this.asked++;
    const sha = async (...parts: Uint8Array[]): Promise<Uint8Array> =>
      new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(parts.flatMap(p => [...p]))));
    const text = (value: string): Uint8Array => new TextEncoder().encode(value);
    const clientData = text(JSON.stringify({ challenge, origin, type: 'webauthn.get' }));
    const authenticatorData = new Uint8Array([...await sha(text('id.example.com')), flags, 0, 0, 0, 0]);
    const signed = new Uint8Array([...authenticatorData, ...await sha(clientData)]);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.keys.privateKey, signed));
    // An authenticator answers in DER.
    const integer = (bytes: Uint8Array): number[] => {
      const start = bytes.findIndex(b => b !== 0);
      const body = [...bytes.slice(start)];
      if (body[0]! >= 0x80) body.unshift(0);
      return [2, body.length, ...body];
    };
    const body = [...integer(raw.slice(0, 32)), ...integer(raw.slice(32))];
    return { signature: new Uint8Array([0x30, body.length, ...body]), authenticatorData, clientData,
      prf: prfSalt && SecretBytes.adopt(await sha(text('test-prf'), prfSalt)) };
  }
  async prf(salt: Uint8Array): Promise<SecretBytes> { return (await this.assert('AAAA', salt)).prf!; }
}

/** The number of admitted records in a namespace's fold (`view_json`). */
export async function admitted(session: ColophonSession, namespace = 'notes'): Promise<number> {
  const v = JSON.parse(await session.view(namespace)) as { ok?: boolean; value?: { admitted?: unknown[] } };
  assert(v.ok === true, () => `view refused: ${JSON.stringify(v)}`);
  assert(Array.isArray(v.value?.admitted), 'no admitted list');
  return v.value.admitted.length;
}
/** A note, written as the Rust journey writes it. */
export function note(session: ColophonSession, id: string): Promise<WriteReceipt> {
  return session.perform({ namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id, text: id }) }, session.observedRevision);
}

/** Where the relays run: a Bun process spawns them; a browser asks the test server to. */
export interface RelayHost {
  freePort(): Promise<number>;
  /** Starts `bun relay/server.js --test-clock` on `port` for `account` at `base`, with the home key `jwk`; `config` is
   *  added to its config file (such as `provision`). */
  start(spec: { port: number; account: string; base: string; jwk: JsonWebKey; peers: { base: string; port: number }[]; config?: Record<string, unknown>; tickMs?: number; nowMs?: number }): Promise<void>;
  /** The URL that reaches the relay's slot (`/v1/libraries/home`) on `port` from this runtime. */
  local(port: number): string;
  /** Sets the relay's test clock to now. */
  touchClock(port: number): Promise<void>;
  /** Sets the relay's test clock to `ms` (a host with an injected clock). */
  setClock?(port: number, ms: number): Promise<void>;
  /** Runs one scheduler pass of the relay (heads, recording entries) and waits for it: the relay's test hook. */
  tick?(port: number): Promise<void>;
  stopAll(): Promise<void>;
}

const b64url = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/**
 * The real relay as a home. Its key is a P-256 key this test made (extractable, so the relay can be given it as a
 * private JWK: a test key, never an account key); the home's signed member request is made with the same key.
 */
export class RelayHome {
  private started = false;
  private constructor(readonly host: RelayHost, readonly base: string, readonly port: number, private readonly signing: CryptoKeyPair, private readonly point: Uint8Array, private readonly agreement: Uint8Array,
    private readonly clock?: () => number) {}
  /**
   * With `clock`, the relay runs on that clock (set before every request and pass) with no scheduler timer: heads are
   * published only by `tick()`, so nothing waits on real time.
   */
  static async make(host: RelayHost, base: string, clock?: () => number): Promise<RelayHome> {
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const agreement = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    return new RelayHome(host, base, await host.freePort(), signing,
      new Uint8Array(await crypto.subtle.exportKey('raw', signing.publicKey)), new Uint8Array(await crypto.subtle.exportKey('raw', agreement.publicKey)), clock);
  }
  async touch(): Promise<void> {
    if (this.clock && this.host.setClock) await this.host.setClock(this.port, this.clock()); else await this.host.touchClock(this.port);
  }
  /** One scheduler pass of the relay, on its clock, finished: the deterministic way to publish heads. */
  async tick(): Promise<void> {
    if (!this.host.tick) throw new Error('this relay host has no tick hook');
    await this.touch();
    await this.host.tick(this.port);
  }
  get id(): string { return glue.account_key_id(this.point); }
  async start(account: string, peers: RelayHome[], config?: Record<string, unknown>): Promise<void> {
    if (this.started) return;
    const jwk = await crypto.subtle.exportKey('jwk', this.signing.privateKey);
    await this.host.start({ port: this.port, account, base: this.base, jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d }, peers: peers.map(p => ({ base: p.base, port: p.port })), config,
      ...(this.clock ? { tickMs: 0, nowMs: this.clock() } : {}) });
    this.started = true;
  }
  /** The home's signed member request (§9.1) naming `account`, as a home service answers it. */
  async memberRequest(account: string, terms = '{"serves":["home"]}'): Promise<Uint8Array> {
    const spec = new glue.RequestSpec(account, this.point, this.agreement, 'Relay home', glue.AccountMemberKind.Server, terms,
      glue.account_format_date(BigInt((this.clock?.() ?? Date.now()) - 5000)), undefined, undefined, [`${this.base}/`]);
    const request = glue.AccountRequest.prepare(spec);
    const step = plain<SigningStep>(request.step());
    const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.signing.privateKey, new Uint8Array(step.body)));
    const info = plain<RequestInfo>(request.finish(new glue.Signature(signature, undefined, undefined)));
    request.free();
    return info.raw;
  }
  /**
   * The session's transport to this relay: the account's `https://` name goes to the process on loopback (plain `http`
   * allowed for loopback only, by the SDK's testing option) through the SDK's own `FetchHomeTransport`, and the
   * relay's clock is set to now first. `refusals` collects the `result` of every 403.
   */
  transport(refusals?: string[]): HomeTransport {
    const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
    return {
      send: async (request, signal) => {
        await this.touch();
        assert(request.url.startsWith(this.base), `a request for another host: ${request.url}`);
        const answer = await inner.send({ ...request, url: this.host.local(this.port) + request.url.slice(this.base.length) }, signal);
        if (answer.status === 403 && refusals) {
          let result = '-';
          try { result = (JSON.parse(new TextDecoder().decode(answer.body)) as { result?: string }).result ?? '-'; } catch { /* not JSON */ }
          refusals.push(result);
        }
        return answer;
      },
    };
  }
  /** The transport to anything at this relay's origin, such as its meeting place, and to the library's place on it. */
  originTransport(): HomeTransport {
    const inner = new FetchHomeTransport({ allowingLoopbackHttp: true }), library = this.transport();
    const from = new URL(this.base).origin, to = new URL(this.host.local(this.port)).origin;
    return { send: async (request, signal) => {
      if (request.url.startsWith(this.base)) return library.send(request, signal);
      await this.touch();
      assert(request.url.startsWith(`${from}/`), `a request for another host: ${request.url}`);
      return inner.send({ ...request, url: to + request.url.slice(from.length) }, signal);
    } };
  }
  /** This relay's door (`POST /v1/provision`) as this runtime reaches it. */
  get door(): string { return this.host.local(this.port).replace(/\/v1\/libraries\/home$/, '/v1/provision'); }
  /** A transport to the door that sets the relay's clock to now first. */
  doorTransport(): HomeTransport {
    const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
    return { send: async (request, signal) => { await this.touch(); return inner.send(request, signal); } };
  }
  /** The transport to a slot this relay provisioned: `base` (its `https://` name) goes to `/v1/libraries/<slot>` on loopback. */
  slotTransport(base: string, slot: string): HomeTransport {
    const inner = new FetchHomeTransport({ allowingLoopbackHttp: true });
    const local = this.host.local(this.port).replace(/\/home$/, `/${slot}`);
    return {
      send: async (request, signal) => {
        await this.touch();
        assert(request.url.startsWith(base), `a request for another host: ${request.url}`);
        return inner.send({ ...request, url: local + request.url.slice(base.length) }, signal);
      },
    };
  }
}
export { b64url };

// Pairing before approval (§7.3, §9.1)

/**
 * The six-digit code between a joining device and an approving one, each through its own session, with the messages passed
 * between them as an app would carry them: the request with the commitment, the nonce, the reveal. Both screens' digits
 * are compared and both devices confirm. Returns the request the approving device approves and its confirmed pairing.
 */
export async function pairByCode(joining: ColophonSession, approving: ColophonSession): Promise<{ request: AccessRequest; pairing: glue.AccountPairing }> {
  const raw = await joining.exportRequest();
  const j = await joining.beginJoinPairing();
  const start = await approving.beginApproval(j.commitment());
  const reveal = j.receive_nonce(start.nonce);
  assert(reveal !== undefined, 'a code-path joiner reveals');
  const code = await approving.approvalCode(start.pairing, reveal.e, reveal.nb);
  equal(code, j.digits(), 'both screens show the same six digits');
  assert(/^\d{6}$/.test(code), 'six digits');
  j.confirm(); start.pairing.confirm();
  const info = plain<RequestInfo>(glue.account_request_info(raw));
  const request: AccessRequest = { id: info.member, label: info.label, kind: info.kind, termsJson: info.termsJson, record: info.raw, namespaces: [], access: [] };
  return { request, pairing: start.pairing };
}

/** Pairs by the code and approves. */
export async function approveByCode(joining: ColophonSession, approving: ColophonSession, termsJson?: string): Promise<void> {
  const { request, pairing } = await pairByCode(joining, approving);
  await approving.approve(request, pairing, termsJson);
}

/** The scan path: the approving device scans the joining device's request (its canonical envelope) and approves it. */
export async function approveByScan(joining: ColophonSession, approving: ColophonSession, termsJson?: string): Promise<void> {
  const scanned = await approving.scanRequest(await joining.exportRequest());
  await approving.approve(scanned.request, scanned.pairing, termsJson);
}
