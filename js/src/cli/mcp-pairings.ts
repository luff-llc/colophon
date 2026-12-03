import { randomUUID, timingSafeEqual } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { FilePrivateStore, SecretDirectory } from '../session/node.js';
import { CliError } from './args.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const lifetime = 10 * 60_000;
export const libraryRead = 'library.read';
const idPattern = /^[a-f0-9-]{36}$/;

export function randomSecret(): string {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

export function sha256(value: string): Promise<ArrayBuffer> {
  return crypto.subtle.digest('SHA-256', encoder.encode(value));
}

function matches(digest: ArrayBuffer, expected: string): boolean {
  if (!/^[a-f0-9]{64}$/.test(expected)) return false;
  const bytes = Uint8Array.from(expected.match(/../g)!, byte => parseInt(byte, 16));
  return timingSafeEqual(digest, bytes.buffer);
}

interface Pairing {
  id: string;
  name: string;
  client: string;
  scopes: string[];
  code: string;
  expires: number;
  secretHash: string;
}

export class McpPairings {
  private readonly directory: SecretDirectory;
  constructor(directory: SecretDirectory) {
    this.directory = new SecretDirectory(join(directory.path, 'mcp-pairings'));
  }

  private read<T>(name: string): T | undefined {
    const bytes = this.directory.read(name, 4096);
    return bytes && JSON.parse(decoder.decode(bytes)) as T;
  }

  // A fully written file is published only if its name is free. Competing CLI
  // processes cannot overwrite an approval, denial or one-time key issuance.
  private insert(name: string, value: unknown): void {
    this.directory.insert(name, encoder.encode(JSON.stringify(value)));
  }

  private entries(): Pairing[] {
    return readdirSync(this.directory.path, { withFileTypes: true }).flatMap(file => {
      if (!file.name.startsWith('request-') || !idPattern.test(file.name.slice(8))) return [];
      const pairing = this.read<Pairing>(file.name);
      return pairing ? [pairing] : [];
    });
  }

  private state(pairing: Pairing) {
    if (this.read(`revoked-${pairing.id}`)) return 'denied';
    const decision = this.read<{ state: 'approved' | 'denied' }>(`decision-${pairing.id}`);
    if (decision?.state === 'denied') return 'denied';
    if (decision?.state === 'approved' && this.read(`key-${pairing.id}`)) return 'approved';
    if (pairing.expires <= Date.now()) return 'expired';
    return decision?.state ?? 'pending';
  }

  list() {
    return this.entries().flatMap(pairing => {
      const state = this.state(pairing);
      if (state !== 'pending' && state !== 'approved') return [];
      const { id, name, client, scopes: requestedScopes, expires } = pairing;
      return [{ id, name, client, requestedScopes, scopes: [libraryRead], state, ...(state === 'pending' && { code: pairing.code }),
        ...(!this.read(`key-${id}`) && { expiresAt: new Date(expires).toISOString() }) }];
    });
  }

  async request(name: string, client: string, scopes: string[]) {
    if (!scopes.includes(libraryRead)) throw new CliError('invalidScopes', 'The pairing must request library.read.');
    const id = randomUUID();
    const secret = randomSecret();
    const secretHash = hex(new Uint8Array(await sha256(secret)));
    const active = this.entries().filter(pairing => pairing.expires > Date.now());
    if (active.filter(pairing => this.state(pairing) === 'pending').length >= 3) {
      throw new CliError('tooManyPairings', 'Approve or deny an existing request first.');
    }
    let code: string;
    do {
      const digits = String(crypto.getRandomValues(new Uint32Array(1))[0]! % 1_000_000).padStart(6, '0');
      code = digits.slice(0, 3) + '-' + digits.slice(3);
    } while (active.some(pairing => pairing.code === code));
    const pairing: Pairing = { id, name, client, scopes, code, secretHash, expires: Date.now() + lifetime };
    // The request has a fresh UUID. Publish it with the SDK's atomic rename.
    await new FilePrivateStore(this.directory.path).write(`request-${id}`, encoder.encode(JSON.stringify(pairing)));
    return { id, secret, code, state: 'pending', scopes: [libraryRead], expiresAt: new Date(pairing.expires).toISOString() };
  }

  decide(code: string, state: 'approved' | 'denied') {
    const pairing = this.entries().find(entry => entry.code === code && this.state(entry) === 'pending');
    if (!pairing) throw new CliError('pairingNotFound', 'No pending pairing with that verification code.');
    return this.decidePairing(pairing, state);
  }

  private decidePairing(pairing: Pairing, state: 'approved' | 'denied') {
    if (this.state(pairing) !== 'pending') throw new CliError('pairingNotFound', 'This pairing is no longer pending.');
    const nonce = randomUUID();
    const name = `decision-${pairing.id}`;
    this.insert(name, { state, nonce });
    if (this.read<{ nonce: string }>(name)?.nonce !== nonce) {
      throw new CliError('pairingNotFound', 'This pairing has already been answered.');
    }
    return { id: pairing.id, state };
  }

  async approveNext(seconds: number, compare: (request: { name: string; client: string; code: string }) => Promise<string>) {
    const until = performance.now() + seconds * 1000;
    for (;;) {
      const pairing = this.entries().filter(entry => this.state(entry) === 'pending')
        .sort((a, b) => a.expires - b.expires || a.id.localeCompare(b.id))[0];
      if (pairing) {
        const { name, client, code } = pairing;
        if ((await compare({ name, client, code })).trim() !== code) {
          throw new CliError('codeMismatch', 'The verification codes do not match. The pairing is still pending.');
        }
        return this.decidePairing(pairing, 'approved');
      }
      const remaining = until - performance.now();
      if (remaining <= 0) throw new CliError('pairingTimeout', 'No pairing request arrived in time.');
      await new Promise(resolve => setTimeout(resolve, Math.min(200, remaining)));
    }
  }

  approved() {
    return this.entries().filter(pairing => this.state(pairing) === 'approved').map(({ id, name }) => ({
      id, name, lastUsed: this.read<string>(`used-${id}`) ?? null,
    }));
  }

  markUsed(id: string): void {
    void new FilePrivateStore(this.directory.path).write(`used-${id}`, encoder.encode(JSON.stringify(new Date().toISOString())))
      .catch(() => { /* a usage timestamp is advisory */ });
  }

  events() {
    return this.entries().flatMap(pairing => {
      const { id } = pairing;
      const decision = this.read<{ state: 'approved' | 'denied' }>(`decision-${id}`);
      const events: { id: string; event: 'approved' | 'denied' | 'expired' | 'revoked' }[] = [];
      if (decision) events.push({ id, event: decision.state });
      if (this.read(`revoked-${id}`)) events.push({ id, event: 'revoked' });
      else if (this.state(pairing) === 'expired') events.push({ id, event: 'expired' });
      return events;
    });
  }

  revoke(id: string) {
    const pairing = idPattern.test(id) ? this.read<Pairing>(`request-${id}`) : undefined;
    if (!pairing || this.state(pairing) !== 'approved') throw new CliError('pairingNotFound', 'No approved pairing with that ID.');
    this.insert(`revoked-${id}`, true);
    this.directory.remove(`key-${id}`);
    return { id, state: 'revoked' };
  }

  async collect(id: string, secret: string) {
    if (!idPattern.test(id)) return;
    const digest = await sha256(secret);
    const pairing = this.read<Pairing>(`request-${id}`);
    if (!pairing || !matches(digest, pairing.secretHash)) return;
    const state = this.state(pairing);
    const publicFields = { id, code: pairing.code, name: pairing.name };
    if (state !== 'approved') return { ...publicFields, state };
    const file = `key-${id}`;
    if (this.read(file)) return { ...publicFields, state: 'collected' };
    const token = 'mrg_' + randomSecret();
    const hash = hex(new Uint8Array(await sha256(token)));
    const current = this.state(pairing);
    if (current !== 'approved') return { ...publicFields, state: current };
    this.insert(file, { hash, scopes: [libraryRead] });
    if (this.read(`revoked-${id}`)) {
      this.directory.remove(file);
      return { ...publicFields, state: 'denied' };
    }
    if (this.read<{ hash: string }>(file)?.hash !== hash) return { ...publicFields, state: 'collected' };
    return { ...publicFields, state, token, scopes: [libraryRead], mcp: '/mcp' };
  }

  async authorizedPairing(token: string): Promise<string | undefined> {
    const digest = await sha256(token);
    let authorized: string | undefined;
    for (const file of readdirSync(this.directory.path, { withFileTypes: true })) {
      if (!file.name.startsWith('key-') || !idPattern.test(file.name.slice(4))) continue;
      const id = file.name.slice(4);
      const key = this.read<{ hash: string; scopes: string[] }>(file.name);
      if (key && matches(digest, key.hash) && key.scopes.includes(libraryRead) &&
          !this.read(`revoked-${id}`)) authorized = id;
    }
    return authorized;
  }
}
