import { join } from 'node:path';
import {
  ColophonSession, FetchHomeTransport, HomeLimits, HomeTransportError, ProvisionRefusal, glue, homeRefusal, init,
  type HomeTransport, type ServiceTerms,
} from '../session/index.js';
import { FileDeviceSecrets, FileKeyProvider, FileMedium, FilePrivateStore, SecretDirectory } from '../session/node.js';
import { CliError, usage } from './args.js';

export type Role = 'owner' | 'agent' | 'device' | 'server';
export interface RecordScope { namespace: string; access: 'read' | 'write' }
export interface Configuration {
  role: Role;
  label: string;
  home: string;
  records: RecordScope[];
  account?: string;
  history?: 'public' | 'members';
  services?: ServiceTerms[];
  /** The subdirectory holding this directory's current member key, once it has taken a fresh one. */
  memberKeys?: string;
  /** Member IDs this directory used before, to revoke once the current one is admitted. */
  retired?: string[];
}

const filename = 'cli.json';
const replacement = 'cli.next.json';
const kinds = { owner: 'Device', device: 'Device', agent: 'Agent', server: 'Server' } as const;
const decoder = new TextDecoder();
const encoder = new TextEncoder();

export function homeUrl(text: string): string {
  if (!HomeLimits.isAllowed(text, false) || /[?#\\\s]/.test(text)) usage('Expected an HTTPS home URL without credentials, a query or a fragment.');
  const url = new URL(text);
  if (url.port || url.pathname.includes('@')) usage('Home call audiences use the default HTTPS port and a path without @.');
  return url.href.replace(/\/+$/, '');
}

export function load(directory: SecretDirectory): Configuration | undefined {
  // A replacement that was written whole and not yet moved into place is the configuration.
  const bytes = directory.read(replacement, 32 * 1024) ?? directory.read(filename, 32 * 1024);
  if (!bytes) return undefined;
  try { return JSON.parse(decoder.decode(bytes)) as Configuration; }
  catch { throw new CliError('malformed', 'The state directory configuration is invalid.'); }
}

export function configure(directory: SecretDirectory, config: Configuration): Configuration {
  const bytes = encoder.encode(JSON.stringify(config));
  if (bytes.length > 32 * 1024) usage('The account configuration is too large.');
  directory.insert(filename, bytes);
  const held = load(directory);
  if (JSON.stringify(held) !== JSON.stringify(config)) {
    throw new CliError('destinationChanged', 'This state directory is already configured. Use another --dir.');
  }
  return config;
}

/** Replaces the configuration: the new one is stored whole before the old one is removed. */
export function replaceConfiguration(directory: SecretDirectory, config: Configuration): void {
  const bytes = encoder.encode(JSON.stringify(config));
  if (bytes.length > 32 * 1024) usage('The account configuration is too large.');
  directory.remove(replacement);
  directory.insert(replacement, bytes);
  directory.remove(filename);
  directory.insert(filename, bytes);
  directory.remove(replacement);
}

export type OpenOptions = { transport?: HomeTransport; provisionToken?: string; readOnly?: boolean };

export async function open(directory: SecretDirectory, config: Configuration, options: OpenOptions) {
  await init();
  const root = directory.path;
  const baseTransport = options.transport ?? new FetchHomeTransport();
  const transport: HomeTransport = options.readOnly ? {
    send: async (request, signal) => {
      // Exchange can publish pending records on a writable member. Only the batch POST reads.
      if (request.method !== 'GET' && !(request.method === 'POST' && request.url === config.home + '/records/batch')) {
        throw new HomeTransportError('invalidRequest', 'The read-only MCP session blocked a home write.');
      }
      return baseTransport.send(request, signal);
    },
  } : baseTransport;
  let provisioningError: unknown;
  const request = config.role === 'owner' && !options.readOnly ? async (account: string): Promise<Uint8Array> => {
    try {
      const url = new URL(config.home);
      const slot = url.pathname.split('/').at(-1)!;
      const body = encoder.encode(JSON.stringify({ slot, base: config.home, account }));
      const headers = [{ name: 'Content-Type', value: 'application/json' }, { name: 'Content-Length', value: String(body.length) }];
      if (options.provisionToken) {
        if (!/^[A-Za-z0-9._~+/=-]+$/.test(options.provisionToken)) usage('Invalid provisioning token.');
        headers.push({ name: 'Authorization', value: `Bearer ${options.provisionToken}` });
      }
      const answer = await transport.send({ method: 'POST', url: url.origin + '/v1/provision', body, headers });
      if (answer.status !== 200) throw new ProvisionRefusal(answer.status, homeRefusal(answer)?.code);
      return answer.body;
    } catch (error) { provisioningError = error; throw error; }
  } : undefined;
  const session = new ColophonSession({
    memberLabel: config.label,
    memberKind: glue.AccountMemberKind[kinds[config.role]],
    namespaces: config.records.map(record => record.namespace),
    services: config.services,
    medium: new FileMedium(join(root, 'records')),
    privateStore: new FilePrivateStore(join(root, 'private')),
    keys: await FileKeyProvider.openOrCreate(config.memberKeys ? join(root, config.memberKeys) : root),
    ownerController: config.role === 'owner' ? await FileKeyProvider.openOrCreate(join(root, 'owner')) : undefined,
    deviceSecrets: new FileDeviceSecrets(join(root, 'secrets')),
    homes: [{ endpoint: config.home, request, transport }],
    history: config.history ?? 'members',
  });
  return { session, provisioningError: () => provisioningError };
}

function syncRefusal(session: ColophonSession): string | undefined {
  if (session.phase.kind === 'stopped' || session.phase.kind === 'updateRequired') return 'newerFormat';
  if (session.homeFaults.some(({ fault }) => fault.code === 'newerFormat')) return 'newerFormat';
  const me = session.members.find(m => m.id === session.memberId);
  if (me?.revokedAt !== undefined || me?.provisional) return 'refused:revoked';
  if (me?.expiresMs !== undefined && BigInt(Date.now()) > me.expiresMs) return 'refused:expired';
  for (const { problem } of session.homeIssues) {
    if (problem.kind === 'remoteCallRefused' || problem.kind === 'callRefused') return problem.code;
    if (problem.kind === 'waitingForApproval') return 'waitingForApproval';
  }
  return session.homeFaults.find(({ fault }) => fault.code?.startsWith('refused:'))?.fault.code;
}

function syncFailure(session: ColophonSession, code?: string): CliError {
  if (code === 'newerFormat') {
    const local = session.phase.kind === 'stopped' || session.phase.kind === 'updateRequired';
    const detail = local ? session.lastError : session.homeFaults.find(({ fault }) => fault.code === code)?.fault.why;
    return new CliError(code, detail ?? 'Update to a newer Colophon to keep writing to this library');
  }
  return new CliError(code ?? 'syncFailed', 'The home exchange did not complete.');
}

/**
 * A home keeps a row for every signed call for about two hours, and gives each member a share of that table. A member
 * that used its share is answered `429 refused:window` with `Retry-After` until its oldest row expires. This is not the
 * call's own time window (a 403 with the same result name and no `Retry-After`).
 */
const allowanceUntil = new WeakMap<ColophonSession, number>();

/** The clock time (ms) from which the home takes this member's calls again, when its call allowance is used up. */
export function allowanceRetryAt(session: ColophonSession): number | undefined {
  for (const { problem } of session.homeIssues) {
    if (problem.kind !== 'remoteCallRefused' || problem.code !== 'refused:window' || problem.retryAfterSeconds === undefined) continue;
    // The session shows the same refusal, without asking the home again, until the time it named has passed.
    let until = allowanceUntil.get(session);
    if (until === undefined || until <= Date.now()) {
      until = Date.now() + problem.retryAfterSeconds * 1000;
      allowanceUntil.set(session, until);
    }
    return until;
  }
  allowanceUntil.delete(session);
  return undefined;
}

export function allowanceError(retryAt: number): CliError {
  const minutes = Math.max(1, Math.ceil((retryAt - Date.now()) / 60_000));
  return new CliError('refused:window', `The home’s call allowance for this member is used up. Retry after ${new Date(retryAt).toISOString()} (about ${minutes} min).`, undefined, retryAt);
}

/**
 * The longest an idle loop waits between exchanges, so that it spends about 16 signed calls in the two hours a home
 * keeps them (a pass costs one call for pending notices and one per namespace), a quarter of the smallest share a
 * home gives a member.
 */
export function idleIntervalMs(namespaces: number): number { return 450_000 * (1 + Math.max(1, namespaces)); }

export async function sync(session: ColophonSession, home: string, attempts = 3, signal?: AbortSignal): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    if (session.phase.kind === 'stopped' || session.phase.kind === 'updateRequired') {
      throw syncFailure(session, 'newerFormat');
    }
    if (!session.homes.some(entry => entry.status === glue.HomeStatus.Home && entry.endpoints.some(url => url.replace(/\/+$/, '') === home))) {
      throw new CliError('noHome', 'The configured home is absent from the verified account.');
    }
    const ok = await session.syncNow(signal);
    const retryAt = allowanceRetryAt(session);
    if (retryAt !== undefined) throw allowanceError(retryAt);
    const code = syncRefusal(session);
    if (!code && ok && !session.homeIssues.length && !session.homeFaults.length) return;
    if (attempt + 1 === attempts || (code && code !== 'unavailable')) {
      throw syncFailure(session, code);
    }
    await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)));
  }
}

export async function connect(session: ColophonSession, config: Configuration, attempts = 3, signal?: AbortSignal): Promise<void> {
  if (config.account && !session.libraryId && session.phase.kind !== 'updateRequired') {
    if (!await session.join(config.account, signal)) {
      throw new CliError('waitingForApproval', 'The owner’s approval has not reached this home yet.');
    }
  }
  if (config.account && session.libraryId && session.libraryId !== config.account) {
    throw new CliError('destinationChanged', 'The local account differs from the requested account.');
  }
  if (session.phase.kind === 'stopped' || session.phase.kind === 'updateRequired') throw syncFailure(session, 'newerFormat');
  if (!session.libraryId || session.state.setupPending) {
    throw new CliError('notReady', session.lastError ?? 'Account setup has not completed.');
  }
  await sync(session, config.home, attempts, signal);
}
