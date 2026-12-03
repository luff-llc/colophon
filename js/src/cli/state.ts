import { join } from 'node:path';
import {
  ColophonSession, FetchHomeTransport, HomeLimits, ProvisionRefusal, glue, homeRefusal, init,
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
  services?: ServiceTerms[];
}

const filename = 'cli.json';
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
  const bytes = directory.read(filename, 32 * 1024);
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

type OpenOptions = { transport?: HomeTransport; provisionToken?: string };

export async function open(directory: SecretDirectory, config: Configuration, options: OpenOptions) {
  await init();
  const root = directory.path;
  const transport = options.transport ?? new FetchHomeTransport();
  let provisioningError: unknown;
  const request = config.role === 'owner' ? async (account: string): Promise<Uint8Array> => {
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
    keys: await FileKeyProvider.openOrCreate(root),
    ownerController: config.role === 'owner' ? await FileKeyProvider.openOrCreate(join(root, 'owner')) : undefined,
    deviceSecrets: new FileDeviceSecrets(join(root, 'secrets')),
    homes: [{ endpoint: config.home, request, transport }],
    history: 'members',
  });
  return { session, provisioningError: () => provisioningError };
}

function syncRefusal(session: ColophonSession): string | undefined {
  const me = session.members.find(m => m.id === session.memberId);
  if (me?.revokedAt !== undefined || me?.provisional) return 'refused:revoked';
  if (me?.expiresMs !== undefined && BigInt(Date.now()) > me.expiresMs) return 'refused:expired';
  for (const { problem } of session.homeIssues) {
    if (problem.kind === 'remoteCallRefused' || problem.kind === 'callRefused') return problem.code;
    if (problem.kind === 'waitingForApproval') return 'waitingForApproval';
  }
  return session.homeFaults.find(f => f.fault.code?.startsWith('refused:'))?.fault.code;
}

export async function sync(session: ColophonSession, home: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    if (session.phase.kind === 'stopped' || session.phase.kind === 'updateRequired') {
      throw new CliError('newerFormat', 'This account requires a newer Colophon client.');
    }
    if (!session.homes.some(entry => entry.status === glue.HomeStatus.Home && entry.endpoints.some(url => url.replace(/\/+$/, '') === home))) {
      throw new CliError('noHome', 'The configured home is absent from the verified account.');
    }
    const ok = await session.syncNow();
    const code = syncRefusal(session);
    if (!code && ok && !session.homeIssues.length && !session.homeFaults.length) return;
    if (attempt === 2 || (code && code !== 'unavailable')) {
      throw new CliError(code ?? 'syncFailed', 'The home exchange did not complete.');
    }
    await new Promise(resolve => setTimeout(resolve, 500 * (attempt + 1)));
  }
}

export async function connect(session: ColophonSession, config: Configuration): Promise<void> {
  if (config.account && !session.libraryId && !await session.join(config.account)) {
    throw new CliError('waitingForApproval', 'The owner’s approval has not reached this home yet.');
  }
  if (!session.libraryId || session.state.setupPending) {
    throw new CliError('notReady', session.lastError ?? 'Account setup has not completed.');
  }
  if (config.account && session.libraryId !== config.account) {
    throw new CliError('destinationChanged', 'The local account differs from the requested account.');
  }
  await sync(session, config.home);
}
