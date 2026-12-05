import { readFileSync } from 'node:fs';
import type { ColophonSession } from '../session/index.js';
import type { SecretDirectory } from '../session/node.js';
import { glue } from '../session/index.js';
import { CliError, usage } from './args.js';
import { connect, open, replaceConfiguration, sync, type Configuration, type OpenOptions } from './state.js';

type KindDocument = Record<string, unknown> & { name: string };

/** JSON with object keys sorted, to compare a kind file with what the signed history holds. */
function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable((value as Record<string, unknown>)[key])}`).join(',')}}`;
}

/** A kind file is a JSON array of kind documents. The core checks each document when the entry is prepared. */
export function readKinds(path: string): KindDocument[] {
  let value: unknown;
  try { value = JSON.parse(new TextDecoder().decode(readFileSync(path))); }
  catch { usage('Expected --kinds to name a readable JSON file.'); }
  if (!Array.isArray(value) || value.length === 0 ||
      value.some(k => typeof k !== 'object' || k === null || Array.isArray(k) || typeof (k as { name?: unknown }).name !== 'string')) {
    usage('Expected the kinds file to hold a JSON array of kind documents.');
  }
  return [...value as KindDocument[]].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}

export function readKind(path: string): KindDocument {
  let value: unknown;
  try { value = JSON.parse(new TextDecoder().decode(readFileSync(path))); }
  catch { usage('Expected a readable JSON file with one kind document.'); }
  if (typeof value !== 'object' || value === null || Array.isArray(value) || typeof (value as { name?: unknown }).name !== 'string') {
    usage('Expected one kind document.');
  }
  return value as KindDocument;
}

type NamespaceGrant = { member: string; access: 'read' | 'write' };

export function memberGrants(input: string | undefined): NamespaceGrant[] {
  return input?.split(',').map(grant => {
    const [member, access, extra] = grant.split('=');
    if (!member || !/^[a-f0-9]{32}$/.test(member) || extra !== undefined || (access !== 'read' && access !== 'write')) {
      usage('Expected --members to contain member IDs and access, such as memberId=read.');
    }
    return { member, access };
  }) ?? [];
}

export async function addNamespaceToMembers(directory: SecretDirectory, config: Configuration, session: ColophonSession,
  name: string, kinds: KindDocument[], grants: NamespaceGrant[], options: OpenOptions) {
  if (!/^[a-z0-9._]{1,128}$/.test(name)) usage('Expected a namespace of lowercase letters, digits, dots and underscores.');
  await connect(session, config);
  const member = session.memberId;
  if (!member) throw new CliError('notReady', 'The owner directory is not an admitted member.');
  const recipients: NamespaceGrant[] = [{ member, access: 'write' }, ...grants.filter(grant => grant.member !== member)];
  const declared = (await session.declaredNamespaces()).find(entry => entry.namespace === name);
  if (!declared) {
    await session.addNamespaces([{ namespace: name, kinds, members: recipients }]);
  } else if (stable(declared.kinds) !== stable(kinds) || recipients.some(grant =>
    !session.members.some(entry => entry.id === grant.member && entry.grant?.namespaces.some((namespace, index) =>
      namespace === name && entry.grant?.access[index] === (grant.access === 'read' ? glue.AccessKind.Read : glue.AccessKind.Write))))) {
    throw new CliError('refused:conflict', 'The namespace is already declared with other kinds or grants.');
  }
  const result = { namespace: name, kinds: kinds.map(kind => kind.name), member };
  if (config.records.some(record => record.namespace === name)) return { session, result };
  const next: Configuration = { ...config, records: [...config.records, { namespace: name, access: 'write' }] };
  replaceConfiguration(directory, next);
  session.shutdown();
  const { session: current } = await open(directory, next, options);
  await current.restore();
  current.stopSync();
  return { session: current, result };
}

const isMember = (session: ColophonSession): boolean =>
  session.members.some(member => member.id === session.memberId && member.revokedAt === undefined);

/**
 * Declares a namespace with its kinds, then gives this owner directory write access to it. A grant is never widened,
 * so the directory takes a fresh member key, the owner approves it for the old namespaces and the new one, and the
 * old member is revoked. Every step looks at what the account already holds, so the command can be run again after a
 * failure.
 */
export async function addNamespace(directory: SecretDirectory, config: Configuration, session: ColophonSession, name: string,
  kinds: KindDocument[], options: OpenOptions, adopt: (session: ColophonSession) => void) {
  if (!/^[a-z0-9._]{1,128}$/.test(name)) usage('Expected a namespace of lowercase letters, digits, dots and underscores.');
  if (isMember(session)) await connect(session, config);
  const declared = (await session.declaredNamespaces()).find(entry => entry.namespace === name);
  if (!declared) {
    await session.addNamespaces([{ namespace: name, kinds }]);
    if (isMember(session)) await sync(session, config.home);
  } else if (stable(declared.kinds) !== stable(kinds)) {
    throw new CliError('refused:conflict', 'The namespace is already declared with other kinds.');
  }
  let current = session;
  let next = config;
  if (!config.records.some(record => record.namespace === name)) {
    const retired = [...(config.retired ?? []), ...(session.memberId && isMember(session) ? [session.memberId] : [])];
    next = {
      ...config, retired, memberKeys: `member-${retired.length + 1}`,
      records: [...config.records, { namespace: name, access: 'write' as const }].sort((a, b) => a.namespace < b.namespace ? -1 : 1),
    };
    replaceConfiguration(directory, next);
    session.shutdown();
    current = (await open(directory, next, options)).session;
    adopt(current);
    await current.restore();
    current.stopSync();
  }
  if (!isMember(current)) await current.admitThisDevice();
  for (const id of next.retired ?? []) {
    if (current.members.some(member => member.id === id && member.revokedAt === undefined)) await current.revoke(id);
  }
  return { result: { namespace: name, kinds: kinds.map(kind => kind.name), member: current.memberId }, config: next, session: current };
}

export async function listNamespaces(session: ColophonSession) {
  return (await session.declaredNamespaces()).map(entry => ({
    namespace: entry.namespace, epoch: entry.epoch,
    kinds: (entry.kinds as { name: string; version: number; merge: string }[]).map(kind => ({ name: kind.name, version: kind.version, merge: kind.merge })),
  }));
}
