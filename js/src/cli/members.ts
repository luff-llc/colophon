import { type ColophonSession, glue, narrowedTerms, type AccountMember, type AccessRequest, type ServiceTerms } from '../session/index.js';
import { CliError, namespaces, required, usage } from './args.js';
import { homeUrl, type Configuration, type RecordScope } from './state.js';

const digest = /^[0-9a-f]{64}$/;
const labelMax = 200;

export function serviceScope(flags: ReadonlyMap<string, string>): ServiceTerms[] | undefined {
  if (!flags.has('service') && !flags.has('purposes')) return undefined;
  const audience = required(flags, 'service');
  const purposes = required(flags, 'purposes').split(',').sort();
  if (purposes.length > 64 || new Set(purposes).size !== purposes.length ||
      purposes.some(p => !/^(?:\*|[a-zA-Z0-9.:_/-]{1,128})$/.test(p)) || (purposes.includes('*') && purposes.length > 1)) {
    usage('Expected distinct service purposes, or a single wildcard.');
  }
  return [{ audience, purposes }];
}

export function accountConfiguration(command: 'create' | 'request', flags: ReadonlyMap<string, string>): Configuration {
  const home = homeUrl(required(flags, 'home'));
  const label = command === 'create' ? flags.get('label') ?? 'Owner' : required(flags, 'label');
  if (new TextEncoder().encode(label).length > labelMax || /[\x00-\x1f\x7f]/.test(label)) usage('Invalid member label.');
  if (command === 'create') {
    if (!/^\/v1\/libraries\/[a-z0-9][a-z0-9._-]{0,63}$/.test(new URL(home).pathname)) {
      usage('Create needs a home URL ending in /v1/libraries/<slot>.');
    }
    const history = flags.get('history');
    if (history !== undefined && history !== 'public' && history !== 'members') usage('Expected --history public or members.');
    return { role: 'owner', label, home, ...(history ? { history } : {}), records: namespaces(flags.get('namespaces') ?? 'notes').map(namespace => ({ namespace, access: 'write' })) };
  }
  const role = required(flags, 'role');
  if (role !== 'agent' && role !== 'device' && role !== 'server') usage('Expected --role agent, device or server.');
  const account = required(flags, 'account');
  if (!digest.test(account)) usage('Expected a 64-character lowercase hex account ID.');
  const services = serviceScope(flags);
  const read = flags.get('read');
  const write = flags.get('write');
  const scopes = new Map<string, RecordScope['access']>();
  for (const ns of read ? namespaces(read) : (!write && !services ? ['notes'] : [])) scopes.set(ns, 'read');
  for (const ns of write ? namespaces(write) : []) scopes.set(ns, 'write');
  if (scopes.size > 64) usage('A request can name at most 64 namespaces.');
  const records = [...scopes.keys()].sort().map(namespace => ({ namespace, access: scopes.get(namespace)! }));
  return { role, label, home, records, account, services };
}

export function encodeRequest(bytes: Uint8Array): string {
  let raw = '';
  for (let i = 0; i < bytes.length; i += 0x8000) raw += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeRequest(text: string, what = "join request"): Uint8Array {
  if (text.length > 128 * 1024 || !/^[a-zA-Z0-9_-]+$/.test(text)) usage(`Expected a pasteable ${what}.`);
  let bytes: Uint8Array;
  try { bytes = Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
  catch { usage(`Invalid ${what} encoding.`); }
  if (encodeRequest(bytes) !== text) usage(`Invalid ${what} encoding.`);
  return bytes;
}

type AskedTerms = {
  records?: { namespace: string; access: string; kinds?: string[] }[];
  services?: ServiceTerms[];
  expires?: string;
};

function expiry(duration: string, now: number): number {
  const part = /^([1-9]\d*)([smhdw])$/.exec(duration);
  if (!part) usage('Expected --expires to be a duration such as 30m or 7d.');
  const units = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000, w: 604_800_000 };
  const at = now + Number(part[1]) * units[part[2] as keyof typeof units];
  if (!Number.isSafeInteger(at) || at > Date.UTC(9999, 11, 31, 23, 59, 59)) usage('Grant duration is too long.');
  return at;
}

function approvalTerms(request: AccessRequest, flags: ReadonlyMap<string, string>) {
  // scanRequest has already verified the signature. Preserve kind filters and the shorter expiry.
  const asked = JSON.parse(request.termsJson) as AskedTerms;
  if (Object.keys(asked).some(key => !['records', 'services', 'expires'].includes(key))) {
    throw new CliError('invalidCommand', 'This CLI approves record and service requests with optional expiry.');
  }
  const read = flags.get('read');
  const write = flags.get('write');
  const readable = read ? namespaces(read) : [];
  const writable = write ? namespaces(write) : [];
  const records = (asked.records ?? []).flatMap(record => {
    if (record.access !== 'read' && record.access !== 'propose' && record.access !== 'write') return [];
    if (!read && !write) return [{ ...record, access: record.access === 'propose' ? 'read' : record.access }];
    if (writable.includes(record.namespace) && record.access === 'write') return [record];
    if (readable.includes(record.namespace) || writable.includes(record.namespace)) return [{ ...record, access: 'read' }];
    return [];
  });
  const allowed = serviceScope(flags)?.[0];
  const service = asked.services?.find(s => s.audience === allowed?.audience);
  const purposes = allowed?.purposes.filter(p => service?.purposes.includes('*') || service?.purposes.includes(p)) ?? [];
  const services = allowed && purposes.length ? [{ audience: allowed.audience, purposes }] : [];
  if (!records.length && !services.length) throw new CliError('refused:notGranted', 'The request and approval options have no access in common.');
  let expires = asked.expires;
  const duration = flags.get('expires');
  if (duration) {
    const at = expiry(duration, Date.now());
    if (expires === undefined || at < Date.parse(expires)) expires = glue.account_format_date(BigInt(at));
  }
  const grant = JSON.parse(narrowedTerms(request.termsJson, { services })) as AskedTerms;
  return { asked, grant: { ...grant, records: records.length ? records : undefined, expires } };
}

export async function approve(session: ColophonSession, text: string, flags: ReadonlyMap<string, string>,
  review: (summary: object) => void) {
  const scanned = await session.scanRequest(decodeRequest(text));
  const { request, pairing } = scanned;
  try {
    const { asked, grant } = approvalTerms(request, flags);
    const summary = { member: request.id, role: glue.AccountMemberKind[request.kind].toLowerCase(), label: request.label, asked, grant };
    review(summary);
    await session.approve(request, pairing, JSON.stringify(grant));
    return summary;
  } finally { pairing.free(); }
}

export function describeMember(member: AccountMember) {
  const grant = member.grant;
  return {
    member: member.id, role: member.kindRaw ?? glue.AccountMemberKind[member.kind].toLowerCase(), label: member.label,
    grant: grant ? { ...grant, access: grant.access.map(a => glue.AccessKind[a].toLowerCase()) } : null,
    expires: grant?.expires ?? null, revoked: member.revokedAt !== undefined, provisional: member.provisional,
  };
}

export function resolveMember(session: ColophonSession, target: string): string {
  const exact = session.members.find(member => member.id === target);
  if (exact) return exact.id;
  const named = session.members.filter(member => member.label === target);
  if (named.length !== 1) throw new CliError('invalidArguments', named.length ? 'This member label is ambiguous. Use its ID.' : 'Unknown member.');
  return named[0]!.id;
}

export function errorInfo(error: unknown): { code: string; message: string; saved?: unknown; retryAt?: string } {
  if (error instanceof CliError) {
    return { code: error.code, message: error.message, saved: error.saved,
      ...(error.retryAt === undefined ? {} : { retryAt: new Date(error.retryAt).toISOString() }) };
  }
  if (!(error instanceof Error)) return { code: 'error', message: 'The operation failed.' };
  const details = error as Error & { code?: string; reason?: string; outcome?: string };
  return { code: details.code ?? details.reason ?? details.outcome ?? 'error', message: error.message };
}
