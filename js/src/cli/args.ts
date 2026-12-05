export class CliError extends Error {
  /** `retryAt`: the clock time (ms) from which the home takes this member's calls again, when it said so. */
  constructor(readonly code: string, message: string, readonly saved?: unknown, readonly retryAt?: number) { super(message); }
}

const commands = {
  create: [0, 0, 'home namespaces label history'],
  request: [0, 0, 'account home role label read write service purposes'],
  approve: [1, 1, 'read write expires service purposes'],
  status: [0, 0, ''],
  members: [0, 2, 'proof project'],
  revoke: [1, 1, ''],
  namespace: [2, 2, 'kinds'],
  namespaces: [0, 2, 'kinds members'],
  kinds: [3, 3, ''],
  write: [3, 3, ''],
  read: [1, 3, ''],
  import: [2, 2, 'dry-run'],
  mcp: [0, 0, 'http token-file namespaces allow-origin relay'],
  'mcp-pairings': [0, 0, ''],
  'mcp-code': [0, 0, ''],
  'mcp-status': [0, 0, ''],
  'mcp-approve': [0, 1, 'wait code'],
  'mcp-deny': [1, 1, ''],
  'mcp-revoke': [1, 1, ''],
  say: [1, 1, 'to'],
  inbox: [0, 0, 'since watch'],
  sign: [0, 0, 'audience purpose args'],
  help: [0, 0, ''],
} as const;

export type Command = keyof typeof commands;
export interface Args { command: Command; directory: string; json: boolean; positionals: string[]; flags: Map<string, string> }

export function usage(message: string): never { throw new CliError('invalidArguments', message); }

export function parseArgs(argv: readonly string[]): Args {
  let command: Command | undefined;
  let literal = false;
  const flags = new Map<string, string>();
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (!literal && arg === '--') { literal = true; continue; }
    if (!literal && arg.startsWith('-')) {
      const name = arg === '-h' ? 'help' : arg.slice(2);
      if (arg !== '-h' && !/^--[a-z]+(?:-[a-z]+)*$/.test(arg)) usage('Invalid option.');
      if (flags.has(name)) usage(`Duplicate --${name}.`);
      if (['json', 'watch', 'help', 'dry-run'].includes(name)) { flags.set(name, ''); continue; }
      const value = argv[++i];
      if (!value || value.startsWith('--')) usage(`--${name} needs a value.`);
      flags.set(name, value);
    } else if (command === undefined) {
      if (!Object.hasOwn(commands, arg)) usage('Unknown command. Run colophon --help.');
      command = arg as Command;
    } else {
      positionals.push(arg);
    }
  }
  command ??= 'help';
  const [min, max, options] = commands[command];
  const allowed = new Set(['dir', 'json', 'help', ...options.split(' ')]);
  for (const name of flags.keys()) if (!allowed.has(name)) usage(`Unknown option --${name} for ${command}.`);
  if (flags.has('help')) command = 'help';
  else if (positionals.length < min || positionals.length > max) usage(`Wrong number of arguments for ${command}.`);
  return { command, directory: flags.get('dir') ?? './.colophon', json: flags.has('json'), positionals, flags };
}

export function required(flags: ReadonlyMap<string, string>, name: string): string {
  return flags.get(name) ?? usage(`--${name} is required.`);
}

export function namespaces(text: string): string[] {
  const list = text.split(',');
  if (list.length > 64 || list.some(ns => !/^[a-z0-9._]{1,128}$/.test(ns)) || new Set(list).size !== list.length) {
    usage('Expected a comma-separated list of distinct namespaces.');
  }
  return list.sort();
}

export function jsonObject(text: string): string {
  let value: unknown;
  try { value = JSON.parse(text); } catch { usage('Expected a JSON object.'); }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) usage('Expected a JSON object.');
  return text;
}

export const help = [
  'colophon [--dir <path>] [--json] <command>',
  'create --home <url> [--namespaces ns,...] [--label <name>] [--history public|members]',
  'request --account <id> --home <url> --role agent|device|server --label <name> [--read ns,...] [--write ns,...]',
  'approve <request-text> [--read ns,...] [--write ns,...] [--expires <duration>]',
  'request and approve also accept --service <audience> --purposes p,...',
  'status | members | revoke <member>',
  'namespaces add <name> --kinds <file.json> [--members <member=access,...>] | namespaces',
  'kinds update <namespace> <document.json>',
  'members link <member> --project <account-id>',
  'members link <member> --proof <proof-text>',
  'write <namespace> <kind> <json> | read <namespace> [query-name] [args-json]',
  'import books <file.json> [--dry-run]',
  'import saved <file.json> [--dry-run]',
  'mcp [--namespaces ns,...] [--http <port> --token-file <path> [--allow-origin <origin,...>]]',
  'mcp --relay <https-origin> (requires Bun)',
  'mcp-code | mcp-status | mcp-pairings',
  'mcp-approve <code> | mcp-approve --wait <seconds> [--code <code>]',
  'mcp-deny <code> | mcp-revoke <id>',
  'say <text> [--to <member-or-label>] | inbox [--since <cursor>] [--watch]',
  'sign --audience <aud> --purpose <p> [--args <json>]',
];
