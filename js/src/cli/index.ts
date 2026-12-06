import type { SocketFactory } from '../hosts/index.js';
import { glue, type ColophonSession, type HomeTransport } from '../session/index.js';
import { SecretDirectory } from '../session/node.js';
import { CliError, help, jsonObject, parseArgs, required, usage } from './args.js';
import { importBooks } from './books.js';
import { createMcpHandler, mcpLogger, mcpNamespaces } from './mcp.js';
import { mcpHttpOptions, readMcpVerificationCode, serveMcpHttp, serveMcpStdio } from './mcp-io.js';
import { mcpStatus, requestMcpCode, startMcpControl } from './mcp-control.js';
import { McpPairings } from './mcp-pairings.js';
import { mcpRelayOrigin, requireRelayRuntime, serveMcpRelay } from './mcp-relay.js';
import { accountConfiguration, approve, decodeRequest, describeMember, encodeRequest, errorInfo, resolveMember } from './members.js';
import { addNamespace, addNamespaceToMembers, listNamespaces, memberGrants, readKind, readKinds } from './namespaces.js';
import { inbox, read, say, write } from './records.js';
import { importSaved } from './saved.js';
import { configure, connect, load, open, sync, type Configuration } from './state.js';
import { watch } from './watch.js';

declare const process: {
  on(event: 'SIGINT' | 'SIGTERM', listener: () => void): void;
  off(event: 'SIGINT' | 'SIGTERM', listener: () => void): void;
};

interface RunOptions {
  out?: (line: string) => void;
  err?: (line: string) => void;
  transport?: HomeTransport;
  provisionToken?: string;
  /** Ends `inbox --watch`, which then returns 0. */
  signal?: AbortSignal;
  /** For `inbox --watch`: the stream's WebSocket, and its timers in milliseconds (tests). */
  watch?: { socket?: SocketFactory; pollMs?: number; idleMs?: number };
}

const stringify = (value: unknown): string => JSON.stringify(value, (_key, item: unknown) => typeof item === 'bigint' ? item.toString() : item);

function plainLines(value: unknown): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(plainLines).join('\n');
  if (value === null || typeof value !== 'object') return stringify(value);
  return Object.entries(value).filter(([, item]) => item !== undefined).map(([key, item]) => `${key}=${stringify(item)}`).join(' ');
}

async function publish(session: ColophonSession, home: string, value: unknown): Promise<unknown> {
  try { await sync(session, home); }
  catch (error) {
    const { code, message } = errorInfo(error);
    throw new CliError(code, `Saved locally. ${message} Run status to retry the exchange.`, value, error instanceof CliError ? error.retryAt : undefined);
  }
  return value;
}

async function connectForCommand(session: ColophonSession, config: Configuration, command: string): Promise<void> {
  try { await connect(session, config); }
  catch (error) {
    if (command !== 'read' || session.phase.kind !== 'stopped' || !(error instanceof CliError) || error.code !== 'newerFormat') throw error;
  }
}

async function status(session: ColophonSession, config: Configuration) {
  let lastSync: { ok: boolean; code?: string; message?: string; at?: number; retryAt?: string };
  try {
    await connect(session, config);
    lastSync = { ok: true, at: session.state.lastSyncedMs };
  } catch (error) {
    const { code, message, retryAt } = errorInfo(error);
    lastSync = { ok: false, code, ...(code === 'newerFormat' ? { message } : {}), ...(retryAt === undefined ? {} : { retryAt }) };
  }
  const member = session.members.find(m => m.id === session.memberId);
  return {
    account: session.libraryId ?? config.account ?? null, home: config.home, member: session.memberId ?? null,
    identity: member ? describeMember(member) : { role: config.role, label: config.label, grant: null, expires: null },
    homes: session.homes, phase: session.phase.kind, lastSync,
  };
}

/** CLI entry, with injectable output and transport for the real-home journey. */
export async function run(argv: readonly string[], options: RunOptions = {}): Promise<number> {
  const out = options.out ?? console.log;
  const err = options.err ?? console.error;
  const endOptions = argv.indexOf('--');
  let json = argv.slice(0, endOptions === -1 ? argv.length : endOptions).includes('--json');
  let session: ColophonSession | undefined;
  try {
    const args = parseArgs(argv);
    json = args.json;
    const { command, flags, positionals } = args;
    const print = (value: unknown, lines?: string): void => out(json ? stringify(value) : lines ?? plainLines(value));
    if (command === 'help') { print(help); return 0; }
    if (command === 'import' && !['books', 'saved'].includes(positionals[0]!)) usage('Expected import books or import saved followed by a JSON file.');
    const relay = flags.has('relay') ? mcpRelayOrigin(required(flags, 'relay')) : undefined;
    if (relay) {
      if (['http', 'token-file', 'allow-origin'].some(flag => flags.has(flag))) usage('--relay cannot be combined with HTTP server options.');
      requireRelayRuntime();
    }
    const http = command === 'mcp' ? mcpHttpOptions(flags) : undefined;
    const served = command === 'mcp' ? mcpNamespaces(flags.get('namespaces')) : undefined;
    if (relay && served?.includes('notes')) usage('Relay MCP serves reading.books and reading.saved.');

    const initial = command === 'create' || command === 'request' ? accountConfiguration(command, flags) : undefined;
    const directory = new SecretDirectory(args.directory);
    switch (command) {
      case 'mcp-pairings': print(new McpPairings(directory).list()); return 0;
      case 'mcp-code': {
        const code = await requestMcpCode(directory);
        print({ code }, code);
        return 0;
      }
      case 'mcp-status': print(mcpStatus(directory)); return 0;
      case 'mcp-approve': {
        const pairings = new McpPairings(directory);
        if (!flags.has('wait')) {
          if (!positionals[0] || flags.has('code')) usage('Expected mcp-approve <code> or mcp-approve --wait <seconds> [--code <code>].');
          print(pairings.decide(positionals[0], 'approved'));
          return 0;
        }
        const wait = required(flags, 'wait');
        const seconds = Number(wait);
        if (positionals.length || !/^\d+$/.test(wait) || !Number.isSafeInteger(seconds) || seconds < 1) {
          usage('Expected --wait <positive whole seconds> and an optional --code <code>.');
        }
        print(await pairings.approveNext(seconds, async ({ name, client, code }) => {
          err(`Pairing request from ${stringify(name)} (${stringify(client)}). Verification code ${code}.`);
          const supplied = flags.get('code');
          if (supplied !== undefined) return supplied;
          err('Enter the verification code shown by the chat app.');
          return readMcpVerificationCode();
        }));
        return 0;
      }
      case 'mcp-deny': print(new McpPairings(directory).decide(positionals[0]!, 'denied')); return 0;
      case 'mcp-revoke': print(new McpPairings(directory).revoke(positionals[0]!)); return 0;
    }
    let config = initial ? configure(directory, initial) : load(directory);
    if (!config) throw new CliError('notReady', 'Run create or request to set up this directory.');
    if ((command === 'approve' || command === 'revoke' || command === 'namespace' || command === 'kinds' ||
      (command === 'namespaces' && positionals.length > 0) || (command === 'members' && positionals[0] === 'link')) && config.role !== 'owner') {
      throw new CliError('noOwnerController', 'This directory does not hold an owner controller.');
    }
    const opened = await open(directory, config, { ...options, readOnly: command === 'mcp' });
    session = opened.session;
    await session.restore();
    session.stopSync();

    if (command === 'create') {
      await session.create();
      session.stopSync();
      if (opened.provisioningError() !== undefined) throw opened.provisioningError();
      const account = session.libraryId;
      if (!account || !session.hasUsableContent || session.state.setupPending) {
        throw new CliError('notReady', session.lastError ?? 'Account setup has not completed.');
      }
      print(await publish(session, config.home, { account, home: config.home }));
      return 0;
    }
    if (command === 'request') {
      const request = encodeRequest(await session.requestJoin(config.account!, config.records));
      print({ request }, request);
      return 0;
    }
    if (command === 'namespaces' && positionals.length) {
      if (positionals.length !== 2 || positionals[0] !== 'add') usage('Expected namespaces add <name> --kinds <file.json>.');
      const kinds = readKinds(required(flags, 'kinds'));
      const added = await addNamespaceToMembers(directory, config, session, positionals[1]!, kinds, memberGrants(flags.get('members')), options);
      session = added.session;
      print(await publish(session, config.home, added.result));
      return 0;
    }
    if (command === 'namespace') {
      if (positionals[0] !== 'add') usage('Expected namespace add <name> --kinds <file.json>.');
      const kinds = readKinds(required(flags, 'kinds'));
      const added = await addNamespace(directory, config, session, positionals[1]!, kinds, options, replaced => { session = replaced; });
      print(await publish(added.session, added.config.home, added.result));
      return 0;
    }
    if (command === 'status') {
      const result = await status(session, config);
      print(result);
      return result.lastSync.ok ? 0 : 1;
    }
    if (command === 'mcp') {
      const log = mcpLogger(err);
      const controller = new AbortController();
      const stop = () => controller.abort();
      const control = startMcpControl(directory, relay ? 'relay' : http ? 'http' : 'stdio', line => log('warning', { message: line }));
      let handler: Awaited<ReturnType<typeof createMcpHandler>> | undefined;
      if (relay) {
        process.on('SIGINT', stop);
        process.on('SIGTERM', stop);
      }
      try {
        handler = await createMcpHandler(session, config, served!, { warn: line => log('warning', { message: line }),
          log, relay: !!relay, previous: control.previous, onStatus: status => control.home(status) });
        if (relay) await serveMcpRelay(handler, directory, relay, { out: tunnel => print({ tunnel }, tunnel), err, control, signal: controller.signal });
        else if (http) await (await serveMcpHttp(handler, http)).closed;
        else await serveMcpStdio(handler, out);
        return 0;
      } finally {
        if (relay) {
          process.off('SIGINT', stop);
          process.off('SIGTERM', stop);
        }
        handler?.close();
        control.close();
      }
    }

    // A watch waits for the home's call allowance; every other command reports when to retry.
    let refused: CliError | undefined;
    try { await connectForCommand(session, config, command); }
    catch (error) {
      if (command === 'inbox' && flags.has('watch') && error instanceof CliError && error.retryAt !== undefined) refused = error;
      else throw error;
    }
    const [first, second, third] = positionals;
    // A namespace declaration can grant access to this existing key. Open that verified scope
    // for a command that names it, using the same member key and record directory.
    if ((command === 'read' || command === 'write') && first && !config.records.some(record => record.namespace === first)) {
      const me = session.members.find(member => member.id === session?.memberId);
      const at = me?.grant?.namespaces.indexOf(first) ?? -1;
      if (at !== -1) {
        config = { ...config, records: [...config.records, { namespace: first, access: me?.grant?.access[at] === glue.AccessKind.Write ? 'write' : 'read' }] };
        session.shutdown();
        session = (await open(directory, config, options)).session;
        await session.restore();
        session.stopSync();
        await connectForCommand(session, config, command);
      }
    }
    switch (command) {
      case 'approve': {
        const result = await approve(session, first!, flags, summary => { if (!json) err(plainLines(summary)); });
        print(await publish(session, config.home, result), `Approved ${result.member}`);
        break;
      }
      case 'members': {
        if (first === undefined || (first === 'list' && second === undefined)) {
          const current = session;
          print(await Promise.all(current.members.map(async member => {
            const info = describeMember(member);
            try { return { ...info, linkedPerson: await current.linkedPerson(member.id, options.transport) }; }
            catch (error) { return { ...info, linkedPersonError: errorInfo(error).code }; }
          })));
          break;
        }
        if (first !== 'link' || !second || flags.has('project') === flags.has('proof')) {
          usage('Expected members link <member> with either --project <account-id> or --proof <proof-text>.');
        }
        const project = flags.get('project');
        if (project) {
          const proof = encodeRequest(await session.memberLinkProof(project, second, config.home));
          print({ proof }, proof);
        } else {
          const member = resolveMember(session, second);
          const proof = decodeRequest(required(flags, 'proof'), 'member-link proof');
          // Check the command's member against the same parsed proof the project will store.
          const claim = JSON.parse(glue.account_member_link_claim(new TextDecoder('utf-8', { fatal: true }).decode(proof))) as { member: string };
          if (claim.member !== member) throw new CliError('malformed', 'The proof names another project member.');
          await session.linkMember(proof, options.transport);
          print(await publish(session, config.home, { member }));
        }
        break;
      }
      case 'kinds': {
        if (first !== 'update') usage('Expected kinds update <namespace> <document.json>.');
        const document = readKind(third!);
        await session.updateKind(second!, document);
        print(await publish(session, config.home, { namespace: second, kind: document.name, version: document.version }));
        break;
      }
      case 'namespaces':
        print(await listNamespaces(session));
        break;
      case 'revoke': {
        const member = resolveMember(session, first!);
        await session.revoke(member);
        print(await publish(session, config.home, { revoked: member }));
        break;
      }
      case 'read':
        out(await read(session, first!, second, third));
        break;
      case 'import': {
        if (first === 'saved') {
          const { summary, wrote } = await importSaved(session, second!, flags.has('dry-run'));
          print(wrote ? await publish(session, config.home, summary) : summary);
          return Object.keys(summary.skipped).length || Object.keys(summary.notes.skipped).length ? 1 : 0;
        }
        const { summary, wrote } = await importBooks(session, second!, flags.has('dry-run'));
        print(wrote ? await publish(session, config.home, summary) : summary);
        return summary.refusals.length ? 1 : 0;
      }
      case 'write':
        print(await publish(session, config.home, await write(session, first!, second!, third!)));
        break;
      case 'say':
        print(await publish(session, config.home, await say(session, first!, flags.get('to'))));
        break;
      case 'inbox': {
        const seen = new Set<string>();
        const result = await inbox(session, flags.get('since'), seen);
        const display = (page: typeof result) => print(page, [
          ...page.messages.map(message => `${stringify(message.at)} ${message.from}${message.to ? ' -> ' + message.to : ''} ${stringify(message.text)}`),
          ...(page.cursor ? [`cursor ${page.cursor}`] : []),
        ].join('\n'));
        display(result);
        if (flags.has('watch')) {
          const watching = session;
          await watch(watching, config, {
            ...options.watch, signal: options.signal, refused,
            pass: async () => {
              const next = await inbox(watching, undefined, seen);
              if (next.messages.length) display(next);
              return next.messages.length > 0;
            },
            waiting: error => {
              const info = { ...errorInfo(error), message: `${error.message} Waiting.` };
              err(json ? stringify({ ok: false, waiting: true, ...info }) : `${info.code} ${stringify(info.message)}`);
            },
          });
        }
        break;
      }
      case 'sign': {
        const call = await session.signCall(required(flags, 'audience'), required(flags, 'purpose'), jsonObject(flags.get('args') ?? '{}'));
        print({ call }, call);
        break;
      }
    }
    return 0;
  } catch (error) {
    const result = errorInfo(error);
    err(json ? stringify({ ok: false, ...result }) : `${result.code} ${stringify(result.message)}${result.saved === undefined ? '' : ` saved=${stringify(result.saved)}`}`);
    return 1;
  } finally { session?.shutdown(); }
}
