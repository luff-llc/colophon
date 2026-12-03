import { readdirSync } from 'node:fs';
import { FilePrivateStore, SecretDirectory } from '../session/node.js';
import { CliError } from './args.js';
import type { McpHomeStatus } from './mcp.js';
import { McpPairings } from './mcp-pairings.js';

declare const process: { pid: number; kill(pid: number, signal: 0): void };

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const pidFile = (pid: number) => `mcp-${pid}.pid`;
const statusFile = 'mcp-status.json';
const pollMs = 200;

interface Server {
  pid: number;
  instance: string;
  transport: 'stdio' | 'http' | 'relay';
}

type CodeReply = { code: string } | { error: string };

function read<T>(directory: SecretDirectory, file: string): T | undefined {
  const bytes = directory.read(file, 32 * 1024);
  return bytes && JSON.parse(decoder.decode(bytes)) as T;
}

function servers(directory: SecretDirectory, prune = false): Server[] {
  return readdirSync(directory.path, { withFileTypes: true }).flatMap(file => {
    if (!/^mcp-[1-9][0-9]*\.pid$/.test(file.name)) return [];
    const server = read<Server>(directory, file.name);
    if (!server || !Number.isSafeInteger(server.pid) || pidFile(server.pid) !== file.name) return [];
    try { process.kill(server.pid, 0); }
    catch (error) {
      if ((error as { code?: string }).code !== 'EPERM') {
        if (prune) directory.remove(file.name);
        return [];
      }
    }
    return [server];
  });
}

const serverFor = (directory: SecretDirectory) => servers(directory)[0];

export function startMcpControl(directory: SecretDirectory, transport: Server['transport'], warn: (line: string) => void) {
  const alreadyRunning = () => new CliError('alreadyRunning', 'An MCP server is already running for this directory.');
  if (servers(directory, true).length) throw alreadyRunning();
  const server = { pid: process.pid, instance: crypto.randomUUID(), transport };
  const file = pidFile(server.pid);
  const previous = read<{ home: McpHomeStatus | null }>(directory, statusFile)?.home ?? undefined;
  directory.insert(file, encoder.encode(JSON.stringify(server)));
  if (servers(directory).some(entry => entry.instance !== server.instance)) {
    directory.remove(file);
    throw alreadyRunning();
  }

  const store = new FilePrivateStore(directory.path);
  let home = previous ?? null;
  let relay = { connected: false, since: new Date().toISOString() };
  const publish = () => {
    void store.write(statusFile, encoder.encode(JSON.stringify({ instance: server.instance, home, relay },
      (_key, value: unknown) => typeof value === 'bigint' ? value.toString() : value)))
      .catch(() => warn('Could not write MCP status.'));
  };
  publish();
  const prefix = `mcp-code-${server.instance}-`;
  return {
    previous,
    home(status: McpHomeStatus) { home = status; publish(); },
    relay(connected: boolean) {
      if (relay.connected === connected) return;
      relay = { connected, since: new Date().toISOString() };
      publish();
    },
    nextCodeRequest() {
      return readdirSync(directory.path, { withFileTypes: true }).find(file =>
        file.isFile() && file.name.startsWith(prefix) && /^[a-f0-9-]{36}\.request$/.test(file.name.slice(prefix.length)))?.name;
    },
    answerCode(request: string, reply: CodeReply) {
      if (directory.read(request, 16)) {
        directory.insert(request.replace(/\.request$/, '.reply'), encoder.encode(JSON.stringify(reply)));
        directory.remove(request);
      }
    },
    close() { directory.remove(file); },
  };
}

export type McpControl = ReturnType<typeof startMcpControl>;

export function mcpStatus(directory: SecretDirectory) {
  const server = serverFor(directory);
  const status = read<{ instance: string; home: McpHomeStatus | null; relay: { connected: boolean; since: string } }>(directory, statusFile);
  return { running: !!server, pid: server?.pid ?? null, transport: server?.transport ?? null,
    relay: status ? { connected: !!server && status.instance === server.instance && status.relay.connected,
      since: !server && status.relay.connected ? null : status.relay.since } : { connected: false, since: null },
    home: status?.home ?? null, pairings: new McpPairings(directory).approved() };
}

export async function requestMcpCode(directory: SecretDirectory): Promise<string> {
  const server = serverFor(directory);
  if (!server) throw new CliError('notRunning', 'No MCP server is running for this directory.');
  if (server.transport !== 'relay') throw new CliError('relayRequired', 'The MCP server for this directory is not running in relay mode.');
  const base = `mcp-code-${server.instance}-${crypto.randomUUID()}`;
  const request = base + '.request';
  const reply = base + '.reply';
  directory.insert(request, encoder.encode('code'));
  const until = performance.now() + 10_000;
  try {
    while (performance.now() < until) {
      if (serverFor(directory)?.instance !== server.instance) {
        throw new CliError('notRunning', 'No MCP server is running for this directory.');
      }
      const answer = read<CodeReply>(directory, reply);
      if (answer) {
        if ('code' in answer) return answer.code;
        throw new CliError('relayUnavailable', answer.error);
      }
      await new Promise(resolve => setTimeout(resolve, pollMs));
    }
    throw new CliError('relayUnavailable', 'The relay did not issue a selection code in time.');
  } finally {
    directory.remove(request);
    directory.remove(reply);
  }
}
