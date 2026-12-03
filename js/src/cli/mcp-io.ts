import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createInterface } from 'node:readline';
import { timingSafeEqual } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs';
import { CliError, required, usage } from './args.js';
import type { createMcpHandler } from './mcp.js';

declare const process: { stdin: Parameters<typeof createInterface>[0]['input'] & { isTTY?: boolean } };
type Handler = Awaited<ReturnType<typeof createMcpHandler>>;

export async function readMcpVerificationCode(): Promise<string> {
  if (!process.stdin.isTTY) usage('Use a terminal or provide --code with the code shown by the chat app.');
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  for await (const line of input) return line;
  throw new CliError('codeRequired', 'No verification code was entered.');
}

const bodyLimit = 1024 * 1024;
const tokenLimit = 4096;
const encoder = new TextEncoder();

function readToken(path: string): string {
  try {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600 || stat.size > tokenLimit) throw new Error();
      const token = new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(fd)).replace(/\r?\n$/, '');
      if (!token || /[^A-Za-z0-9._~+/=-]/.test(token) || token.length > tokenLimit) throw new Error();
      return token;
    } finally { closeSync(fd); }
  } catch {
    throw new CliError('invalidArguments', 'Expected a regular 0600 token file containing one bearer token.');
  }
}

export function mcpHttpOptions(flags: ReadonlyMap<string, string>) {
  const value = flags.get('http');
  if (value === undefined) return undefined;
  const port = Number(value);
  if (!/^\d+$/.test(value) || !Number.isInteger(port) || port < 1 || port > 65535) usage('Expected an HTTP port from 1 to 65535.');
  const allowedOrigins = flags.get('allow-origin')?.split(',') ?? [];
  for (const origin of allowedOrigins) {
    let url: URL;
    try { url = new URL(origin); } catch { usage('Expected a comma-separated list of HTTP(S) origins.'); }
    if (origin !== url.origin || (url.protocol !== 'https:' && url.protocol !== 'http:')) {
      usage('Expected a comma-separated list of HTTP(S) origins.');
    }
  }
  return { port, tokenFile: required(flags, 'token-file'), allowedOrigins };
}

function bodyText(request: IncomingMessage): Promise<string> {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  return new Promise((resolve, reject) => {
    let body = '';
    let size = 0;
    request.on('error', reject);
    request.on('aborted', () => reject(new Error('Request aborted')));
    request.on('data', chunk => {
      size += chunk.byteLength;
      if (size > bodyLimit) {
        request.pause();
        reject(new CliError('bodyTooLarge', 'Request body exceeds 1 MiB.'));
        return;
      }
      try { body += decoder.decode(chunk, { stream: true }); }
      catch (error) { request.pause(); reject(error); }
    });
    request.on('end', () => {
      try { resolve(body + decoder.decode()); } catch (error) { reject(error); }
    });
  });
}

export async function serveMcpHttp(handler: Handler, options: { port: number; tokenFile: string; allowedOrigins: readonly string[] }) {
  const digest = (text: string) => crypto.subtle.digest('SHA-256', encoder.encode(text));
  const expected = await digest('Bearer ' + readToken(options.tokenFile));
  async function respond(request: IncomingMessage, response: ServerResponse) {
    const finish = (status: number) => { response.statusCode = status; response.end(); };
    if (request.url !== '/mcp') return finish(404);
    const origin = request.headers.origin;
    if (origin !== undefined && (typeof origin !== 'string' || !options.allowedOrigins.includes(origin))) return finish(403);
    if (origin !== undefined) {
      response.setHeader('Access-Control-Allow-Origin', origin);
      response.setHeader('Vary', 'Origin');
    }
    if (request.method !== 'POST') {
      response.setHeader('Allow', 'POST');
      return finish(405);
    }
    const auth = request.headers.authorization;
    if (typeof auth !== 'string' || !timingSafeEqual(await digest(auth), expected)) {
      response.setHeader('WWW-Authenticate', 'Bearer');
      return finish(401);
    }
    response.setHeader('Cache-Control', 'no-store');
    if (Number(request.headers['content-length']) > bodyLimit) {
      response.setHeader('Connection', 'close');
      return finish(413);
    }

    let line: string;
    try { line = await bodyText(request); }
    catch (error) {
      response.setHeader('Connection', 'close');
      return finish(error instanceof CliError && error.code === 'bodyTooLarge' ? 413 : 400);
    }
    const reply = await handler.handleLine(line);
    if (reply === undefined) return finish(202);
    response.setHeader('Content-Type', 'application/json');
    response.end(JSON.stringify(reply));
  }

  const server = createServer((request, response) => {
    void respond(request, response).catch(() => {
      if (!response.headersSent) response.statusCode = 500;
      response.end();
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, '127.0.0.1', () => { server.off('error', reject); resolve(); });
  });
  const closed = new Promise<void>((resolve, reject) => { server.once('close', resolve); server.once('error', reject); });
  return { port: server.address()!.port, closed, close: () => { server.close(); server.closeAllConnections(); } };
}

export async function serveMcpStdio(handler: Handler, out: (line: string) => void): Promise<void> {
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  for await (const line of input) {
    const reply = await handler.handleLine(line);
    if (reply !== undefined) out(JSON.stringify(reply));
  }
}
