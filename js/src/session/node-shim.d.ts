// The few Node (and Bun) built-ins `node.ts` uses, declared here so the package needs no `@types/node`.
declare module 'node:fs' {
  interface Stats { size: number; mode: number; mtimeMs: number; isFile(): boolean; isDirectory(): boolean; isSymbolicLink(): boolean }
  interface Dirent { name: string; isFile(): boolean; isDirectory(): boolean; isSymbolicLink(): boolean }
  export const constants: { O_RDONLY: number; O_NOFOLLOW: number; O_NONBLOCK: number };
  export function mkdirSync(path: string, options?: { recursive?: boolean; mode?: number }): string | undefined;
  export function readFileSync(path: string): Uint8Array;
  export function readFileSync(fd: number): Uint8Array<ArrayBuffer>;
  export function openSync(path: string, flags: string | number, mode?: number): number;
  export function fstatSync(fd: number): Stats;
  export function writeSync(fd: number, data: Uint8Array, offset?: number, length?: number): number;
  export function fsyncSync(fd: number): void;
  export function closeSync(fd: number): void;
  export function renameSync(from: string, to: string): void;
  export function linkSync(existing: string, path: string): void;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  export function readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
  export function lstatSync(path: string): Stats;
  export function existsSync(path: string): boolean;
  export function realpathSync(path: string): string;
}
declare module 'node:path' {
  export function basename(path: string): string;
  export function join(...parts: string[]): string;
  export function dirname(path: string): string;
  export function resolve(...parts: string[]): string;
  export const sep: string;
}
declare module 'node:crypto' {
  interface KeyObject {
    export(options: { format: 'der'; type: 'spki' }): Uint8Array<ArrayBuffer>;
  }
  export function createPrivateKey(options: { key: Uint8Array; format: 'der'; type: 'pkcs8' }): KeyObject;
  export function createPublicKey(key: KeyObject): KeyObject;
  export function createHash(algorithm: 'sha256'): { update(data: Uint8Array): { digest(encoding: 'hex'): string } };
  export function randomUUID(): string;
  export function timingSafeEqual(a: ArrayBuffer, b: ArrayBuffer): boolean;
}
// Node transport APIs used by the CLI, without a dependency on @types/node.
declare module 'node:http' {
  export interface IncomingMessage {
    url?: string;
    method?: string;
    headers: Record<string, string | string[] | undefined>;
    on(event: 'data', listener: (chunk: Uint8Array) => void): void;
    on(event: 'end' | 'aborted', listener: () => void): void;
    on(event: 'error', listener: (error: Error) => void): void;
    pause(): void;
  }

  export interface ServerResponse {
    statusCode: number;
    headersSent: boolean;
    setHeader(name: string, value: string): void;
    end(text?: string): void;
  }

  interface Server {
    once(event: 'error', listener: (error: Error) => void): void;
    once(event: 'close', listener: () => void): void;
    off(event: 'error', listener: (error: Error) => void): void;
    listen(port: number, hostname: string, listener: () => void): void;
    address(): { port: number } | null;
    close(): void;
    closeAllConnections(): void;
  }

  export function createServer(listener: (request: IncomingMessage, response: ServerResponse) => void): Server;
}

declare module 'node:readline' {
  interface Input { on(event: string, listener: (...args: unknown[]) => void): unknown }
  export function createInterface(options: { input: Input; crlfDelay: number; terminal: boolean }): AsyncIterable<string>;
}
