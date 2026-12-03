// Node (and Bun) built-ins used by the SDK and CLI, without a dependency on `@types/node`.
declare module 'node:buffer' {
  interface Buffer extends Uint8Array<ArrayBuffer> {
    subarray(start?: number, end?: number): Buffer;
    toString(encoding?: 'base64url'): string;
  }
  export const Buffer: {
    from(data: ArrayBuffer | Uint8Array): Buffer;
    from(data: string, encoding: 'base64url'): Buffer;
    concat(parts: readonly Uint8Array[]): Buffer;
  };
}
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
  export function createPrivateKey(options: { key: JsonWebKey; format: 'jwk' }): KeyObject;
  export function createPublicKey(key: KeyObject): KeyObject;
  export function createPublicKey(options: { key: JsonWebKey; format: 'jwk' }): KeyObject;
  export function diffieHellman(options: { privateKey: KeyObject; publicKey: KeyObject }): Uint8Array;
  export function hkdfSync(digest: 'sha256', key: Uint8Array, salt: Uint8Array, info: string, length: number): ArrayBuffer;
  export function randomBytes(length: number): Uint8Array;
  interface GcmCipher {
    setAAD(data: Uint8Array): void;
    update(data: Uint8Array): Uint8Array;
    final(): Uint8Array;
  }
  export function createCipheriv(algorithm: 'aes-256-gcm', key: Uint8Array, iv: Uint8Array): GcmCipher & { getAuthTag(): Uint8Array };
  export function createDecipheriv(algorithm: 'aes-256-gcm', key: Uint8Array, iv: Uint8Array,
    options: { authTagLength: number }): GcmCipher & { setAuthTag(tag: Uint8Array): void };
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
