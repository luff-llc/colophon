import type { ColophonSession } from './session.js';

/** A Fetch request, or the absolute URL, method and raw body bytes from an HTTP adapter. */
export type RequestToSign = Request | { method: string; url: string; body?: Uint8Array };

/** Whether a decoded segment of `path` steps to another folder: `.` or `..`, also spelled with %2e or behind an encoded slash. */
const hasDotSegment = (path: string) => path
  .replace(/%2e/gi, '.').split(/\/|%2f|%5c/i).some(segment => segment === '.' || segment === '..');

/**
 * The method, path and body digest a request is signed and checked with. The path must be the one a server
 * routes: a path a URL parser rewrites, or that a decoding router could read as another one, is refused.
 */
export async function requestCallArgs(audience: string, request: RequestToSign): Promise<{
  method: string; path: string; body: string;
}> {
  const base = new URL(audience);
  const url = new URL(request.url);
  // Keep the path and query as supplied by the HTTP adapter, including a bare '?'.
  const target = /^https:\/\/[^/?#]+([^#]*)$/.exec(request.url)?.[1];
  const prefix = base.pathname.replace(/\/$/, '');
  if (base.protocol !== 'https:' || url.origin !== base.origin || url.username || url.password
    || target === undefined || /[\\\x00-\x20\x7f]/.test(request.url)
    || (url.pathname !== prefix && !url.pathname.startsWith(prefix + '/'))
    || (target !== prefix && !target.startsWith(prefix + '/') && !target.startsWith(prefix + '?'))) {
    throw new TypeError('The request URL must be at the HTTPS call audience');
  }
  const path = target.split('?', 1)[0]!;
  if ((path || '/') !== url.pathname || hasDotSegment(path)) {
    throw new TypeError('The request path must be in its final form, with no "." or ".." segments');
  }
  const method = request.method;
  const bytes = request instanceof Request
    ? await request.clone().arrayBuffer()
    : (request.body?.slice() ?? new Uint8Array());
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const body = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('');
  return { method, path: target.slice(prefix.length), body };
}

/** Sign the request's method, path and query relative to the audience, and raw body digest. */
export async function signRequest(
  session: Pick<ColophonSession, 'signCall'>, audience: string, purpose: string, request: RequestToSign,
): Promise<string> {
  return session.signCall(audience, purpose, await requestCallArgs(audience, request));
}
