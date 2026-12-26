import type { ColophonSession } from './session.js';

/** A Fetch request, or the absolute URL, method and raw body bytes from an HTTP adapter. */
export type RequestToSign = Request | { method: string; url: string; body?: Uint8Array };

/**
 * Whether every server reads `path` as the same one. Each segment between slashes is written as `encodeURIComponent`
 * writes its text, and that text is no step to another folder and holds nothing that a server may take for a separator
 * once it is decoded: a slash, a backslash, a `;`, a `%` or a control character. Only the last segment may be empty.
 */
const hasOneReading = (path: string) => path === '' || (path.startsWith('/')
  && path.slice(1).split('/').every((segment, index, all) => {
    if (segment === '') return index === all.length - 1;
    try {
      const text = decodeURIComponent(segment);
      return segment === encodeURIComponent(text) && text !== '.' && text !== '..' && !/[/\\;%\p{Cc}]/u.test(text);
    } catch {
      return false;
    }
  }));

/**
 * The method, path and body digest a request is signed and checked with. The path must be the one a server
 * routes: a path a URL parser rewrites, or that some server could read as another one, is refused.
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
  if ((path || '/') !== url.pathname || !hasOneReading(path.slice(prefix.length))) {
    throw new TypeError('The request path must be in its final form: segments as encodeURIComponent writes them, none "." or "..", none empty but the last, and no encoded slash, backslash, ";" or "%". Put such a value in the query or the body');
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
