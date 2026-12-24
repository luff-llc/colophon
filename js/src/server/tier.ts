import { glue, isAccountFault } from '../session/wasm.js';

/** From where a page can be opened, nearest first. A tier is reach: it never gives anyone access. */
export type AccessTier = 'local' | 'tailnet' | 'tunnel' | 'public';

export interface TierWords { readonly code: AccessTier; readonly name: string; readonly about: string }

/** A request or a listener that is not where its tier says it is. */
export class TierError extends Error {
  constructor(message: string, options?: ErrorOptions) { super(message, options); this.name = 'TierError'; }
}

const escapes: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
const escaped = (text: string): string => text.replace(/[&<>"]/g, c => escapes[c] ?? c);

function placed<T>(call: () => T): T {
  try { return call(); }
  catch (cause) {
    if (isAccountFault(cause)) throw new TierError(cause.detail, { cause });
    throw cause;
  }
}

/** What a person calls a tier, and who can open a page of it. Call `init()` first, as for everything here. */
export function tierWords(tier: AccessTier): TierWords {
  const words = (JSON.parse(glue.access_tiers()) as TierWords[]).find(w => w.code === tier);
  if (!words) throw new TierError('not an access tier');
  return words;
}

/** The nearest of several tiers: what a page that shows all of them may reach. */
export const nearestTier = (tiers: readonly AccessTier[]): AccessTier =>
  placed(() => glue.nearest_tier([...tiers])) as AccessTier;

/** Whether something of tier `page` may be shown to a request that arrived from `arrived`. */
export const tierReaches = (page: AccessTier, arrived: AccessTier): boolean =>
  placed(() => glue.tier_reaches(page, arrived));

/** Throws when a listener of this tier must not bind `address` (an IP address). */
export const checkTierListener = (tier: AccessTier, address: string): void =>
  placed(() => glue.check_tier_listener(tier, address));

/**
 * The tier a request arrived from. Throws a {@link TierError} when the peer is on another network or a proxy's headers
 * show that the listener is reachable from further away than its tier.
 */
export const tierArrival = (listener: AccessTier, peer: string, headerNames: Iterable<string>): AccessTier =>
  placed(() => glue.tier_arrival(listener, peer, [...headerNames])) as AccessTier;

/**
 * The declared tier of a page that shows these namespaces: the nearest of theirs in `library.tiers`. A namespace
 * whose declaration this member cannot read counts as `local`.
 */
export async function pageTier(session: { query(namespace: string, name: string, args: string): Promise<string> },
  namespaces: readonly string[]): Promise<AccessTier> {
  const tiers = await Promise.all(namespaces.map(async id => {
    let record: string;
    try { record = await session.query('library.tiers', 'get', JSON.stringify({ kind: 'tier', id })); }
    catch { return 'local'; }
    return glue.declared_tier(record) as AccessTier;
  }));
  return nearestTier(tiers);
}

/** The line every page carries: the tier's name and who can open the page. Style it as `.colophon-tier`. */
export function tierMark(tier: AccessTier): string {
  const { code, name, about } = tierWords(tier);
  return `<p class="colophon-tier" data-colophon-tier="${code}"><strong>${escaped(name)}</strong> ${escaped(about)}</p>`;
}

/** The tier a page says it has: the nearest of its marks, or undefined when it carries none. */
export function markedTier(html: string): AccessTier | undefined {
  const marks = [...html.matchAll(/<p class="colophon-tier" data-colophon-tier="([a-z]+)">/g)].map(m => m[1] as AccessTier);
  return marks.length === 0 ? undefined : nearestTier(marks);
}

/** A page's text as a browser reads it: by its byte-order mark, else the charset its type names, else UTF-8. */
function textOf(page: ArrayBuffer, type: string | null): string {
  const [a, b, c] = new Uint8Array(page, 0, Math.min(3, page.byteLength));
  const marked = a === 0xff && b === 0xfe ? 'utf-16le' : a === 0xfe && b === 0xff ? 'utf-16be'
    : a === 0xef && b === 0xbb && c === 0xbf ? 'utf-8' : undefined;
  const named = marked ?? /;\s*charset\s*=\s*"?([^\s;"]+)/i.exec(type ?? '')?.[1];
  let decoder = new TextDecoder();
  try { decoder = new TextDecoder(named); }
  catch { /* A charset this runtime does not know. */ }
  return decoder.decode(page);
}

const refusal = (status: number, text: string): Response =>
  new Response(text, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });

/**
 * Wraps a server's handler so that no page leaves it without its tier, and none reaches further than the tier it shows:
 *
 * - a request that did not arrive from the listener's tier never reaches the handler (403);
 * - an HTML answer without a {@link tierMark} is replaced by an error (500);
 * - an HTML answer whose mark is nearer than the request is not shown (404).
 *
 * A page's own tier is in the `Colophon-Tier` header of every HTML answer. Answers that are not HTML pass through: a
 * handler that serves records or files asks {@link tierReaches} itself, with the arrival it is given.
 */
export function tierGuard(listener: AccessTier,
  handler: (request: Request, arrived: AccessTier) => Response | Promise<Response>) {
  return async (request: Request, peer: string | undefined): Promise<Response> => {
    let arrived: AccessTier;
    try {
      if (!peer) throw new TierError('the request has no address');
      const names: string[] = [];
      request.headers.forEach((_, name) => { names.push(name); });
      arrived = tierArrival(listener, peer, names);
    } catch (error) {
      if (error instanceof TierError) return refusal(403, `Not opened from here: ${error.message}.`);
      throw error;
    }
    const answer = await handler(request, arrived);
    if (!/^text\/html\b/i.test(answer.headers.get('Content-Type') ?? '') || answer.body === null) return answer;
    // A compressed page can't be read here, so it is refused like one without a mark.
    const encoded = !/^\s*(identity\s*)?$/i.test(answer.headers.get('Content-Encoding') ?? '');
    // The page's own bytes go out: it may be in another charset.
    const page = encoded ? new ArrayBuffer(0) : await answer.arrayBuffer();
    const tier = markedTier(textOf(page, answer.headers.get('Content-Type')));
    if (tier === undefined) return refusal(500, 'This page does not say who can open it, so it is not shown.');
    if (!tierReaches(tier, arrived)) return refusal(404, 'Nothing here opens from this address.');
    const headers = new Headers(answer.headers);
    headers.delete('Content-Length');
    headers.set('Colophon-Tier', tier);
    return new Response(page, { status: answer.status, statusText: answer.statusText, headers });
  };
}
