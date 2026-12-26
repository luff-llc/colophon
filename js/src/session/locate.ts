/**
 * Asks an app's service where a library it hosts lives (`POST <origin>/v1/locate`): by the library's ID, or by the
 * purchase that pays for it (Swift's `HomeProvisioning.locate` and `find`). The answer is a place to look and nothing more:
 * whoever gave it, the library is opened only once its history verifies and a key of it let this browser in.
 */
import { FetchHomeTransport, type HomeAnswer, type HomeTransport } from './transport.js';

export interface LocatedLibrary { readonly libraryId: string; readonly home: string }
/** What pays for a library, as the store gave it to the app. It is passed on, and never read here. */
export type PurchaseProof = { store: 'site'; siteGrant: string } | { store: 'appstore'; signedTransaction: string };
/** Why no library was found. `unreachable`: nobody knows, so it never reads as "you have none". */
export type LookupFailure = 'notFound' | 'unreachable' | 'noPurchase' | 'codeUsed';
export type HostedLookup = { kind: 'found'; library: LocatedLibrary } | { kind: 'failed'; why: LookupFailure };

type Answer = { found?: unknown; library?: unknown; homes?: unknown; result?: unknown };
const read = (body: Uint8Array): Answer => {
  try { const value: unknown = JSON.parse(new TextDecoder().decode(body)); return typeof value === 'object' && value !== null ? value : {}; } catch { return {}; }
};
const isHome = (text: unknown): text is string => {
  if (typeof text !== 'string') return false;
  try { const url = new URL(text); return url.protocol === 'https:' && url.hostname !== '' && !url.username && !url.password && !url.search && !url.hash; } catch { return false; }
};
/** The library and its first https home in an answer; with `libraryId`, only if it is that library. @internal */
export function located(body: Uint8Array, libraryId?: string): LocatedLibrary | undefined {
  const { found, library, homes } = read(body);
  if (found !== true || typeof library !== 'string' || !/^[0-9a-fA-F]{64}$/.test(library) || !Array.isArray(homes)) return undefined;
  const id = library.toLowerCase(), home = homes.find(isHome);
  return home === undefined || libraryId !== undefined && id !== libraryId.toLowerCase() ? undefined : { libraryId: id, home };
}
const ask = (origin: string, question: object, transport: HomeTransport): Promise<HomeAnswer> => transport.send({ method: 'POST', url: `${origin.replace(/\/+$/, '')}/v1/locate`,
  headers: [{ name: 'Content-Type', value: 'application/json' }], body: new TextEncoder().encode(JSON.stringify(question)) }, AbortSignal.timeout(15_000));

/** The home of the library `libraryId`, or undefined: the service at `origin` doesn't know it, has no such door, or didn't answer. */
export async function locateLibrary(origin: string, libraryId: string, transport: HomeTransport = new FetchHomeTransport()): Promise<string | undefined> {
  try {
    const { status, body } = await ask(origin, { library: libraryId }, transport);
    return status === 200 ? located(body, libraryId)?.home : undefined;
  } catch { return undefined; }
}

/** The library that `proof` pays for at the service at `origin`. */
export async function findHostedLibrary(origin: string, proof: PurchaseProof | undefined, transport: HomeTransport = new FetchHomeTransport()): Promise<HostedLookup> {
  const failed = (why: LookupFailure): HostedLookup => ({ kind: 'failed', why });
  if (!proof) return failed('noPurchase');
  let answer: HomeAnswer;
  try { answer = await ask(origin, { proof }, transport); } catch { return failed('unreachable'); }
  const { found, result } = read(answer.body);
  switch (answer.status) {
    case 200: {
      const library = located(answer.body);
      return library ? { kind: 'found', library } : failed(found === false ? 'notFound' : 'unreachable');
    }
    case 404: return failed('notFound');
    case 409: return failed(['used', 'spent', 'refused:used', 'refused:spent'].includes(String(result)) ? 'codeUsed' : 'notFound');
    case 410: return failed('codeUsed');
    default: return failed('unreachable');
  }
}
