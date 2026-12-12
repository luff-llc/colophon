import type { ColophonSession } from './session.js';
import { requestCallArgs, type RequestToSign } from './request-args.js';

export { requestCallArgs, type RequestToSign } from './request-args.js';

/** Sign the request's method, path and query relative to the audience, and raw body digest. */
export async function signRequest(
  session: Pick<ColophonSession, 'signCall'>, audience: string, purpose: string, request: RequestToSign,
): Promise<string> {
  return session.signCall(audience, purpose, await requestCallArgs(audience, request));
}
