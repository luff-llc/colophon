/**
 * A short code in place of a scan (Swift's `HomeInbox` meeting place; the reference home's README, "Devices asking to
 * join"). A device or browser with no library shows a code; a device of the library types it and so tells it which library
 * this is, and gets its signed request back. The code only brings the two together: it lets nobody in, and the request that
 * comes back is still compared by its check. The home sees a hash of the code, never the code.
 */
import { parseAddress, type LibraryAddress } from './address.js';
import { HomeTransportError } from './errors.js';
import { fields, failure, HomeInboxError } from './home-inbox.js';
import type { HomeAnswer, HomeTransport } from './transport.js';
import { glue } from './wasm.js';

/** How long a code lasts (core `inbox::MEETING_LIFETIME_MS`), whatever later end a home gives. */
export const MEETING_LIFETIME_MS = 10 * 60_000;

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
/** A new short code, eight characters (40 bits), shown as `K7Q4-MP2X`. */
export function newShortCode(): string {
  const chars = [...crypto.getRandomValues(new Uint8Array(8))].map(b => ALPHABET[b & 31]).join('');
  return `${chars.slice(0, 4)}-${chars.slice(4)}`;
}
/**
 * The meeting a code names, by the home's own rule (core `inbox::meeting_id`): upper-cased, `O` read as `0`, `I` and `L`
 * as `1`, dashes and spaces ignored, 8 to 16 characters. Undefined for anything else.
 */
export async function meetingId(code: string): Promise<string | undefined> {
  if (!/^[0-9A-Za-z -]*$/.test(code)) return undefined;
  const clean = code.toUpperCase().replace(/[- ]/g, '').replaceAll('O', '0').replace(/[IL]/g, '1');
  if (!/^[0-9A-TV-Z]{8,16}$/.test(clean)) return undefined;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`colophon/meeting/1\n${clean}`));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

/** What a meeting says: who opened it, when it ends, and what each side has sent. */
export interface Meeting {
  label: string;
  endsMs: number;
  answer?: { account: string; home: string; from: string };
  request?: Uint8Array;
}
function meetingOf(answer: HomeAnswer, accepted: number): Meeting {
  const { label, endsMs, answer: said, request } = fields(answer);
  if (answer.status !== accepted || typeof label !== 'string' || typeof endsMs !== 'number') throw failure(answer);
  const { account, home, from } = (said ?? {}) as Record<string, unknown>;
  const bytes = (text: string): Uint8Array | undefined => { try { return Uint8Array.from(atob(text), c => c.charCodeAt(0)); } catch { return undefined; } };
  const sent = typeof request === 'string' ? bytes(request) : undefined;
  return { label, endsMs, ...(typeof account === 'string' && typeof home === 'string' && typeof from === 'string' ? { answer: { account, home, from } } : {}),
    ...(sent ? { request: sent } : {}) };
}

/** The meeting place of the home at `home` (any address there), reached through `transport`. */
export class MeetingPlace {
  private readonly place: string;
  constructor(home: string, private readonly transport: HomeTransport) { this.place = `${new URL(home).origin}/v1/meetings`; }
  private send(method: 'GET' | 'PUT' | 'POST', path: string, body?: Uint8Array, signal?: AbortSignal): Promise<HomeAnswer> {
    return this.transport.send({ method, url: `${this.place}/${path}`, headers: method === 'GET' ? [] : [{ name: 'Content-Type', value: 'application/json' }], body: body ?? new Uint8Array() }, signal);
  }
  private json(value: Record<string, string>): Uint8Array { return new TextEncoder().encode(JSON.stringify(value)); }
  async open(id: string, label: string, signal?: AbortSignal): Promise<Meeting> { return meetingOf(await this.send('PUT', id, this.json({ label }), signal), 201); }
  async read(id: string, signal?: AbortSignal): Promise<Meeting> { return meetingOf(await this.send('GET', id, undefined, signal), 200); }
  /** A device of the library says which library this is. The first answer is the only one: another is refused with 409. */
  async answer(id: string, library: { account: string; home: string }, from: string, signal?: AbortSignal): Promise<Meeting> {
    return meetingOf(await this.send('POST', `${id}/answer`, this.json({ ...library, from }), signal), 200);
  }
  /** The one that showed the code sends its signed request, for the library that was answered. */
  async deliver(id: string, request: Uint8Array, signal?: AbortSignal): Promise<void> {
    const answer = await this.send('POST', `${id}/request`, request, signal);
    if (answer.status !== 200) throw failure(answer);
  }
  /** Ends the meeting. It ends by itself in ten minutes, so a failure here is not told. */
  async close(id: string): Promise<void> { try { await this.send('POST', `${id}/close`); } catch { /* it ends by itself */ } }
}

export type ShortCodeState =
  | { kind: 'opening' }
  /** `offline`: the home didn't answer the last look. */
  | { kind: 'shown'; code: string; endsMs: number; offline: boolean }
  /** A device of the library typed the code: which library, and what that device calls itself. */
  | { kind: 'answered'; library: LibraryAddress; from: string }
  | { kind: 'ended' };

/** A short code this browser shows, until a device of a library types it. No timer: its owner calls `look` while it is shown. */
export class ShortCode {
  state: ShortCodeState = { kind: 'opening' };
  /** The meeting under the code, once it is open. */
  id: string | undefined;
  constructor(private readonly place: MeetingPlace, private readonly label: string, private readonly now: () => number = Date.now) {}

  /** Opens the meeting. Throws when the home can't be reached or refuses. */
  async open(): Promise<void> {
    // A code that is shown elsewhere is taken (409): another is drawn.
    for (let n = 0; ; n++) {
      const code = newShortCode(), id = (await meetingId(code))!;
      try {
        const latestMs = this.now() + MEETING_LIFETIME_MS, { endsMs } = await this.place.open(id, this.label);
        this.id = id;
        this.state = { kind: 'shown', code, endsMs: Math.min(endsMs, latestMs), offline: false };
        return;
      } catch (error) { if (n >= 2 || !(error instanceof HomeInboxError && error.status === 409)) throw error; }
    }
  }
  /** One look at the meeting. */
  async look(): Promise<void> {
    const { state, id } = this;
    if (state.kind !== 'shown' || id === undefined) return;
    let next: ShortCodeState = state;
    if (state.endsMs <= this.now()) next = { kind: 'ended' };
    else try {
      const { answer } = await this.place.read(id);
      const library = answer && parseAddress(`${answer.account} ${answer.home}`);
      next = !answer ? { ...state, offline: false } : library ? { kind: 'answered', library, from: glue.account_shown_name(answer.from) } : { kind: 'ended' };
    } catch (error) {
      if (error instanceof HomeInboxError && error.reason === 'notFound') next = { kind: 'ended' };
      else if (error instanceof HomeInboxError || error instanceof HomeTransportError) next = { ...state, offline: true };
      else throw error;
    }
    if (this.state === state) this.state = next;
  }
  /** Stops showing it. */
  async stop(): Promise<void> { this.state = { kind: 'ended' }; if (this.id !== undefined) await this.place.close(this.id); }
}
