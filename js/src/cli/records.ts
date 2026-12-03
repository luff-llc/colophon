import type { ColophonSession } from '../session/index.js';
import { CliError, jsonObject } from './args.js';
import { resolveMember } from './members.js';

interface ReadResult {
  ok?: boolean;
  reason?: string;
  detail?: string;
}

export async function read(session: ColophonSession, namespace: string, query?: string, args?: string): Promise<string> {
  const value = query === undefined ? await session.view(namespace) : await session.query(namespace, query, jsonObject(args ?? '{}'));
  const result = JSON.parse(value) as ReadResult | null;
  if (result?.ok === false) {
    throw new CliError(result.reason ? `denied:${result.reason}` : 'unavailable', result.detail ?? 'The namespace read was refused.');
  }
  return value;
}

export function write(session: ColophonSession, namespace: string, kind: string, payload: string) {
  return session.perform({ namespace, kind, payloadJson: jsonObject(payload) }, session.observedRevision);
}

interface Message { from: string; to: string | null; at: string; text: string }
interface Operation { id: string; kind: string; author: string; payload: { id?: unknown; text?: unknown } }
interface Delivery extends Message { cursor: string }

export function say(session: ColophonSession, text: string, target?: string) {
  const message: Message = { from: session.memberId!, to: target === undefined ? null : resolveMember(session, target), at: new Date().toISOString(), text };
  const id = `message-${crypto.randomUUID()}`;
  return write(session, 'notes', 'note.put', JSON.stringify({ id, text: JSON.stringify(message) }));
}

function messageFrom(op: Operation, member: string | undefined): Delivery | undefined {
  if (op.kind !== 'note.put' || typeof op.payload.id !== 'string' || !op.payload.id.startsWith('message-') || typeof op.payload.text !== 'string') return;
  try {
    const message = JSON.parse(op.payload.text) as Message | null;
    if (!message || message.from !== op.author || typeof message.text !== 'string' || typeof message.at !== 'string' ||
        (message.to !== null && typeof message.to !== 'string')) return;
    if (message.to !== null && message.to !== member && message.from !== member) return;
    return { from: message.from, to: message.to, at: message.at, text: message.text, cursor: op.id };
  } catch { return undefined; }
}

export async function inbox(session: ColophonSession, since: string | undefined, seen: Set<string>) {
  const { value } = JSON.parse(await read(session, 'notes')) as { value: { admitted: Operation[] } };
  const offset = since === undefined ? 0 : value.admitted.findIndex(op => op.id === since) + 1;
  if (since !== undefined && offset === 0) throw new CliError('refused:staleCursor', 'The inbox cursor is absent from the current fold.');
  const messages: Delivery[] = [];
  for (const [index, op] of value.admitted.entries()) {
    if (seen.has(op.id)) continue;
    seen.add(op.id);
    if (index < offset) continue;
    const message = messageFrom(op, session.memberId);
    if (message) messages.push(message);
  }
  return { messages, cursor: messages.at(-1)?.cursor ?? since ?? null };
}
