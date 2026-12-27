/**
 * The rules for a standing agent, the agent area, cards and showcases (docs/agent-access.md §5.1 and §5.2). They are
 * the Rust ones, called by name: `init()` has to be done first. What each takes and gives in full is in
 * the case files of the crate `colophon-agent`, `agent.json` and `area.json`.
 */
import { glue } from './wasm.js';

export type AgentRecords = Record<string, Record<string, Record<string, unknown>>>;
/** The fields an agent may write, by kind: `touch` of its brief. */
export type AgentTouch = Record<string, readonly string[]>;
/** The app's kind documents, all of them: they say what can't be undone. */
export type AgentKinds = readonly object[];
export type AgentAnswer = 'accepted' | 'declined' | 'undone';
/** What was said to a request's items, by place: the word, or the `answer` record with its `author`. */
export type AgentAnswers = Record<string, AgentAnswer | { answer?: AgentAnswer; author?: string; heard?: string }>;
export interface AgentWrite { kind: string; fields: Record<string, unknown> & { id: string } }
export interface AgentPress {
  by: 'agent' | 'person'; action: string; control: string; label: string; does: AgentDoes; input: Record<string, unknown>;
}
export type AgentDoes = 'look' | 'draft' | 'suggest' | 'open' | 'decline' | 'undo' | 'save' | 'send' | 'approve' | 'pay' | 'share' | 'remove';
export interface AgentCardPart { kind: string; id: string; set: Record<string, unknown>; was?: Record<string, unknown>; quiet?: true; lasting?: true }
export interface AgentCardItem {
  place: string; label: string; form: 'offer' | 'done'; ticked?: boolean; parts: AgentCardPart[]; why?: string; quote?: string; condition?: string; lasting?: true;
}
export interface AgentCard {
  format: 'colophon/card/1'; kind: string; id: string; says: Record<string, unknown>; items?: AgentCardItem[]; area?: string;
  by?: unknown; at?: unknown; facts?: unknown; marks?: unknown; request?: unknown;
}
export interface AgentLeftOut { place?: string; why: string; at: string }

interface Rules {
  press: [{ area: object; by: 'agent' | 'person'; action: string; input?: Record<string, unknown> },
    { ok: true; step: AgentPress } | { ok: false; why: 'unknown' | 'personOnly' | 'large' } | { ok: false; why: 'input'; field?: string }];
  areaTools: [{ area: object; page?: string }, Record<string, unknown>[]];
  covers: [{ change: unknown } & ({ touch: AgentTouch } | { brief: object }), boolean];
  changesCard: [{ id: string; changes: object; kinds: AgentKinds; touch?: AgentTouch; remove?: string; answers?: AgentAnswers; note?: string; area?: object },
    { ok: true; card: AgentCard; leftOut: AgentLeftOut[] } | { ok: false; why: string; at: string }];
  accept: [{ card: AgentCard; changes: object; kinds: AgentKinds; touch?: AgentTouch; records: AgentRecords; remove?: string; answers?: AgentAnswers; ticked: readonly string[] },
    { ok: true; places: string[]; lasting: string[] }
    | { ok: false; why: 'nothing' | 'unknown' | 'answered' | 'notCovered' | 'changed' | 'moved' | 'clash'; place?: string }];
  take: [{ changes: object; place: string; records: AgentRecords; kinds: AgentKinds; remove?: string }, AgentWrite[] | null];
  putBack: [{ changes: object; place: string; records: AgentRecords; kinds: AgentKinds; remove?: string }, AgentWrite[] | null];
}

/**
 * Asks one rule: `agentRule('press', { area, by: 'person', action: 'save' })`. Throws an `AccountFault` when the input
 * is none, or when the rule refuses to answer. Rules without a type here take and give `unknown`.
 */
export function agentRule<Name extends keyof Rules>(name: Name, input: Rules[Name][0]): Rules[Name][1];
export function agentRule<Name extends string>(name: Name extends keyof Rules ? never : Name, input?: object): unknown;
export function agentRule(name: string, input: object = {}): unknown {
  return JSON.parse(glue.agent_rule(name, JSON.stringify(input))) as unknown;
}
