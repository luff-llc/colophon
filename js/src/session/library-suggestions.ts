/**
 * What apps and agents suggested, for the person to accept or decline (Swift's `DeviceLibraryFlow+Suggestions`). Each row
 * is read again before anything is signed, and an answer is for exactly what was shown. What became of it is read after a
 * sync: another device may have answered first.
 */
import { reviewBook } from './book-suggestion.js';
import { BOOKS } from './books.js';
import { LeavesBehindError, SessionError, type LeftBehind } from './errors.js';
import type { LibraryApp } from './library-defaults.js';
import type { LibraryFlow, LibraryFlowNotice } from './library-flow.js';
import { partWords, SuggestionsWords } from './library-words.js';
import { recordNow } from './records-read.js';
import type { ColophonSession } from './session.js';
import { shownText } from './shown-text.js';
import type { Suggestion } from './types.js';
import { glue } from './wasm.js';

export interface LibrarySuggestion {
  readonly id: string;
  readonly namespace: string;
  /** Who suggested it: a member's name, or the chat app that asked through it. */
  readonly from: string;
  readonly kind: string;
  /** What it would change, one line or several. Absent: only `kind` says what it is. */
  readonly line?: string;
  /** The change could be shown and what it needs is there. It can be declined either way. */
  readonly canAccept: boolean;
  /** A row that offers an app as the default also answers this suggestion of the app itself. */
  readonly registrationId?: string;
  /** The app and the versions it was read with, which are part of what the person answers. */
  readonly basis: string;
}
export interface LibrarySuggestions {
  readonly rows: readonly LibrarySuggestion[];
  /** False when something couldn't be read: then no rows doesn't mean that nothing waits. */
  readonly complete: boolean;
  /** The last sync didn't finish, so what other devices suggested or answered may be missing. */
  readonly mayBeOutOfDate: boolean;
}
/** What became of the person's answer to one suggestion. */
export type SuggestionAnswer =
  /** The library holds it. */
  | { kind: 'settled' }
  /** Another device had answered the other way, and that stands. */
  | { kind: 'differs'; accepted: boolean }
  /** An app's details and its place as the default were answered in opposite ways. */
  | { kind: 'split'; detailsAccepted: boolean }
  /** Saved on this device. The library's decision couldn't be confirmed yet. */
  | { kind: 'unconfirmed' }
  /** Nothing was signed. With no notice it can't be accepted here, is gone, or is no longer what was shown: read again. */
  | { kind: 'notAnswered'; notice?: LibraryFlowNotice };

export class SuggestionList {
  /** @internal */
  constructor(private readonly flow: LibraryFlow) {}
  private get session(): ColophonSession { return this.flow.session; }

  /** Everything that waits for the person, in the session's own parts of the library. Read it again when the flow says that something changed. */
  async read(): Promise<LibrarySuggestions> {
    const { session } = this, rows: LibrarySuggestion[] = [];
    await session.restore();
    if (!session.hasUsableContent) return { rows, complete: false, mayBeOutOfDate: this.mayBeOutOfDate };
    let complete = true;
    // Without a wait in between, so all of it is one state of the library.
    // `library` too, whether the app opens it or not: an app from another maker offers itself there.
    for (const namespace of new Set([...session.worker.configuration.namespaces, 'library'])) {
      try { rows.push(...review(session, session.worker.suggestions(namespace))); } catch { complete = false; }
    }
    return { rows, complete: complete && session.worker.suggestionReadComplete(), mayBeOutOfDate: this.mayBeOutOfDate };
  }

  accept(suggestion: LibrarySuggestion): Promise<void> { return this.resolve(suggestion, true); }
  decline(suggestion: LibrarySuggestion): Promise<void> { return this.resolve(suggestion, false); }

  /**
   * Answers several at once. Those that would leave someone behind are asked about once, for all of them
   * (`LibraryFlowState.leavingBehind`), and going ahead answers them again. The result has a row's `id` with what became of it, and no notice: say it with `LibraryFlowWords.suggestionAnswer`.
   */
  async answer(suggestions: readonly LibrarySuggestion[], accept: boolean): Promise<Map<string, SuggestionAnswer>> {
    const answers = new Map<string, SuggestionAnswer>();
    let asked: LibrarySuggestion[] = [];
    const answering = async (suggestions: readonly LibrarySuggestion[]): Promise<void> => {
      const { context } = this.session, signed: LibrarySuggestion[] = [], left = new Map<string, LeftBehind>();
      asked = [];
      // An app's own suggestion is answered with the row that offers the app as a default.
      const twins = new Set(suggestions.map(s => s.registrationId));
      for (const suggestion of new Map(suggestions.map(s => [s.id, s])).values()) {
        if (twins.has(suggestion.id)) continue;
        if (this.session.context !== context) break;
        try {
          // Each is read again: an answer before it may have changed what it is about.
          if ((!accept || suggestion.canAccept) && await this.sign(suggestion, accept)) signed.push(suggestion);
          else answers.set(suggestion.id, { kind: 'notAnswered' });
        } catch (error) {
          if (error instanceof LeavesBehindError && error.who.length > 0) {
            asked.push(suggestion);
            for (const one of error.who) left.set(one.id, one);
            answers.set(suggestion.id, { kind: 'notAnswered' });
          } else answers.set(suggestion.id, { kind: 'notAnswered', notice: this.flow.noticeFor(error) });
        }
      }
      for (const { id } of signed) answers.set(id, { kind: 'unconfirmed' });
      if (signed.length > 0) for (const [id, answer] of await this.confirmed(signed, accept, context)) answers.set(id, answer);
      if (left.size > 0) throw new LeavesBehindError([...left.values()]);
    };
    await this.flow.step(() => answering(suggestions), async () => {
      const again = asked;
      await answering(again);
      // The call that asked has returned, so the notice says what became of them.
      for (const { id } of again) if (this.say(answers.get(id))) break;
    });
    for (const { id, registrationId } of suggestions) {
      const answer = answers.get(id);
      if (registrationId !== undefined && answer && suggestions.some(s => s.id === registrationId)) answers.set(registrationId, answer);
    }
    return answers;
  }

  private async resolve(suggestion: LibrarySuggestion, accept: boolean): Promise<void> {
    await this.flow.step(async () => {
      const { context } = this.session;
      if (!await this.sign(suggestion, accept)) throw new SessionError('destinationChanged');
      this.say((await this.confirmed([suggestion], accept, context)).get(suggestion.id));
    });
  }
  /** A notice for an answer that isn't settled. Whether there was one to say. */
  private say(answer: SuggestionAnswer | undefined): boolean {
    const notice = ((): LibraryFlowNotice | undefined => {
      switch (answer?.kind) {
        case 'differs': return { kind: 'suggestionChanged', accepted: answer.accepted };
        case 'split': return { kind: 'appChoiceSplit', detailsAccepted: answer.detailsAccepted };
        case 'unconfirmed': return { kind: 'suggestionUnconfirmed' };
        case 'notAnswered': return answer.notice ?? { kind: 'couldNotFinish', cause: 'changedMeanwhile' };
        default: return undefined;
      }
    })();
    if (notice) this.flow.set({ notice });
    return notice !== undefined;
  }

  /** Signs the person's answer, if the suggestion still waits and is what they were shown. */
  private async sign(suggestion: LibrarySuggestion, accept: boolean): Promise<boolean> {
    const { session } = this;
    await session.restore();
    const observed = session.observedRevision, waiting = session.worker.suggestions(suggestion.namespace);
    const current = review(session, waiting).find(row => row.id === suggestion.id);
    if (!current || !same(current, suggestion)) return false;
    if (accept && !current.canAccept) throw new SessionError('notReady');
    await session.resolve(waiting.filter(s => s.id === current.id || s.id === current.registrationId), accept, observed, this.flow.leaving);
    return true;
  }

  /**
   * Syncs once and reads what the library holds for each signed answer. Accepting and declining both end the wait here, and
   * another device's earlier decision can still win. Nothing when another library is open by then.
   */
  private async confirmed(signed: readonly LibrarySuggestion[], accept: boolean, context: string): Promise<Map<string, SuggestionAnswer>> {
    const { session } = this, answers = new Map<string, SuggestionAnswer>();
    const synced = !session.homesConfigured || await session.syncNow();
    if (session.context !== context) return answers;
    const confirmed = synced && !this.mayBeOutOfDate, { kind: phase } = session.phase;
    for (const { id, namespace, registrationId } of signed) {
      let outcome: SuggestionAnswer | undefined;
      try { if (phase === 'ready' || phase === 'refreshing') outcome = session.worker.suggestionOutcome(namespace, id, registrationId, accept); } catch { /* not known */ }
      // One decision against this one is enough to know. A pair may have more to come, and agreement needs every home.
      const known = outcome && (confirmed || outcome.kind === 'differs' && registrationId === undefined);
      answers.set(id, known ? outcome! : { kind: 'unconfirmed' });
    }
    return answers;
  }

  private get mayBeOutOfDate(): boolean {
    const { homesConfigured, state: { lastSyncedMs, syncState, homeIssues, homeFaults } } = this.session;
    return homesConfigured && (lastSyncedMs === undefined || syncState.kind !== 'idle' || homeIssues.length > 0 || homeFaults.length > 0);
  }
}

/** The rows for what waits in one namespace, all read from one state of the library. */
function review(session: ColophonSession, asSigned: readonly Suggestion[]): LibrarySuggestion[] {
  const waiting = asSigned.map(alone), paired = new Set<string>();
  const names = new Map(session.state.members.map(m => [m.id, m.label]));
  const rows = waiting.map((item): LibrarySuggestion => {
    const name = names.get(item.proposer), suggester = name ? glue.account_shown_name(name) : SuggestionsWords.unknownSuggester;
    const from = item.chatApp ? SuggestionsWords.chatApp(glue.account_shown_name(item.chatApp.callsItself), suggester) : suggester;
    const fields = objectOf(item.payloadJson);
    const row = (line: string | undefined, canAccept: boolean, basis: unknown, registrationId?: string): LibrarySuggestion => ({
      id: item.id, namespace: item.namespace, from, kind: item.kind, ...(line === undefined ? {} : { line }), canAccept,
      ...(registrationId === undefined ? {} : { registrationId }), basis: JSON.stringify([session.context, basis]),
    });
    if (item.namespace === BOOKS && item.kind !== SEVERAL) {
      const { line, whole, heads } = reviewBook(session, item.kind, fields);
      return row(line, whole, heads);
    }
    if (item.namespace === 'library' && item.kind === 'app') {
      const app = appOf(fields);
      // A failed lookup is not a new app.
      const existing = app?.id === item.proposer ? lookUp(session, app.id) : 'failed';
      if (!app || existing === 'failed') return row('The suggested app is unavailable.', false, undefined);
      const line = !existing || sameApp(existing, app) ? `Use ${by(app)} to open items`
        // The same app with a new way in: say that it changed, never show the link itself.
        : existing.name === app.name && existing.publisher === app.publisher ? `${by(app)} changed how it opens items`
          : `Open items with ${by(app)} instead of ${by(existing)}`;
      return row(line, true, existing ?? app);
    }
    if (item.namespace === 'library' && item.kind === 'default') {
      const { id: part, app: id } = fields;
      if (typeof part !== 'string' || typeof id !== 'string') return row(textLine(fields), false, undefined);
      const existing = lookUp(session, id), subject = partWords(glue.account_shown_name(part));
      const group = waiting.filter(s => s.namespace === 'library' && !s.chatApp && s.proposer === id);
      const registration = id === item.proposer && !item.chatApp && group.length === 2 ? group.find(s => s.kind === 'app') : undefined;
      const offered = registration && appOf(objectOf(registration.payloadJson));
      // One choice is shown only where the two suggestions name the same app beyond doubt.
      if (registration && offered?.id === id && existing !== 'failed' && (!existing || sameApp(existing, offered))) {
        paired.add(registration.id);
        return row(`Add this app and open ${subject} with ${by(offered)}`, true, offered, registration.id);
      }
      if (!existing || existing === 'failed' || !existing.name || !existing.link) return row(`The suggested app for ${subject} is unavailable.`, false, undefined);
      return row(`Open ${subject} with ${by(existing)}`, true, existing);
    }
    // Several records at once are shown by the app whose they are, not in one line here.
    // In `library` only the two kinds above say what a yes would do.
    return row(textLine(fields), item.kind !== SEVERAL && item.namespace !== 'library', undefined);
  });
  return rows.filter(row => !paired.has(row.id));
}

const SEVERAL = 'colophon.suggest';
/** A suggestion that holds one change, as that change. */
function alone(suggestion: Suggestion): Suggestion {
  if (suggestion.kind !== SEVERAL) return suggestion;
  const { children } = objectOf(suggestion.payloadJson);
  const only = Array.isArray(children) && children.length === 1 ? children[0] as { kind?: unknown; payload?: unknown; ifThere?: unknown } | null : null;
  if (!only || typeof only.kind !== 'string' || only.payload === undefined || only.ifThere !== undefined) return suggestion;
  return { ...suggestion, kind: only.kind, payloadJson: JSON.stringify(only.payload) };
}
function objectOf(json: string): Record<string, unknown> {
  const value: unknown = JSON.parse(json);
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function appOf({ id, name, publisher, link }: Record<string, unknown>): LibraryApp | undefined {
  return typeof id === 'string' && typeof name === 'string' && typeof publisher === 'string' && typeof link === 'string' && name && link ? { id, name, publisher, link } : undefined;
}
function lookUp(session: ColophonSession, id: string): LibraryApp | 'failed' | undefined {
  try {
    const value = recordNow<Omit<LibraryApp, 'id'>>(session, 'library', 'app', id);
    return value && { id, name: value.name, publisher: value.publisher, link: value.link };
  } catch { return 'failed'; }
}
const sameApp = (a: LibraryApp, b: LibraryApp): boolean => a.id === b.id && a.name === b.name && a.publisher === b.publisher && a.link === b.link;
const same = (a: LibrarySuggestion, b: LibrarySuggestion): boolean => a.id === b.id && a.namespace === b.namespace && a.from === b.from && a.kind === b.kind
  && a.line === b.line && a.canAccept === b.canAccept && a.registrationId === b.registrationId && a.basis === b.basis;
const by = (app: LibraryApp): string => `${glue.account_shown_name(app.name)} by ${glue.account_shown_name(app.publisher)}`;
/** The first text a record has under a common name, cut to one short line. */
function textLine(fields: Record<string, unknown>): string | undefined {
  for (const key of ['title', 'text', 'note', 'body', 'name', 'quote']) {
    const value = fields[key], text = typeof value === 'string' ? [...shownText(value.slice(0, 2000)).text] : [];
    if (text.length > 0) return text.length > 140 ? `${text.slice(0, 139).join('')}…` : text.join('');
  }
  return undefined;
}
