/**
 * Every sentence `LibraryFlow` has for its screens, the same as Swift's `LibraryFlowWords` where a browser does the same
 * thing. A name in a sentence is always in quotation marks: it is what the other side calls itself.
 */
import type { JoinRequest } from './join-requests.js';
import type { AskedOperations, DeviceAsking, LetInProblem } from './let-in.js';
import { servicesLeftOut } from './let-in.js';
import type { LeftBehind } from './errors.js';
import type { ChangeEffects, ChangeParty, LibraryKey, LibraryWaitingChange } from './library-keys.js';
import type { CameSecond } from './records.js';
import type { AccessEnd, LibraryAppAccess } from './library-access.js';
import type { LibraryDevice } from './library-devices.js';
import type { LibraryFlowCause, LibraryFlowNotice } from './library-flow.js';
import type { LibrarySuggestion, SuggestionAnswer } from './library-suggestions.js';
import { dayWords } from './gate.js';
import type { LibrarySyncStatus } from './sync-status.js';
import type { LibraryProblem } from './library-problem.js';
import type { LibraryRenewal, RenewalRecord, ServiceTerms } from './types.js';
import { glue } from './wasm.js';
import type { PushState } from './web-push.js';

const lists = new Intl.ListFormat('en', { type: 'conjunction' });
/** @internal */
export const andList = (names: readonly string[]): string => lists.format(names);
/** @internal */
export const sentenceCase = (text: string): string => text.slice(0, 1).toUpperCase() + text.slice(1);

const PARTS: Record<string, string> = {
  'listening.podcasts': 'podcasts', 'reading.saved': 'saved articles', 'reading.books': 'books', notes: 'notes', connections: 'connections',
  library: 'app settings', 'library.purchases': 'purchases', 'library.names': 'names', 'library.tiers': 'access tiers', 'reading.projects': 'reading projects',
};
/** A part of the library as a person names it, mid-sentence. One this list doesn't know shows its own name by the core's rule for names, in quotes, so it never reads as another part. */
export const partWords = (namespace: string): string =>
  Object.hasOwn(PARTS, namespace) ? PARTS[namespace]! : `“${glue.account_shown_name(namespace)}”`;
/** @internal */
export const parts = (namespaces: readonly string[]): string => andList(namespaces.map(partWords));

const format = (ms: number, options: Intl.DateTimeFormatOptions): string => new Intl.DateTimeFormat(undefined, options).format(ms);
const sameDay = (a: number, b: number): boolean => new Date(a).toDateString() === new Date(b).toDateString();
const CLOCK: Intl.DateTimeFormatOptions = { hour: 'numeric', minute: '2-digit' }, DAY: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short' };
/** "at 09:14" today, "on 12 Dec, 09:14" on another day. @internal */
export const when = (ms: number, nowMs: number): string => sameDay(ms, nowMs) ? `at ${format(ms, CLOCK)}` : `on ${format(ms, { ...DAY, ...CLOCK })}`;
/** "09:14" today, "12 Dec, 09:14" on another day. @internal */
export const time = (ms: number, nowMs: number): string => sameDay(ms, nowMs) ? format(ms, CLOCK) : format(ms, { ...DAY, ...CLOCK });
/** "today", "12 Dec" or, in another year, "12 Dec 2027". @internal */
export const day = (ms: number, nowMs: number): string => {
  if (sameDay(ms, nowMs)) return 'today';
  const yesterday = new Date(nowMs);
  yesterday.setDate(yesterday.getDate() - 1);
  if (sameDay(ms, yesterday.getTime())) return 'yesterday';
  return new Date(ms).getFullYear() === new Date(nowMs).getFullYear() ? format(ms, DAY) : format(ms, { ...DAY, year: 'numeric' });
};

const service = (terms: ServiceTerms): string => `${terms.audience} — ${terms.purposes.length === 1 && terms.purposes[0] === '*' ? 'all purposes' : andList(terms.purposes)}`;
const suggests = (namespaces: readonly string[]): string => `It can suggest changes to ${parts(namespaces)}. Those changes need your approval.`;

function operationLines({ namespace, suggests, usual, extra }: AskedOperations): string[] {
  if (usual.length === 0 && extra.length === 0) {
    return [suggests ? `No operation limit for suggestions in ${namespace}. Each suggestion still needs approval.`
      : `No operation limit for changes to ${namespace}. This includes operations outside the usual permissions.`];
  }
  return [
    ...(usual.length === 0 ? [] : [`${suggests ? 'Suggested operations' : 'Direct changes'} for ${namespace} — ${andList(usual)}.`]),
    ...(extra.length === 0 ? [] : [`Outside the usual ${suggests ? 'suggestion' : 'write'} permissions for ${namespace} — ${andList(extra)}.`]),
  ];
}

/** The fixed words of Let a Device In. */
export const LetInWords = {
  title: 'Let a Device In',
  agentTitle: 'Give an App or Agent Access',
  scanLine: 'Point this camera at the code on the other device.',
  pasteLine: 'Copy the code or a picture of it on the other device, then paste it here.',
  paste: 'Paste Code',
  enterCode: 'Enter a Code',
  codePrompt: 'K7Q4-MP2X',
  codeLine: 'If the other device shows a short code, type it here.',
  codeButton: 'Continue',
  working: 'Letting it in…',
  allow: 'Allow',
  refuse: 'Don’t Allow',
  matches: 'They Match',
  differs: 'They Don’t Match',
  endTitle: 'Access',
  endDay: 'For a day',
  endMonth: 'For 30 days',
  endNever: 'Until you remove it',
  endAsked: 'Until the time it asked for',
  /** Over the devices and apps waiting at the library's home. */
  waitingTitle: 'Asking to join',
  cannotAnswer: 'Only a device that can change your library’s keys can let a device in. You can see who is asking here.',
  show: 'Show',
  onlyKeys: 'Only a device that can change your library’s keys, or one with its passkey, can let another device in.',
} as const;

/** The fixed words of Keys. */
export const KeysWords = {
  title: 'Keys', waitingChanges: 'Waiting Changes', remove: 'Remove', addPasskey: 'Add Passkey', finishAdding: 'Finish Adding', usePasskey: 'Use a Passkey',
  /** Beside `usePasskey`, while `flow.passkeys.usable` has one. */
  usePasskeyLine: 'Change your library from here with a passkey that is already one of its keys.',
  waitingFooter: 'A new key waits your library’s waiting period before it takes effect, so a lost or stolen key can’t add keys unseen.',
} as const;
/** The fixed words of what a device, app or agent may do. */
export const AccessWords = {
  title: 'Access', button: 'Edit Access', giveAgain: 'Give Access Again', remove: 'Remove', none: 'No other apps or agents can use your library.',
  reads: 'Reads', suggests: 'Suggests changes', changes: 'Changes',
  endTitle: 'Ends', endNever: 'Until you remove it', endMonth: 'In 30 days', endYear: 'In a year', save: 'Save',
  footer: 'You can give more here. To give less, remove it and let it in again with less.',
} as const;
/** The buttons under `LibraryFlowWords.leavingBehind`: `continueLeavingBehind` and `keepEveryone`. */
export const LeavingBehindWords = { goAhead: 'Change Anyway', cancel: 'Not Now' } as const;
/** The fixed words of what apps and agents suggested. */
export const SuggestionsWords = {
  title: 'Waiting for you', accept: 'Accept', decline: 'Don’t Accept',
  footer: 'Apps and agents that can only suggest changes leave them here. Nothing changes until you accept.',
  incomplete: 'This device couldn’t check every suggestion. If trying again doesn’t help, reopen the library.',
  localCopy: 'This device may be missing changes from other devices.',
  /** A row that can't be accepted. */
  cannotAccept: 'You can decline this suggestion. It can’t be accepted here.',
  unknownSuggester: 'an app or agent you let in',
  /** A chat app that asked through a device or agent. Its name is only what it says. */
  chatApp: (name: string, through: string): string => `a chat app that calls itself “${name}”, through ${through}`,
} as const;
/** The fixed words of notifications of changes that wait. */
export const PushWords = { title: 'Notifications', turnOn: 'Turn On Notifications', turnOff: 'Turn Off Notifications' } as const;
const SUGGESTED: Record<string, string> = {
  capture: 'A saved item', default: 'Which app opens this kind of item', app: 'An app to open items with', 'colophon.suggest': 'Several changes at once',
};
const NOT_TOLD = 'Your home couldn’t be told, so its request may still show as waiting. When your home can be reached, choose Don’t Allow for it.';
const UNNAMED = 'a device, app or agent without a name', UNNAMED_KEY = 'a key without a name';

export class LibraryFlowWords {
  /** "this browser". */
  readonly thisDevice: string;
  constructor(readonly appName: string, device: string) { this.thisDevice = `this ${device}`; }

  /** The Library row: where the library is kept, or what stops it syncing. */
  rowStatus(status: LibrarySyncStatus, homeName: string | undefined): string {
    switch (status.kind) {
      case 'notYet': return 'Not synced yet';
      case 'synced': case 'deviceOnly': return homeName === undefined ? `On ${this.thisDevice} only` : `Kept at ${homeName}`;
      case 'refused': if (status.refusal === 'homeFull') return 'Home full'; if (status.refusal === 'accessEnded') return 'Read-only at your home'; return 'Not syncing';
      default: return 'Not syncing';
    }
  }
  /** One line under the Library page's header, and over the content when something is wrong (not for `synced` or `notYet`): when it last synced and what to do. */
  syncLine(status: LibrarySyncStatus, nowMs: number = Date.now()): string | undefined {
    if (status.kind === 'deviceOnly') return undefined;
    const here = this.thisDevice, app = this.appName;
    if (status.kind === 'notYet') return `Not synced yet since you opened ${app}. Changes stay on ${here} until it has.`;
    const last = status.lastMs;
    if (status.kind === 'synced') return nowMs - status.lastMs < 60_000 ? 'Synced just now' : `Synced ${when(status.lastMs, nowMs)}`;
    const line = (): string => {
      switch (status.kind) {
        case 'offline': return `Changes stay on ${here} until your home answers; ${app} tries again by itself.`;
        case 'homeUnavailable': return `Your home isn’t working right now. Changes stay on ${here}; ${app} tries again by itself.`;
        case 'unfinished': return `The last sync didn’t finish, so changes may still be only on ${here}; ${app} tries again by itself.`;
        case 'notAccepted': return `Your home stopped accepting changes from ${here}. They stay here. Open Settings > Library to check your keys and homes.`;
        case 'updateNeeded': return `This version of ${app} can’t read your library’s latest changes. Yours stay on ${here} until you update ${app}.`;
        case 'refused': switch (status.refusal) {
          case 'homeFull': return `Your home is full, so new changes stay on ${here} only. Remove some items or add a bigger home.`;
          case 'notPaidFor': return `Your library’s home isn’t paid for changes from ${app}, so they stay on ${here}. Add access in ${app} > Settings > Library.`;
          case 'accessEnded': return `Your home’s access ended, so your library can be read there but not changed. Renew it to sync again; changes stay on ${here} until then.`;
          case 'other': return `Your home didn’t accept ${here}’s latest changes. They stay on ${here}.`;
        }
      }
    };
    return `${last === undefined ? '' : `Not synced since ${time(last, nowMs)}. `}${line()}`;
  }

  /** The screen in place of the library while it can't be opened (`libraryProblem`, `problemFor`). */
  cannotOpen(problem: LibraryProblem, nowMs: number = Date.now()): { title: string; lines: string[] } {
    const here = this.thisDevice, app = this.appName;
    switch (problem.kind) {
      case 'unreachable': return { title: 'Can’t reach your library yet', lines: [`Check that ${here} is online. ${app} tries again by itself, and nothing here is lost.`] };
      case 'homeBusy': return { title: 'Your library’s home is busy',
        lines: [`${app} tries again by itself${problem.retryAtMs === undefined ? '' : ` ${when(problem.retryAtMs, nowMs)}`}, and nothing here is lost.`] };
      case 'updateRequired': return { title: `Update ${app} to open your library`,
        lines: ['Your library was changed by a newer version of a LUFF app. Nothing is lost and nothing was changed.', `Reload ${app} to update it.`] };
      case 'keysUnavailable': return { title: `${app} can’t use ${here}’s keys right now`,
        lines: ['Unlock your device, allow this site to keep data or leave private browsing, then try again. Nothing here was changed.'] };
      case 'deviceFull': return { title: `${sentenceCase(here)} is full`,
        lines: [`${app} needs a little space to open your library. Free up space, then try again. Nothing in your library is lost.`] };
      case 'homeGone': return { title: 'Your library’s home no longer has it',
        lines: [`Your devices can’t sync through it any more. Leave this library to use another one here. What ${here} keeps of it is deleted then.`] };
      case 'testLibraryEnded': return { title: `This test library ended on ${dayWords(problem.endedMs)}`,
        lines: [`It no longer syncs, and nothing more can be added to it. Leave it to use another library here. What ${here} keeps of it is deleted then.`] };
      case 'other': return { title: `${app} couldn’t open your library`, lines: [`Nothing here was changed. Try again, or leave this library to start over. What ${here} keeps of it is deleted then.`] };
    }
  }

  /** Under `PushWords.title`: how notifications stand here (`session.state.push`), and what helps. `button` is absent where none does. */
  push(state: PushState): { line: string; button?: string } {
    const here = this.thisDevice, app = this.appName;
    switch (state.kind) {
      case 'unknown': return { line: '' };
      case 'unsupported': return { line: state.homeScreen ? `To get notifications here, add ${app} to your Home Screen and open it from there.` : `${sentenceCase(here)} can’t get notifications from ${app}.` };
      case 'blocked': return { line: `${sentenceCase(here)} doesn’t allow notifications from ${app}. Allow them for this site in its settings, then reload ${app}.` };
      case 'noHome': return { line: `Your library’s home can’t send notifications to ${here}. ${app} shows a change that waits when you open it.` };
      case 'noService': return { line: `Your library’s home can’t use the push service of ${here}. ${app} shows a change that waits when you open it.` };
      case 'off': return { line: `${app} can tell you when a change to your library is waiting, also while it’s closed.`, button: PushWords.turnOn };
      case 'waiting': return { line: `Notifications start once your library’s home answers. ${app} tries again by itself.`, button: PushWords.turnOff };
      case 'on': return { line: `${app} tells you when a change to your library is waiting, also while it’s closed.`, button: PushWords.turnOff };
    }
  }

  cause(cause: LibraryFlowCause): string {
    switch (cause) {
      case 'libraryDidNotOpen': return `The library on ${this.thisDevice} didn’t open. Your items are still there.`;
      case 'changedMeanwhile': return 'The library changed while this ran. Try again.';
      case 'homeUnreachable': return 'Your home couldn’t be reached. Check the connection and try again.';
    }
  }

  notice(notice: LibraryFlowNotice, nowMs: number = Date.now()): string {
    switch (notice.kind) {
      case 'couldNotFinish': return notice.cause ? this.cause(notice.cause) : 'That didn’t finish. Nothing changed.';
      case 'passkeyCancelled': return 'No passkey was used. Nothing changed.';
      case 'cannotLetIn': return LetInWords.onlyKeys;
      case 'waitsForKeyChange':
        return `A change to your library’s keys is waiting until ${time(notice.dueMs, nowMs)}, and devices can be let in once it has taken effect. Nothing changed. Try again after that.`;
      case 'homeNeedsUpdate': return `This home needs an update first. “${notice.home}” runs an older version that can’t keep this. Nothing changed. Try again once it is updated.`;
      case 'notSyncing': return `Not syncing. Changes stay on ${this.thisDevice} until your home answers.`;
      case 'cannotChangeKeys': return 'Keys are changed on a device that can change your library’s keys, such as the one that made it.';
      case 'ownerAddsPasskeys': return 'Passkeys are added from a device that can change your library’s keys, such as the one that made it.';
      case 'needsHomeFirst': return 'Your library needs a home before you can add a passkey.';
      case 'passkeyInUse': return `${sentenceCase(this.thisDevice)} can change your library’s keys now. It asks for your passkey each time.`;
      case 'passkeyNotMade': return `Couldn’t make a passkey in ${this.thisDevice}. Nothing changed. Try again on your phone.`;
      case 'keyWaiting':
        if (notice.dueMs === undefined) return `“${notice.name}” becomes a key once your home has checked the change. ${KeysWords.title} shows it as waiting until then.`;
        return notice.dueMs <= nowMs ? `“${notice.name}” can become a key now. Open ${KeysWords.title} and choose ${KeysWords.finishAdding}.`
          : `“${notice.name}” becomes a key ${when(notice.dueMs, nowMs)}. Until then it waits, so a lost or stolen key can’t add keys unseen. Come back to ${KeysWords.title} then to finish.`;
      case 'keyChangeUnread': return `“${notice.name}” isn’t a key yet. Read the change that adds it in ${KeysWords.waitingChanges} and finish it there, then choose ${KeysWords.finishAdding}.`;
      case 'lastKey': return 'This is the last key that can change your library’s keys, so it can’t be removed. Add another key first.';
      case 'deviceKeyStays': return `The device was removed, but ${notice.wasChosen ? 'the' : 'its'} key ${this.quotedKey(notice.key)}${notice.wasChosen ? ', which you chose to remove too,' : ''} is still a key of your library. Remove it in ${KeysWords.title}, so it can’t change your library’s keys.`;
      case 'deviceMayHoldKey': return `${notice.isApp ? 'Its access' : 'The device'} was removed, but it may still hold a key of your library: a key ${notice.name === undefined ? 'without a name' : `called “${notice.name}”`} stays. Check ${KeysWords.title}, and remove that key if it was ${notice.isApp ? 'its own' : 'that device’s'}.`;
      case 'changeNeedsProposal':
        return `Your library’s own rules make this change wait, so it has to be proposed. On the computer that made your library, run colophon keys remove or colophon revoke with its name. It could take effect ${when(nowMs + notice.delayMs, nowMs)}.`;
      case 'accessWaiting':
        return notice.dueMs === undefined || notice.dueMs <= nowMs ? `More access for “${notice.name}” is proposed and takes effect after your library’s waiting period. ${KeysWords.waitingChanges} shows it until then.`
          : `More access for “${notice.name}” is proposed. It can take effect ${when(notice.dueMs, nowMs)}: finish it in ${KeysWords.waitingChanges} then.`;
      case 'accessHasLimits': return `“${notice.name}” may use part of your library only within limits, which ${this.thisDevice} can’t keep while giving it more. Nothing changed. Remove it and let it in again with what it needs.`;
      case 'notForAgents': return `“${notice.name}” can’t be given that for ${partWords(notice.part)} here. Nothing changed.`;
      case 'accessLimited': return `Your library’s own rules end access for “${notice.name}” ${day(notice.untilMs, nowMs)} at the latest. Nothing changed. Choose an earlier end.`;
      case 'keyRemovalWaiting':
        return notice.dueMs <= nowMs ? `Removing ${this.quotedKey(notice.key)} waits your library’s waiting period. It shows as being removed in Keys until then.`
          : `${this.quotedKey(notice.key)} stops being a key ${when(notice.dueMs, nowMs)}. The removal waits, so a stolen key can’t remove your others unseen.`;
      case 'keyRemovedWithMore': return `${this.quotedKey(notice.key)} is being removed with other changes. Read them all in ${KeysWords.waitingChanges}, then finish them there.`;
      case 'changeWaiting':
        return notice.dueMs === undefined || notice.dueMs <= nowMs ? 'This change takes effect after your library’s waiting period.'
          : `This change can take effect ${when(notice.dueMs, nowMs)}, after your library’s waiting period.`;
      case 'changesLost': {
        const { title, lines } = this.changesLost(notice.second, id => notice.names[id] ?? 'A device');
        return `${title}. ${lines.join(' ')}`;
      }
      case 'changeStaysWaiting':
        return 'The change stays waiting. Finishing it now would take back what someone wrote while it waited, or put out someone let in since. To keep that, stop the change and make it again.';
      case 'changeReadsDifferently': return 'Your library changed since you read this, so nothing was done. Read the change again, then finish it.';
      case 'waitingChanged': return 'What waits changed since you read it, so nothing was stopped. Read all of it again, then stop it.';
      case 'changeNoLongerWaits': return 'That change isn’t waiting any more: it took effect, or someone stopped it.';
      case 'changeNotFinishedHere':
        return `${sentenceCase(this.thisDevice)} can’t finish this change, so it stays waiting. Finish it on another device that can change your library’s keys.`;
      case 'suggestionUnconfirmed': return 'Your choice was saved here. The library’s decision couldn’t be confirmed.';
      case 'suggestionChanged': return notice.accepted ? 'A suggestion you declined now shows as accepted.' : 'A suggestion you accepted now shows as declined.';
      case 'appChoiceSplit':
        return notice.detailsAccepted ? 'The app’s details were accepted. The proposed change of default app was declined.'
          : 'The proposed change of default app was accepted. The app’s details were declined.';
      case 'checkNotCompared': return `Not let in yet. First check that “${notice.name}” shows the same as ${this.thisDevice}.`;
      case 'checkTooLate': return `“${notice.name}” wasn’t let in: more than 10 minutes passed. Choose ${LetInWords.title} and start again.`;
      case 'checkDiffered':
        return `“${notice.name}” wasn’t let in: the two devices didn’t show the same. Don’t let it in if it asks again this way. Scan the code on the other device with this camera instead. If it showed nothing to compare, `
          + (notice.asking === 'agent' ? 'update the colophon command there and ask again.' : 'update it and ask again.')
          + (notice.homeNotTold ? ` ${NOT_TOLD}` : '');
      case 'declineNotTold': return `“${notice.name}” wasn’t let in. ${NOT_TOLD}`;
      case 'requestNoLongerWaits': return `“${notice.name}” isn’t waiting any more, so nothing was declined. Its request ended, or it was answered on another device. If it was let in there, your library lists it.`;
      case 'requestChanged': return `“${notice.name}” asked again since you read its request, so nothing was declined. Read the new request, then answer it.`;
      case 'noServiceAllowed': return `“${notice.name}” wasn’t let in. It asks only to sign for services, and none was allowed.`;
      case 'letInWithLess':
        return `“${notice.name}” was let in, but not with everything it asked for.${notice.sent ? '' : ` It gets its access once ${this.thisDevice} is online and syncs.`}`;
      case 'letInNotSent': return `Allowed. ${notice.name} gets its access once ${this.thisDevice} is online and syncs.`;
    }
  }

  /** Asked before a change that some devices couldn't follow the library after, or wouldn't show (`LibraryFlowState.leavingBehind`). */
  leavingBehind(who: readonly LeftBehind[], nowMs: number = Date.now()): { title: string; lines: string[] } {
    const quoted = (one: LeftBehind): string => `“${glue.account_shown_name(one.label)}”`;
    // Homes are named alone, for a change that only takes access away: no device holds such a change up.
    const homes = who.filter(w => w.home), names = homes.map(quoted).join(' and ');
    if (homes.length > 0) {
      const one = homes.length === 1;
      return { title: `Go ahead without ${names}?`, lines: [
        `${names} ${one ? 'has' : 'have'} an older version and won’t take this change, or any change after it, until ${one ? 'it is' : 'they are'} updated.`,
        `Until then ${one ? 'it' : 'they'} may still answer whoever this takes access from. You can also update the home first, then try again.`] };
    }
    const miss = who.filter(w => w.follows), stop = who.filter(w => !w.follows);
    const lines = (first: string, rows: readonly LeftBehind[]): string[] => rows.length === 0 ? [] : [first, ...rows.map(w =>
      `${quoted(w)}${w.app ? `, ${glue.account_shown_name(w.app)}${w.version ? ` ${w.version}` : ''}` : ''}${w.lastMs === null ? '' : `, last seen ${day(w.lastMs, nowMs)}`}`)];
    const title = stop.length === 0 ? miss.length === 1 ? `${quoted(miss[0]!)} won’t show these changes` : `${miss.length} devices or apps won’t show these changes`
      : stop.length === 1 ? `Leave ${quoted(stop[0]!)} behind?` : `Leave ${stop.length} devices or apps behind?`;
    return { title, lines: [...lines('After this change, these stop getting new changes to your library until they are updated:', stop),
      ...lines('These won’t show what this change adds until they are updated. Other changes still arrive:', miss),
      'Nothing they have is lost. You can also update them first, then try again.'] };
  }

  letInProblem(problem: LetInProblem, nowMs: number = Date.now()): string {
    switch (problem.kind) {
      case 'notARequest': return 'Couldn’t read that code as a request for your library. Try again, or copy it on the other device and paste it here.';
      case 'otherLibrary': return 'That code asks to join a different library.';
      case 'thisDevice': return 'That’s this device’s own code. Scan it from the other device.';
      case 'keyRequest': return 'That’s a request to become a key. Run colophon keys add with it on the computer that made your library.';
      case 'ended': return `That request ended ${when(problem.atMs, nowMs)}. On the other device, choose Ask Again for a new code.`;
      case 'comparingAnother': return 'Another request is being checked on this device. Finish that one first, or try again in 10 minutes.';
      case 'tooManyTries': return 'Too many requests were read here and not confirmed. Try again in an hour.';
      case 'notPlain': return 'That request holds characters that can’t be shown safely, so it can’t be let in. Give the other device a plain name, then ask again.';
      case 'unknownTerms': return `That request asks for something this version of ${this.appName} doesn’t know, so it can’t be let in here. Update ${this.appName}, then read the code again.`;
      case 'codeNotFound': return 'No device is showing that code now. Check it on the other device, or show a new one there: codes last 10 minutes.';
      case 'cannotReachHome': return 'Couldn’t reach your library’s home to look up that code. Check that you’re online, then try again.';
    }
  }
  /** While Enter a Code waits for the device that showed it (`state.awaitingCodeFrom`). */
  awaitingCode(name: string): string { return `Waiting for “${name}” to send its request…`; }

  /** A key's name in its row. */
  keyName(key: LibraryKey): string {
    switch (key.kind) {
      case 'thisDevice': return sentenceCase(this.thisDevice);
      case 'passkey': return 'Passkey';
      case 'securityKey': return 'Security key';
      case 'otherDevice': return key.name ?? 'your other device';
      case 'waiting': return key.name ?? 'a key without a name';
    }
  }
  private quotedKey(key: LibraryKey): string { return `“${this.keyName(key)}”`; }
  /** Under a key's name: what waits for it, and when it was made. */
  keyLine(key: LibraryKey, nowMs: number = Date.now()): string {
    const until = key.waitingUntilMs;
    if (key.kind === 'waiting') return until === undefined ? 'Waiting to become a key' : until <= nowMs ? 'Ready to finish adding' : `Waiting: becomes a key ${when(until, nowMs)}`;
    if (key.isUnfinished && !key.isBeingRemoved) return 'Ready to finish adding';
    const finish = key.isRemovedWithMore ? `being removed with other changes: finish them in ${KeysWords.waitingChanges}` : 'being removed: remove it again to finish';
    return sentenceCase([
      ...(!key.isBeingRemoved ? [] : [until === undefined ? 'being removed' : until <= nowMs ? finish : `being removed: gone ${when(until, nowMs)}`]),
      ...(key.madeMs === undefined ? [] : [`made ${day(key.madeMs, nowMs)}`]),
      ...(!key.removedHolder ? [] : [key.removedHolder.isCertain ? 'its device was removed' : key.removedHolder.mayBeBack ? 'may be a removed device’s, or another’s that is in your library' : 'may be a removed device’s']),
    ].join(' · '));
  }
  /** Over the Library page, for each of `keys.ofRemovedDevices`: a removed device's key is still a key. */
  removedDeviceKey(key: LibraryKey): string {
    const { name, isCertain, mayBeBack } = key.removedHolder ?? { isCertain: false, mayBeBack: false }, who = name === undefined ? 'A device without a name' : `“${name}”`;
    if (key.isBeingRemoved) return `${who} was removed. ${isCertain ? 'Its key' : `The key ${this.quotedKey(key)}, which may be its own,`} is being removed too: ${KeysWords.title} shows until when.`;
    if (mayBeBack) return `${who} was removed. A key called ${this.quotedKey(key)} may be its own, or that of a device that is in your library. Open ${KeysWords.title} on your other devices: if one shows it as its own key, keep it. If none does, ${key.isLastOwner ? 'add another key first, then remove it' : 'remove it'}.`;
    const what = isCertain ? 'but its key can still change your library.' : `but it may still hold a key of your library: a key called ${this.quotedKey(key)} stays.`;
    return `${who} was removed, ${what} ${key.isLastOwner ? 'Add another key first, then remove' : isCertain ? `Open ${KeysWords.title} and remove` : `Check ${KeysWords.title}, and if it was that device’s, remove`} ${this.quotedKey(key)}.`;
  }

  /** Asked before `keys.remove`. */
  removeKey(key: LibraryKey): { title: string; message: string } { return { title: `Remove ${this.quotedKey(key)}?`, message: 'It will no longer open your library.' }; }

  /** Under a device's name: when it was let in, whether it is a key, what it signs for and when its access ends. */
  deviceLine(device: LibraryDevice, nowMs: number = Date.now()): string {
    const { endsMs, services } = device;
    return sentenceCase([
      ...(device.isThisDevice ? [this.thisDevice] : []), ...(device.addedMs === undefined ? [] : [`added ${day(device.addedMs, nowMs)}`]),
      ...(device.keyId === undefined ? [] : ['a key of your library']), ...(device.mayHoldKey ? ['may hold a key of your library'] : []),
      ...(services ? services.map(s => `signs for ${service(s)}`) : [`may sign for services ${this.thisDevice} can’t list`]),
      ...(endsMs === undefined ? [] : [endsMs > nowMs ? `works until ${day(endsMs, nowMs)}` : `stopped ${day(endsMs, nowMs)}`]),
    ].join(' · '));
  }
  /**
   * Asked before `devices.remove`. `alsoKey`: a choice to show beside the question, off until the person turns it on, for
   * `remove(row, { alsoKey: true })`. Absent when there is nothing to choose.
   */
  removeDevice(device: LibraryDevice): { title: string; message: string; alsoKey?: string } {
    const key = (device.keyId === undefined ? '' : device.keyIsLast ? ' It is also the last key that can change your library: its key stays. Add another key first, then remove it.'
      : ' It is also a key of your library: its key is removed too, so it can’t change your library’s keys.')
      + (!device.mayHoldKey ? '' : device.offeredKey ? ` It may also hold the key ${this.quotedKey(device.offeredKey)} of your library, which stays unless you choose to remove it too.`
        : ` It may also hold a key of your library, which stays: check ${KeysWords.title} afterwards.`);
    return { title: `Remove “${device.name ?? 'a device without a name'}”?`,
      message: `Once removal syncs, it can’t receive updates or change your library.${key} Files it already downloaded stay on it.`,
      ...(device.offeredKey ? { alsoKey: `Also remove the key ${this.quotedKey(device.offeredKey)}` } : {}) };
  }

  /** All that an app or agent may do, a line each. */
  accessLines(access: LibraryAppAccess, nowMs: number = Date.now()): string[] {
    const { endsMs } = access;
    const lines = [
      ...(access.reads.length > 0 ? [`Reads ${parts(access.reads)}`] : []), ...(access.changes.length > 0 ? [`Changes ${parts(access.changes)}`] : []),
      ...(access.suggests.length > 0 ? [suggests(access.suggests)] : []),
      ...(access.services ? access.services.map(s => `Signs for ${service(s)}`) : [`May sign for services ${this.thisDevice} can’t list`]),
    ];
    if (lines.length === 0) lines.push('Nothing in your library');
    return [...lines, ...(endsMs === undefined ? [] : [`Access ${endsMs > nowMs ? 'ends' : 'ended'} ${day(endsMs, nowMs)}`])];
  }
  /** Shown before access is given again or for longer: everything that `ends` goes for, a line each. */
  grant(review: LibraryRenewal, ends: AccessEnd, nowMs: number = Date.now()): { title: string; lines: string[] } {
    const part = ({ namespace, access, kinds }: RenewalRecord): string => {
      const what = access === 'Read' ? `Reads ${partWords(namespace)}` : access === 'Write' ? `Changes ${partWords(namespace)}` : `Suggests changes to ${partWords(namespace)}`;
      return kinds ? `${what}, only ${andList(kinds.map(kind => glue.account_shown_name(kind)))}` : what;
    };
    return { title: `What “${glue.account_shown_name(review.name) ?? 'a device, app or agent without a name'}” can use`, lines: [
      ...review.records.map(part), ...review.services.map(s => `Signs for ${service({ audience: s.audience, purposes: [...s.purposes ?? ['*']] })}`),
      ...(review.records.length + review.services.length === 0 ? ['Nothing in your library'] : []),
      ...(review.remaining === null ? [] : [`Can still make ${review.remaining} ${review.remaining === 1 ? 'change' : 'changes'}`]),
      ends === null ? AccessWords.endNever : `Until ${format(ends, { ...DAY, month: 'long', year: 'numeric' })}`,
    ] };
  }
  /** Asked before `access.remove`. */
  removeAccess(access: LibraryAppAccess): { title: string; message: string } {
    return { title: `Remove access for “${access.name ?? 'an app or agent without a name'}”?`, message: `Once removal syncs, it can’t get new records or change your library.${access.mayHoldKey ? ` It may also hold a key of your library, which stays: check ${KeysWords.title} afterwards.` : ''} It keeps what it already read.` };
  }

  /** A waiting change, whole: everything it does, whose it is, and when it can take effect. */
  waitingChange(change: LibraryWaitingChange, nowMs: number = Date.now()): { title: string; lines: string[] } {
    const { does, madeBy, dueMs } = change;
    return {
      title: does.addsKeys.length > 0 ? 'A key is being added to your library' : does.removesKeys.length > 0 ? 'A key is being removed from your library' : 'A change to your library is waiting',
      lines: [
        ...this.effects(does), madeBy.isThisDevice ? `You made this change on ${this.thisDevice}.` : `Made by ${this.party(madeBy, UNNAMED_KEY)}.`,
        !change.isRecorded ? `Your library’s home hasn’t recorded it yet, and its wait counts from then. It can take effect ${when(dueMs, nowMs)} at the earliest.`
          : dueMs <= nowMs ? 'Its wait is over.' : `It can take effect ${when(dueMs, nowMs)}.`,
        ...(change.finish === 'elsewhere' ? ['Finish it on another device that can change your library’s keys.'] : []),
      ],
    };
  }
  /** All the change does again, asked before `keys.finish`. */
  finishChange(change: LibraryWaitingChange): { title: string; lines: string[]; button: string } {
    return { title: 'Finish this change?', button: 'Finish This Change',
      lines: [...this.effects(change.does), 'If finishing it would take back what someone wrote while it waited, it stays waiting instead.'] };
  }
  /** Asked before `keys.stop`. */
  readonly stopChange = {
    title: 'Stop this change?', button: 'Stop This Change',
    message: 'It won’t take effect, and neither will any other change that is waiting. If you didn’t make it, check your keys and devices afterwards.',
  } as const;
  /** Everything a waiting change does, a sentence each. What can't be told from here is said, never left out. */
  private effects(does: ChangeEffects): string[] {
    const names = (parties: readonly ChangeParty[], unnamed: string): string => andList(parties.map(p => this.party(p, unnamed)));
    return [
      ...(does.isRecovery ? ['Is a recovery, which can replace the keys that change your library.'] : []),
      ...does.addsKeys.flatMap(added => {
        const key = this.party(added.key, UNNAMED_KEY);
        return added.changesRules ? [`Adds ${key} as a key that can change your library’s keys and rules.`]
          : [`Adds ${key} as a key.`, `${sentenceCase(key)} can only let others in${added.hasLimits ? ', within limits' : ''}.`];
      }),
      ...(does.removesKeys.length > 0 ? [`Removes ${names(does.removesKeys, UNNAMED_KEY)} as a key.`] : []),
      ...(does.letsIn.length > 0 ? [`Lets in ${names(does.letsIn, UNNAMED)}.`] : []),
      ...(does.putsOut.length > 0 ? [`Ends access for ${names(does.putsOut, UNNAMED)}.`]
        : does.takesWriting ? ['Someone can change less of your library than now. Who can’t be shown here.'] : []),
      ...(does.givesMore.length > 0 ? [`Gives more access to ${names(does.givesMore, UNNAMED)}.`] : []),
      ...(does.changesHomes ? ['Changes the homes that keep your library.'] : []),
      ...(does.newHomes.length > 0 ? [`Adds a home at ${andList(does.newHomes)}.`] : []),
      ...does.rules.map(rule => `Changes a rule: ${rule}.`),
      ...(does.mayDoMore ? ['It may change other rules of your library too, such as who may read or change each part and how long changes wait. That can’t be shown here.'] : []),
    ];
  }
  /** A suggestion's row: who it is from, everything it would change, and why it can't be accepted here. */
  suggestion(row: LibrarySuggestion): { title: string; from: string; note?: string } {
    return { title: row.line ?? (Object.hasOwn(SUGGESTED, row.kind) ? SUGGESTED[row.kind]! : 'A change'), from: `From ${row.from}, in ${partWords(row.namespace)}`,
      ...(row.canAccept ? {} : { note: SuggestionsWords.cannotAccept }) };
  }
  /** What became of one of several answers, or undefined when there is nothing to say: it is settled. */
  suggestionAnswer(answer: SuggestionAnswer, nowMs: number = Date.now()): string | undefined {
    switch (answer.kind) {
      case 'settled': return undefined;
      case 'differs': return this.notice({ kind: 'suggestionChanged', accepted: answer.accepted }, nowMs);
      case 'split': return this.notice({ kind: 'appChoiceSplit', detailsAccepted: answer.detailsAccepted }, nowMs);
      case 'unconfirmed': return this.notice({ kind: 'suggestionUnconfirmed' }, nowMs);
      case 'notAnswered': return this.notice(answer.notice ?? { kind: 'couldNotFinish', cause: 'changedMeanwhile' }, nowMs);
    }
  }
  private party(party: ChangeParty, unnamed: string): string {
    if (party.isThisDevice) return this.thisDevice;
    if (party.name === undefined) return unnamed;
    return `“${party.name}”${party.madeMs === undefined ? '' : ` (made ${format(party.madeMs, { ...DAY, year: 'numeric' })})`}`;
  }

  /** A row of the home's list: who asks, what for, when it asked and when the request ends. */
  joinRequest(request: JoinRequest, nowMs: number = Date.now()): { title: string; lines: string[] } {
    const { reads, changes, services, asksForMore } = request;
    const lines = [
      ...(reads.length > 0 ? [`Asks to read ${parts(reads)}.`] : []), ...(changes.length > 0 ? [`Asks to change ${parts(changes)}.`] : []),
      ...(request.suggests.length > 0 ? [suggests(request.suggests)] : []), ...services.map(s => `Asks to sign for ${service(s)}.`),
      ...(asksForMore ? ['Asks for more than can be given here.'] : []),
    ];
    if (lines.length === 0) lines.push('It asks for nothing in your library.');
    return { title: `“${request.name}”`, lines: [...lines, `Asked ${when(request.askedMs, nowMs)}. The request ends ${when(request.endsMs, nowMs)}.`] };
  }
  /** The line on the library's page while someone waits. */
  joinRequestsNotice(requests: readonly JoinRequest[]): string {
    if (requests.length === 1) return `“${requests[0]!.name}” is asking to join your library.`;
    return `${requests.length} ${requests.some(r => r.kind === 'app') ? 'devices and apps' : 'devices'} are asking to join your library.`;
  }

  /** The review of a request: all that Allow gives, and what it leaves out. The check comes before anything the request says of itself. */
  letIn(asking: DeviceAsking, nowMs: number = Date.now()): { title: string; lines: string[] } {
    const { name, kind, reads, changes } = asking;
    const lines: string[] = [];
    if (asking.comparesCheck && asking.check !== undefined) {
      lines.push(`The device that is asking must show ${asking.check}. Look at it there, and let it in only if it shows the same.`);
      if (kind !== 'device') lines.push(`If it shows nothing to compare, update ${kind === 'agent' ? 'the colophon command where it runs' : 'it'}, then ask again.`);
    }
    lines.push(kind === 'device' ? `It calls itself “${name}”.` : kind === 'app' ? `An app that calls itself “${name}”.`
      : `An agent that calls itself “${name}”. It acts for you, wherever it runs.`);
    if (reads.length > 0) lines.push(`It will read ${parts(reads)}.`);
    if (changes.length > 0) lines.push(`It will change ${parts(changes)}.`);
    if (asking.suggests.length > 0) lines.push(suggests(asking.suggests));
    lines.push(...asking.operations.flatMap(operationLines));
    lines.push(...asking.allowedServices.map(s => `It can sign for ${service(s)}.`));
    lines.push(...servicesLeftOut(asking).map(s => `It asks to sign for ${service(s)}. It won’t get that.`));
    if (asking.asksForMore) lines.push('It asks for more than can be given here, such as letting sessions it starts sign for it. It won’t get that.');
    if (reads.length + asking.services.length === 0 && !asking.asksForMore) lines.push('It asks for nothing in your library.');
    if (asking.endsMs !== undefined) lines.push(`Its access ends ${day(asking.endsMs, nowMs)}.`);
    if (asking.needsNewVersion) lines.push(`Make sure ${kind === 'agent' ? 'the colophon command where it runs' : 'the app that asks'} is up to date. An older version can’t open your library.`);
    return { title: 'Let this device in?', lines };
  }

  /**
   * Changes made here that did not happen (`notices.cameSecond`): which, who is in still, why, and what waits. `name`: what the person calls
   * a device or key. `answer`: the button for `answerCameSecond`, when there is a change to answer; `again`: the one for `writeAgain`, when
   * something is left to write again.
   */
  changesLost(second: CameSecond, name: (id: string) => string): { title: string; lines: string[]; answer?: string; again?: string } {
    const { changes, stillIn, held, waiting } = second, late = changes.filter(c => c.tooLate).length;
    const things = (n: bigint): string => n === 1n ? '1 thing' : `${n} things`;
    const lines = changes.map(c => c.text);
    if (stillIn.length > 0) {
      lines.push(`${andList(stillIn.map(id => `“${name(id)}”`))} ${stillIn.length === 1 ? 'is' : 'are'} still in your library.`);
      lines.push(`What you write in ${this.thisDevice} stays here until you remove them again or let them stay.${held === 0n ? '' : ` ${things(held)} ${held === 1n ? 'is' : 'are'} waiting.`}`);
    }
    if (changes.length > 0) lines.push(late === 0 ? 'Another of your devices changed the library first. Make your change again if you still want it.'
      : late === changes.length ? `Your library’s home takes a change only within five minutes, and ${this.thisDevice} couldn’t reach it in time. If this keeps happening, check that its date and time are right. Make your change again if you still want it.`
      : `Another of your devices changed the library first, or ${this.thisDevice} couldn’t reach your library’s home within five minutes. Make your changes again if you still want them.`);
    if (waiting > 0n) lines.push(`${things(waiting)} you wrote in ${this.thisDevice} after a change that didn’t happen can’t reach your other devices yet. Nothing is deleted.`);
    return { title: changes.length > 0 ? 'A change you made didn’t happen' : 'Some of what you wrote here is waiting', lines,
      ...(changes.length > 0 ? { answer: stillIn.length > 0 ? 'Let Them Stay' : 'I’ve Seen This' } : {}), ...(second.again > 0n ? { again: 'Write It Again' } : {}) };
  }

  /** Said once it is let in. One that asked for no records can't open the library, only sign for services. */
  letInDone(asking: DeviceAsking): string {
    return asking.reads.length === 0 ? `${asking.name} can now sign for the services you allowed.` : `${asking.name} can now open your library.`;
  }
}
