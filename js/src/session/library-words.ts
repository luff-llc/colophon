/**
 * Every sentence `LibraryFlow` has for its screens, the same as Swift's `LibraryFlowWords` where a browser does the same
 * thing. A name in a sentence is always in quotation marks: it is what the other side calls itself.
 */
import type { JoinRequest } from './join-requests.js';
import type { AskedOperations, DeviceAsking, LetInProblem } from './let-in.js';
import { servicesLeftOut } from './let-in.js';
import type { LibraryFlowCause, LibraryFlowNotice } from './library-flow.js';
import type { ServiceTerms } from './types.js';

const lists = new Intl.ListFormat('en', { type: 'conjunction' });
/** @internal */
export const andList = (names: readonly string[]): string => lists.format(names);
/** @internal */
export const sentenceCase = (text: string): string => text.slice(0, 1).toUpperCase() + text.slice(1);

const PARTS: Record<string, string> = {
  'listening.podcasts': 'podcasts', 'reading.saved': 'saved articles', 'reading.books': 'books', notes: 'notes', connections: 'connections',
  library: 'app settings', 'library.purchases': 'purchases', 'library.names': 'names', 'library.tiers': 'access tiers', 'reading.projects': 'reading projects',
};
/** A part of the library as a person names it, mid-sentence. One this list doesn't know shows its last word. */
export const partWords = (namespace: string): string =>
  Object.hasOwn(PARTS, namespace) ? PARTS[namespace]! : (namespace.split('.').filter(Boolean).at(-1) ?? namespace).replaceAll('_', ' ');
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

export class LibraryFlowWords {
  /** "this browser". */
  readonly thisDevice: string;
  constructor(readonly appName: string, device: string) { this.thisDevice = `this ${device}`; }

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
      case 'checkNotCompared': return `Not let in yet. First check that “${notice.name}” shows the same as ${this.thisDevice}.`;
      case 'checkTooLate': return `“${notice.name}” wasn’t let in: more than 10 minutes passed. Choose ${LetInWords.title} and start again.`;
      case 'checkDiffered':
        return `“${notice.name}” wasn’t let in: the two devices didn’t show the same. Don’t let it in if it asks again this way. Scan the code on the other device with this camera instead. If it showed nothing to compare, `
          + (notice.asking === 'agent' ? 'update the colophon command there and ask again.' : 'update it and ask again.');
      case 'noServiceAllowed': return `“${notice.name}” wasn’t let in. It asks only to sign for services, and none was allowed.`;
      case 'letInWithLess':
        return `“${notice.name}” was let in, but not with everything it asked for.${notice.sent ? '' : ` It gets its access once ${this.thisDevice} is online and syncs.`}`;
      case 'letInNotSent': return `Allowed. ${notice.name} gets its access once ${this.thisDevice} is online and syncs.`;
    }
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
    return { title: 'Let this device in?', lines };
  }

  /** Said once it is let in. One that asked for no records can't open the library, only sign for services. */
  letInDone(asking: DeviceAsking): string {
    return asking.reads.length === 0 ? `${asking.name} can now sign for the services you allowed.` : `${asking.name} can now open your library.`;
  }
}
