/**
 * The web's library screens for a browser that joins an existing library: the one copy every LUFF web app uses, with
 * no framework. The app gives its name, its parts of the library, two small builders in its own look (`card`,
 * `button`), an optional QR renderer and its content; this module asks for the library address, shows the signed
 * request with where to approve it, waits until it is let in, turned down or its request ends, and renders every gate
 * state with its buttons. The join itself is `ColophonSession.requestJoin` and `join`; the wait is `JoinWait`, with the
 * home's inbox of requests; the address is `parseAddress`.
 */
import { libraryAddress, parseAddress } from './address.js';
import { dayWords, gateContent, GateActionWords, momentWords, ownAccessEnd, performGateAction, TestLibraryWords, type GateAction } from './gate.js';
import { IndexedDBMedium, IndexedDBPrivateStore, WebCryptoDeviceSecrets, WebCryptoKeyStore } from './indexeddb.js';
import { HomeInboxError } from './home-inbox.js';
import { JoinWait, type JoinWaitState } from './join-wait.js';
import { base64url, WebCryptoKeyProvider } from './keys.js';
import { Library, type LibraryWriteOptions } from './library.js';
import { canLeave, libraryProblem, problemFor, triesAgain, type LibraryProblem } from './library-problem.js';
import { LetInWords, LibraryFlowWords, when } from './library-words.js';
import { findHostedLibrary, type LookupFailure, type PurchaseProof } from './locate.js';
import { LibraryOutbox, type OutboxItem, type OutboxTicket } from './outbox.js';
import { reasonWords, removedAtHome } from './reasons.js';
import { ColophonSession } from './session.js';
import { attachPageEvents, LibraryScheduler } from './scheduler.js';
import { MeetingPlace, ShortCode } from './short-code.js';
import { librarySyncStatus, type LibrarySyncStatus } from './sync-status.js';
import { FetchHomeTransport, type HomeTransport } from './transport.js';
import type { DomainCommand } from './types.js';
import { glue, init, isAccountFault } from './wasm.js';

export type WebButtonVariant = 'prominent' | 'tinted' | 'plain' | 'destructive';
export interface WebLibraryContent { root: HTMLElement; refresh(): void | Promise<void>; dispose(): void }
/** What the app's content can do with the library besides reading it (a Library section in its settings). */
export interface WebLibraryHandle {
  /** The library's address, as an app's Library page shows it. */
  readonly address: string;
  /**
   * The Library section for the app's settings: the address, this browser's access and a test library's end, the
   * devices and access the library has (read-only: a browser's key can't change them) and Leave Library. The same
   * element on every call, kept current by these screens; the app places it.
   */
  page(): HTMLElement;
  /**
   * Takes a change whenever it is made, offline or while the library is busy: it is kept in this browser at once, goes
   * into the library in order and is sent once. These screens say what waits and why; `library.outbox` follows one change.
   */
  write(command: DomainCommand, options?: LibraryWriteOptions): Promise<OutboxTicket>;
  /** The page's one library: its outbox, its scheduler, and `setPlaying` for a player. */
  readonly library: Library;
  /** This browser leaves the library: its key and what it keeps are deleted, and the first screen shows in every tab. The library lists this browser until a device removes it. */
  leave(): Promise<void>;
}

/** A button on a library screen: its words, its look, its test identifier and what it does. */
export interface WebLibraryAction { label: string; variant: WebButtonVariant; id: string; run(): void }
/** What kind of moment a screen is, for its mark: a renderer never infers it from the words. */
export type WebLibraryTone = 'welcome' | 'working' | 'waiting' | 'ended' | 'locked' | 'problem';
/** A full screen in place of the app's content: the address, the request, waiting, and every gate state. */
export interface WebLibraryScreen {
  /** The test identifier of the screen (`join.landing`, `join.waiting`, `library.denied`, …). */
  id: string;
  tone: WebLibraryTone;
  title: string;
  /** Sentences, in order; the first says what is happening. */
  lines: string[];
  /** Something is under way and the screen changes by itself. */
  busy: boolean;
  /** The first screen's form. `onSubmit` gets the text as typed; this module parses it and answers in `notice`. */
  address?: { label: string; hint: string; inputId: string; inputTestId: string; submit: string; submitId: string; onSubmit(text: string): void };
  /** The signed request, as text to copy and, when the app draws one, a code to scan. */
  request?: { text: string; label: string; testId: string; code?: Node };
  /** The code to type on a device that has the library, drawn large. Only with `WebLibraryOptions.meetingHome`. `spoken` spells it out. */
  shortCode?: { text: string; label: string; spoken: string };
  actions: WebLibraryAction[];
  /** A live line (`role="status"`) these screens update after drawing ("Checking…"). Place it once, as it is. */
  notice: HTMLElement;
  /** What went wrong in the engine's terms: for a support line, never the message. */
  detail?: string;
}
/** The quiet line over the open library: a phase's status, this browser's access end, a test library's end. */
export interface WebLibraryStatus { lines: string[]; actions: WebLibraryAction[] }
/** One device, app, agent or home in the library, as the Library section lists it. */
export interface WebLibraryMember { id: string; name: string; detail: string; isThisDevice: boolean }
/** The Library section in the app's settings. Read-only but for Leave: a browser's key can't change the library. */
export interface WebLibraryPage {
  title: string;
  address: { label: string; value: string; copy: WebLibraryAction };
  /** When the library last synced or what keeps it from that, then this browser's access end and a test library's end, when there are any. */
  lines: string[];
  members: { heading: string; note: string; rows: WebLibraryMember[] };
  /** Leave Library; while it asks to confirm, `confirm` is the question and these are Leave and Cancel. */
  actions: WebLibraryAction[];
  confirm?: string;
  notice: HTMLElement;
}
/**
 * Draws the library screens in the app's look. Each call returns a fresh element for the view; these screens put it
 * in place and replace it when the view changes. Typecase Web's `patterns/library.js` is the one LUFF renderer.
 */
export interface WebLibraryRenderer {
  screen(view: WebLibraryScreen): HTMLElement;
  status(view: WebLibraryStatus): HTMLElement;
  page(view: WebLibraryPage): HTMLElement;
}
export interface WebLibraryOptions {
  /** The app's name, as the person knows it ("Sepia"). */
  appName: string;
  /** The app's version, told to the library's home with its name. */
  appVersion?: string;
  /** Names this app's storage in the browser: `<prefix>.library` and the `<prefix>-<attempt>-<store>` databases. */
  storagePrefix: string;
  /** What the app asks to read and write, and how its parts are named in a sentence ("your books"). */
  records: { namespace: string; access: 'read' | 'write' }[];
  itemsWords: string;
  /** Where the built wasm is served. */
  wasm: URL;
  /** Draws every screen (Typecase Web's `libraryRenderer`). */
  renderer: WebLibraryRenderer;
  /**
   * A home whose meeting place takes short codes (`https://home.example.org`): the first screen then offers From Another
   * Device, and `renderer` must draw `WebLibraryScreen.shortCode`. The same address as in the apps that will type the code.
   */
  meetingHome?: string;
  /**
   * The app's service that keeps the libraries its purchases pay for (`https://home.example.org`), and the purchase the
   * person has here: the first screen then offers Find My Library. The library's own devices still let this browser in.
   */
  hosted?: { origin: string; purchase(): Promise<PurchaseProof | undefined> };
  /** Draws the request as a code another device scans; absent, the request is shown as text only. */
  requestCode?(text: string): Node;
  content(session: ColophonSession, library: WebLibraryHandle): WebLibraryContent;
}

/** Which library this browser asked to join. `id` names the attempt's own databases, so a discarded attempt shares
 *  nothing with the next. `asked` is when the request was made. */
interface Locator {
  id: string; account: string; home: string; asked?: number;
  /** A device of the library typed this browser's short code: what it calls itself, the meeting, and whether the request was sent there. */
  from?: string; meeting?: string; delivered?: true;
  /** The library's address came by a short code, through a home: nothing of the library opens before the person compared the check. */
  byCode?: true;
  /** The check the person said both devices show. */
  compared?: string;
  /** The home answered for this library before, so a 404 from it now means that it no longer has it. */
  reached?: true;
  /** The home says that this browser was removed, and hasn't taken its calls since. */
  removed?: boolean;
}
/** How long the first screen waits for the other tabs to close a library that was left. */
const TABS_CLOSE_WITHIN_MS = 2000;
/** How long the first screen waits before it tries again by itself, doubling up to the last. */
const FIRST_RETRY_MS = 30_000, LAST_RETRY_MS = 5 * 60_000;
const stores = ['records', 'private', 'keys', 'device'] as const;

/** Every sentence these screens show, for one app. */
export function webLibraryWords(appName: string, items: string) {
  return {
    landingTitle: 'Use Your Library',
    landingMessage: `Paste your library’s address. ${appName} asks your library for access to ${items} only.`,
    waysMessage: `${appName} asks your library for access to ${items} only. A device that has your library lets this browser in.`,
    byAddress: 'By Its Address',
    addressLabel: 'Library address',
    addressHint: 'On a device that has your library, open a LUFF app, go to Settings › Library and copy the address. It is a long code, a space and an https address.',
    addressInvalid: 'That isn’t a whole library address. Copy the full line from Settings › Library on a device that has your library.',
    ask: 'Ask for Access',
    findLibrary: 'Find My Library',
    findingLibrary: 'Looking for the library your purchase pays for…',
    lookup: (why: LookupFailure): string => ({
      notFound: 'No library was found for that purchase. Ask a device that has your library, or paste your library’s address.',
      unreachable: 'Couldn’t look for your library. Check that this device is online, then try again.',
      noPurchase: `${appName} found no purchase here that pays for a library. Ask a device that has your library, or paste your library’s address.`,
      codeUsed: 'That setup code has already been used. Ask for a new one where you got it.',
    })[why],
    anotherDevice: 'From Another Device',
    codeTitle: 'Type this code on your other device',
    shortCodeLabel: 'Code',
    codeSteps: `On a device that has your library, open ${appName} or another LUFF app, choose Let a Device In in Library, and type this code.`,
    codeEnds: (ms: number) => `The code ends at ${new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' }).format(ms)}.`,
    codeOffline: 'Not online. This browser keeps asking when it’s back.',
    codeEndedTitle: 'This code ended',
    codeEnded: 'It ended before a device typed it. Show a new one, or cancel.',
    newCode: 'Show a New Code',
    cancel: 'Cancel',
    codeFailed: 'Couldn’t show a code. Check that this device is online, then try again, or paste your library’s address.',
    checkTitle: 'Do both devices show this?',
    checkMatches: LetInWords.matches,
    checkDiffers: LetInWords.differs,
    compare: (check: string) => `Your other device should show ${check} before it lets this browser in. Choose ${LetInWords.matches} here when it does, and ${LetInWords.differs} when it shows anything else.`,
    letInCompare: 'A library answered and says it let this browser in. It opens here once you say that your other device shows the same.',
    letInDiffers: `If your other device shows anything else, or shows nothing like this, choose ${LetInWords.differs}.`,
    checkDiffered: 'The two devices didn’t show the same, so this browser stopped asking. Don’t let this browser in on the other device. To try again, scan this browser’s code with the other device’s camera.',
    answeredBy: (name: string) => `“${name}” answered this browser’s code.`,
    opening: 'Opening your library…',
    waitingTitle: 'Let this browser in',
    waitingSteps: [
      `On your iPhone, or another device that has your library, open ${appName} or another LUFF app and go to Settings › Library › Let a Device In. Scan this code there, or paste the request.`,
      'On a computer that has your library’s key, run colophon approve with the request.',
    ],
    waitingStepAtHome: `On your iPhone, or another device that has your library, open ${appName} or another LUFF app and go to Settings › Library › Let a Device In. If this browser isn’t listed there, scan this code, or paste the request.`,
    asked: (ms: number) => `Asked on ${momentWords(ms)}.`,
    ends: (ms: number) => `The request ends on ${dayWords(ms)}.`,
    noRefusal: 'Your library’s home can’t tell this browser if the request is turned down.',
    declinedTitle: (ms: number) => `Not let in on ${dayWords(ms)}`,
    declinedMessage: 'A device that has your library chose Don’t Allow. If that was a mistake, ask again and allow the new request there. Or start over with your library’s address.',
    endedTitle: 'Your other device didn’t let this browser in',
    endedMessage: (ms: number) => `The request ended on ${dayWords(ms)} before a device that has your library allowed it. Ask again with a new request, or start over.`,
    askAgain: 'Ask Again',
    checkIs: (check: string) => `This browser is ${check}. If your other device shows anything else, don’t allow it there.`,
    requestLabel: 'This browser’s request',
    codeLabel: 'This browser’s request, for a device that has your library to scan',
    copy: 'Copy Request',
    copied: 'Copied.',
    check: GateActionWords.checkAgain,
    checking: 'Checking…',
    notYet: `Not let in yet. ${appName} keeps checking while this page is open.`,
    notLetIn: 'Not let in.',
    offline: 'Check that this device is online.',
    keepsAsking: 'Not online. This browser keeps asking when it’s back.',
    homeNotWorking: 'Your library’s home isn’t working right now. This browser keeps asking.',
    checked: (ms: number, nowMs: number) => nowMs - ms < 60_000 ? 'Checked just now.' : `Checked ${when(ms, nowMs)}.`,
    cannotReach: `${appName} couldn’t check with your library’s home. This browser keeps asking.`,
    notAtAddress: 'Your library’s home didn’t answer for this address. Check that you copied the whole line, or start over with the address again.',
    accessUntil: (ms: bigint) => `This browser can use your library until ${dayWords(ms)}.`,
    refreshFailed: `${appName} couldn’t show ${items}. Try again in a moment.`,
    leaveThis: 'Leave This Library',
    reload: `Reload ${appName}`,
    otherLibraryTitle: 'This browser holds a different library',
    otherLibraryMessage: 'Start over to use the library at this address. What this browser held for the other library is deleted.',
    savingFailed: `${appName} couldn’t keep the request in this browser. Allow this site to keep data, then try again.`,
    copyFailed: 'This browser didn’t allow copying. Select the request and copy it.',
    tryAgain: GateActionWords.retry,
    startOver: GateActionWords.cancelPairing,
    startOverTitle: 'Start over?',
    startOverLoses: 'Starting over deletes what this browser keeps. A change that hasn’t reached your library is lost.',
    pageTitle: 'Library',
    copyAddress: 'Copy Address',
    membersHeading: 'Devices and access',
    membersNote: `This browser can see who uses your library, but its key can’t change that. To let a device in, change what it can open or remove it, use ${appName} or another LUFF app on a device that has your library’s key: Settings › Library.`,
    thisBrowser: 'This browser',
    memberKind: (kind: number): string => ({
      [glue.AccountMemberKind.Device]: 'Device', [glue.AccountMemberKind.App]: 'App',
      [glue.AccountMemberKind.Agent]: 'Agent', [glue.AccountMemberKind.Server]: 'Home',
    } as Record<number, string>)[kind] ?? 'Device',
    memberUntil: (ms: bigint) => `Access until ${dayWords(ms)}`,
    leave: 'Leave Library',
    leaveConfirm: 'Leave your library in this browser? This deletes its key and what it kept here, not your library. Once they are deleted, this browser can’t open your library again without a new approval. Leaving doesn’t end this browser’s access: to do that, remove it on another of your devices.',
    leaveYes: 'Leave',
    leaveNo: 'Cancel',
    leaving: 'Leaving…',
    changesWaiting: (count: number) => count === 1 ? 'One change waits in this browser.' : `${count} changes wait in this browser.`,
    changeNotMade: (kindCount: number) => kindCount === 1 ? 'One change wasn’t made.' : `${kindCount} changes weren’t made.`,
    seen: 'OK',
    leaveFailed: `${appName} couldn’t leave the library in this browser. Reload the page, then try again.`,
    closeOtherTabs: `Another tab still holds the key and what ${appName} kept here. Close ${appName}’s other tabs to delete them.`,
  };
}

/** The signed request as one pasteable line: unpadded base64url of its bytes, the form `colophon approve` and Let a
 *  Device In read. */
export function requestText(bytes: Uint8Array): string {
  return base64url(bytes);
}

/** The request's check, which the approving device shows too when the request didn't come from its camera: twelve
 *  characters in three groups. The person compares the two there before letting this browser in. */
export function requestCheck(bytes: Uint8Array): string {
  return glue.account_request_check(bytes);
}

/** What the waiting screen says, by what the library's home can tell this browser. `compares`: the person hasn't said yet that both devices show `check`. */
export function waitingLines(words: ReturnType<typeof webLibraryWords>, state: JoinWaitState & { kind: 'waiting' }, check: string, askedMs?: number, answeredBy?: string, compares = false): string[] {
  if (state.letIn && compares) return [check, words.letInCompare, words.letInDiffers];
  const ends = state.endsMs === undefined ? '' : words.ends(state.endsMs);
  const asked = askedMs === undefined ? '' : words.asked(askedMs);
  const [device = '', ...others] = words.waitingSteps;
  const line = (...sentences: string[]) => sentences.filter(Boolean).join(' ');
  return [
    answeredBy === undefined ? '' : words.answeredBy(answeredBy), state.inbox === 'kept' ? words.waitingStepAtHome : device, ...others,
    ...(state.inbox === 'none' ? [asked, line(words.noRefusal, ends)] : [line(asked, ends)]),
    compares ? words.compare(check) : words.checkIs(check),
  ].filter(Boolean);
}

/** The line under the code after a check: what kept it from an answer (never the error's own text), and when the home last answered. */
export function checkedLine(words: ReturnType<typeof webLibraryWords>, check: { error?: unknown; checkedMs?: number; asked?: boolean }, nowMs: number = Date.now()): string {
  const failure = (): string => {
    switch (problemFor(check.error).kind) {
      case 'unreachable': return words.keepsAsking;
      case 'homeBusy': return words.homeNotWorking;
      case 'homeGone': return words.notAtAddress;
      default: return words.cannotReach;
    }
  };
  return [check.error !== undefined ? failure() : check.asked ? words.notYet : '',
    check.checkedMs === undefined ? '' : words.checked(check.checkedMs, nowMs)].filter(Boolean).join(' ');
}

/** The mark a gate screen carries, by its identifier. */
function gateTone(id: string): WebLibraryTone {
  switch (id) {
    case 'library.opening': case 'library.creating': case 'library.downloading': return 'working';
    case 'library.waiting': return 'waiting';
    case 'library.denied': case 'library.testEnded': return 'ended';
    case 'library.locked': return 'locked';
    case 'library.none': return 'welcome';
    default: return 'problem';
  }
}

/** Mounts the library screens in `main`, then the app's content once the library is open. */
export async function mountWebLibrary(main: HTMLElement, options: WebLibraryOptions): Promise<void> {
  const { renderer } = options;
  const words = webLibraryWords(options.appName, options.itemsWords);
  const flowWords = new LibraryFlowWords(options.appName, 'browser');
  const locatorKey = `${options.storagePrefix}.library`;
  /** What the first screen says once after a reload. */
  const saidKey = `${options.storagePrefix}.said`;
  const discardedKey = `${options.storagePrefix}.discarded`;
  const database = (id: string, store: typeof stores[number]) => `${options.storagePrefix}-${id}-${store}`;
  const notice = document.createElement('p');
  notice.setAttribute('role', 'status');
  const action = (label: string, run: () => void, variant: WebButtonVariant, id: string): WebLibraryAction => ({ label, run, variant, id });

  const screen = (view: Omit<WebLibraryScreen, 'notice' | 'busy' | 'actions'> & Partial<Pick<WebLibraryScreen, 'busy' | 'actions'>>) => {
    notice.textContent = '';
    main.replaceChildren(renderer.screen({ busy: false, actions: [], ...view, lines: view.lines.filter(Boolean), notice }));
  };
  /** The attempt this page works on. */
  let here: Locator | undefined;
  /** Draws the waiting screen again after another tab changed the attempt. */
  let changedElsewhere: (() => void) | undefined;
  const savedLocator = (): Locator | undefined => {
    try {
      const value = JSON.parse(localStorage.getItem(locatorKey) ?? 'null') as Partial<Locator> | null;
      if (value && typeof value.id === 'string' && typeof value.account === 'string' && typeof value.home === 'string' && !discardedAttempts().includes(value.id)) {
        return { id: value.id, account: value.account, home: value.home, asked: typeof value.asked === 'number' ? value.asked : undefined,
          ...(typeof value.from === 'string' ? { from: value.from } : {}), ...(typeof value.meeting === 'string' ? { meeting: value.meeting } : {}),
          ...(value.delivered === true ? { delivered: true as const } : {}), ...(value.byCode === true ? { byCode: true as const } : {}), ...(typeof value.compared === 'string' ? { compared: value.compared } : {}), ...(value.reached === true ? { reached: true as const } : {}), ...(value.removed === true ? { removed: true } : {}) };
      }
    } catch { /* An unreadable entry is the same as none. */ }
    return undefined;
  };
  const save = (locator: Locator) => localStorage.setItem(locatorKey, JSON.stringify(locator));
  /** Adds to what is kept of this attempt. Undefined, and nothing kept: another tab ended the attempt. */
  const note = (locator: Locator, more: Partial<Locator>): Locator | undefined => {
    const kept = savedLocator();
    if (kept?.id !== locator.id) return undefined;
    save(here = { ...kept, ...more });
    return here;
  };
  /** Shows what is kept now, after another tab of this site started over, left, asked again or compared the check. */
  const follow = () => {
    if (!here) return;
    const kept = savedLocator();
    if (kept?.id !== here.id) return location.reload();
    here = kept;
    changedElsewhere?.();
  };
  addEventListener('storage', event => { if (event.key === locatorKey || event.key === null) follow(); });
  // A page that Back or Forward brings back as it was heard nothing meanwhile.
  addEventListener('pageshow', event => { if (event.persisted) follow(); });
  const discardedAttempts = (): string[] => {
    try {
      const ids: unknown = JSON.parse(localStorage.getItem(discardedKey) ?? '[]');
      return Array.isArray(ids) ? ids.filter((id): id is string => typeof id === 'string') : [];
    } catch { return []; }
  };
  const saveDiscarded = (ids: string[]) => {
    if (ids.length) localStorage.setItem(discardedKey, JSON.stringify(ids)); else localStorage.removeItem(discardedKey);
  };
  /**
   * Deletes abandoned attempts' databases. Every tab that has one open is told and closes it; while one doesn't, the
   * deletion waits and goes on by itself, now or at the next load. False: one couldn't be deleted.
   */
  const removeDiscarded = async (): Promise<boolean> => {
    const removed = await Promise.all(discardedAttempts().map(async id => {
      const deleted = await Promise.all(stores.map(store => new Promise<boolean>(resolve => {
        const request = indexedDB.deleteDatabase(database(id, store));
        request.onsuccess = () => resolve(true);
        request.onerror = () => resolve(false);
      })));
      if (!deleted.every(Boolean)) return false;
      saveDiscarded(discardedAttempts().filter(other => other !== id));
      return true;
    }));
    return removed.every(Boolean);
  };
  /** Forgets this attempt: its databases are deleted at the next load, which this page and every other tab of it do now. */
  const forget = (locator: Locator) => {
    const kept = savedLocator()?.id === locator.id;
    saveDiscarded([...discardedAttempts(), locator.id]);
    if (kept) localStorage.removeItem(locatorKey);
  };
  /** Forgets this attempt and shows the first screen. */
  const discard = (locator: Locator, stop?: () => void) => { stop?.(); forget(locator); location.reload(); };
  /** The changes made in this attempt that have not reached the library, or undefined when they can't be read. */
  const keptChanges = async (locator: Locator): Promise<OutboxItem[] | undefined> => {
    const store = new IndexedDBPrivateStore(database(locator.id, 'private'));
    const secrets = new WebCryptoDeviceSecrets(database(locator.id, 'device'));
    const outbox = new LibraryOutbox(store, secrets);
    try { return await outbox.waiting(); } catch { return undefined; }
    finally { outbox.close(); for (const kept of [store, secrets]) void kept.close().catch(() => {}); }
  };
  /**
   * Discards this attempt, asking first when changes made here would be lost with it. `back` draws the screen it was asked
   * from. `open` says the library opened meanwhile: then nothing is discarded, and `back` draws it. `go` replaces the
   * discard itself.
   */
  const discardAsking = async (locator: Locator, back: () => void, stop?: () => void, open: () => boolean = () => false,
    go: () => void = () => discard(locator, stop)) => {
    const shown = main.firstChild;
    const changes = await keptChanges(locator);
    // The library opened meanwhile: nothing to start over.
    if (open()) return back();
    if (main.firstChild !== shown) return;
    if (changes?.length === 0) return go();
    const refused = changes?.filter(item => item.fate.kind === 'refused').length ?? 0;
    const waits = (changes?.length ?? 0) - refused;
    screen({
      id: 'library.startOver', tone: 'problem', title: words.startOverTitle,
      lines: [waits ? words.changesWaiting(waits) : '', refused ? words.changeNotMade(refused) : '', words.startOverLoses],
      actions: [action(words.startOver, () => open() ? back() : go(), 'destructive', 'library.startOver.confirm'),
        action(words.leaveNo, back, 'plain', 'library.startOver.cancel')],
    });
  };
  const startOver = (locator: Locator, back: () => void, stop?: () => void) =>
    action(words.startOver, () => { void discardAsking(locator, back, stop); }, 'plain', 'join.startOver');

  /** The way on where waiting can't help. */
  const leaveThis = (locator: Locator, back: () => void, stop?: () => void) =>
    action(words.leaveThis, () => { void discardAsking(locator, back, stop); }, 'plain', 'library.problem.leave');
  const reload = () => action(words.reload, () => location.reload(), 'prominent', 'library.reload');
  /** What the person can do about `problem`, `again` being Try Again. */
  const problemActions = (problem: LibraryProblem, again: WebLibraryAction, locator: Locator, back: () => void, stop?: () => void): WebLibraryAction[] =>
    problem.kind === 'updateRequired' ? [reload()]
      : problem.kind === 'testLibraryEnded' ? [leaveThis(locator, back, stop)]
      // A key that this browser no longer has never comes back.
      : problem.kind === 'keysUnavailable' ? [again, startOver(locator, back, stop)]
      : canLeave(problem) ? [again, leaveThis(locator, back, stop)] : [again];

  /** Asks the same library again with a new key and request: the old one stays declined, or ended. `first` runs before the old one goes. */
  const askAgain = (locator: Locator, back: () => void, stop: () => void, open?: () => boolean, first?: () => Promise<unknown>) =>
    action(words.askAgain, () => {
      void discardAsking(locator, back, stop, open, async () => {
        await first?.();
        // Another tab went on without this one: this page shows what it left.
        if (savedLocator()?.id !== locator.id) return location.reload();
        // A check compared before was the earlier request's, so the new one's is compared again.
        try { save({ id: crypto.randomUUID(), account: locator.account, home: locator.home, ...(locator.byCode ? { byCode: true } : {}) }); } catch { notice.textContent = words.savingFailed; return; }
        discard(locator, stop);
      });
    }, 'prominent', 'join.askAgain');

  async function open(locator: Locator) {
    // As it is kept now. Another tab may have ended it: then this page shows what that one left.
    const kept = savedLocator();
    if (kept?.id !== locator.id) return location.reload();
    here = locator = kept;
    screen({ id: 'join.opening', tone: 'working', title: words.opening, lines: [], busy: true });
    const toHome = new FetchHomeTransport();
    let namesReads = false;
    const transport: HomeTransport = { send: async (request, signal) => {
      const answer = await toHome.send(request, signal);
      if (answer.headers.some(h => h.name.toLowerCase() === 'colophon-reads')) namesReads = true;
      return answer;
    } };
    const reads = () => namesReads ? glue.account_reads_header(options.appName, options.appVersion ?? '') : undefined;
    const records = await IndexedDBMedium.open(database(locator.id, 'records'));
    const privateStore = new IndexedDBPrivateStore(database(locator.id, 'private'));
    const deviceSecrets = new WebCryptoDeviceSecrets(database(locator.id, 'device'));
    const library = new Library({
      privateStore, deviceSecrets, libraryId: locator.account,
      open: async scheduler => new ColophonSession({
        memberLabel: `${options.appName} on the web`, memberKind: glue.AccountMemberKind.App,
        appName: options.appName, appVersion: options.appVersion,
        namespaces: options.records.map(r => r.namespace),
        medium: records, privateStore, deviceSecrets, scheduler,
        keys: await WebCryptoKeyProvider.openOrCreate('member', new WebCryptoKeyStore(database(locator.id, 'keys'))),
        homes: [{ endpoint: locator.home, transport }],
      }),
    });
    try {
      const session = await library.start();
      // The answer to the check counts only for the request that is kept now. Only read: an open library waits for nothing else.
      const answered = async (): Promise<boolean> => {
        if (!locator.byCode) return true;
        const asked = await session.worker.keptRequest(locator.account);
        return asked !== undefined && locator.compared === requestCheck(asked);
      };
      if (session.libraryId === locator.account && await answered()) return show(library, session, locator);
      if (session.libraryId && session.libraryId !== locator.account) { library.close(); return failed(locator, 'otherLibrary'); }
      const request = await session.requestJoin(locator.account, options.records);
      if (locator.asked === undefined) locator = note(locator, { asked: Date.now() }) ?? locator;
      waiting(library, session, request, transport, reads);
    } catch (error) {
      library.close();
      throw error;
    }
  }

  function waiting(library: Library, session: ColophonSession, signed: Uint8Array, transport: HomeTransport, reads: () => string | undefined) {
    const request = requestText(signed), ownCheck = requestCheck(signed);
    // As it is kept now: another tab may have changed it.
    let locator = here!;
    const compares = () => locator.byCode === true && locator.compared !== ownCheck;
    // While the answer to the check is carried out, nothing is drawn over it.
    let answering = false;
    let stopped = false;
    let admitted = false;
    let gone = false;
    const wait = new JoinWait({
      home: locator.home, request: signed, transport, reads,
      join: async () => !compares() ? await session.join(locator.account)
        : session.libraryId === locator.account || await session.wasLetIn(locator.account) ? 'letIn' : false,
      changed: state => {
        if (state.kind !== 'admitted') return draw();
        admitted = true;
        changedElsewhere = undefined;
        // Its home answered for it, whether or not a check before this one did.
        if (!locator.reached) try { locator = note(locator, { reached: true }) ?? locator; } catch { /* a later 404 then asks to check the address */ }
        wait.stop();
        library.scheduler.remove(job);
        session.requestSync();
        show(library, session, locator);
      },
    });
    const check = async (asked: boolean) => {
      if (asked) { wait.looking(); notice.textContent = words.checking; }
      let error: unknown;
      try { await wait.check(); } catch (cause) { error = cause ?? new Error('unknown'); }
      if (stopped || admitted) return;
      if (error === undefined && !locator.reached) {
        try { locator = note(locator, { reached: true }) ?? locator; } catch { /* noted at the next check */ }
      }
      const was = gone;
      gone = error !== undefined && locator.reached === true && problemFor(error).kind === 'homeGone';
      if (gone) return draw();
      if (was) draw();
      const waits = wait.state.kind === 'waiting';
      // Once the wait is over nothing keeps checking, so the words don't say so.
      const said = wait.state.kind === 'waiting' && wait.state.letIn && error === undefined ? '' : waits ? checkedLine(words, { error, checkedMs: wait.checkedMs, asked })
        : error !== undefined ? isAccountFault(error) ? words.notAtAddress : words.offline
        : asked ? words.notLetIn : '';
      // Said again only when it changed: a screen reader reads every change of it aloud.
      if (notice.textContent !== said) notice.textContent = said;
    };
    // The device that typed this browser's code waits for the request there, until the code ends.
    const deliver = async () => {
      const { meeting } = locator;
      if (meeting === undefined || locator.delivered || !options.meetingHome) return;
      try { await new MeetingPlace(options.meetingHome, new FetchHomeTransport()).deliver(meeting, signed); } catch (error) {
        // No answer, or a busy home: sent again at the next check. Any other refusal is final, and the request waits at the home.
        if (!(error instanceof HomeInboxError) || error.status === 429 || error.status >= 500) return;
      }
      try { locator = note(locator, { delivered: true }) ?? locator; } catch { /* sent once more after a reload, which changes nothing */ }
    };
    // Asked again while the page is shown, less often as time passes, and at once when it is shown or online again.
    const job = library.scheduler.register('join', ['foreground', 'networkChange'], async trigger => {
      if (wait.state.kind !== 'waiting') return undefined;
      if (trigger === 'foreground') wait.looking();
      await deliver();
      await check(false);
      const next = wait.nextMs;
      return next === undefined ? undefined : { afterMs: next };
    });
    const stop = () => { stopped = true; changedElsewhere = undefined; wait.stop(); library.close(); };
    changedElsewhere = () => { const asked = compares(); locator = here!; if (asked !== compares()) { draw(); void checkAfter(); } };
    /** One whole check from now on: one that runs already may have begun before the person's answer. */
    const checkAfter = async () => { await check(true); if (wait.state.kind === 'waiting' && wait.state.letIn && !compares()) await check(true); };
    /** An answer to the check counts only for the request on the screen, while it is still the one kept and not answered elsewhere. */
    const stillAsked = async (): Promise<boolean> => {
      const kept = requestText(await session.requestJoin(locator.account, options.records));
      const now = savedLocator();
      if (now?.id !== locator.id || kept !== request) { location.reload(); return false; }
      locator = here = now;
      return compares();
    };
    const matches = async () => {
      try {
        if (!await stillAsked()) { if (!stopped) { draw(); await checkAfter(); } return; }
        const noted = note(locator, { compared: ownCheck });
        if (!noted) return location.reload();
        locator = noted;
      } catch { if (!stopped) notice.textContent = words.savingFailed; return; }
      draw();
      await checkAfter();
    };
    const differs = async () => {
      if (answering) return;
      answering = true;
      const back = () => { answering = false; draw(); };
      if (!await stillAsked().catch(() => savedLocator()?.id === locator.id && compares())) { if (!stopped) { back(); await checkAfter(); } return; }
      await discardAsking(locator, back, stop, () => !compares(), () => { void (async () => {
        stop();
        forget(locator);
        try { sessionStorage.setItem(saidKey, words.checkDiffered); } catch { /* the first screen shows without it */ }
        const { meeting } = locator;
        if (meeting !== undefined && options.meetingHome) {
          await Promise.race([new MeetingPlace(options.meetingHome, new FetchHomeTransport()).close(meeting), new Promise(resolve => setTimeout(resolve, 2000))]);
        }
        location.reload();
      })(); });
    };
    const requestCode = (): Node | undefined => {
      if (!options.requestCode) return undefined;
      try {
        const code = options.requestCode(request);
        if (code instanceof Element) { code.setAttribute('role', 'img'); code.setAttribute('aria-label', words.codeLabel); }
        return code;
      } catch { return undefined; /* A request too long for one code is still pasteable. */ }
    };
    const checkNow = () => action(words.check, () => { void check(true); }, 'tinted', 'join.check');
    const again = () => askAgain(locator, draw, stop);
    const over = () => startOver(locator, draw, stop);
    const comparison = () => compares() ? [action(words.checkMatches, () => { void matches(); }, 'prominent', 'join.check.matches'),
      action(words.checkDiffers, () => { void differs(); }, 'tinted', 'join.check.differs')] : [];
    const draw = (): void => {
      const { state } = wait;
      if (answering) return;
      if (gone && state.kind !== 'admitted') {
        return screen({ id: 'library.homeGone', tone: 'problem', ...flowWords.cannotOpen({ kind: 'homeGone' }),
          actions: problemActions({ kind: 'homeGone' }, action(words.tryAgain, () => { void check(true); }, 'prominent', 'library.retry'), locator, draw, stop) });
      }
      switch (state.kind) {
        case 'admitted': return;
        case 'declined':
          // A decline is the home's word: the library itself is still asked, when the person wants to know.
          return screen({ id: 'join.declined', tone: 'ended', title: words.declinedTitle(state.atMs), lines: [words.declinedMessage], actions: [again(), checkNow(), over()] });
        case 'ended':
          // A scanned request can still be allowed after its week, so a last look stays possible.
          return screen({ id: 'join.ended', tone: 'ended', title: words.endedTitle, lines: [words.endedMessage(state.atMs)], actions: [again(), checkNow(), over()] });
        case 'waiting': {
          const lines = waitingLines(words, state, ownCheck, locator.asked, locator.from, compares());
          if (state.letIn && compares()) return screen({ id: 'join.compare', tone: 'waiting', title: words.checkTitle, lines, actions: comparison() });
          const code = requestCode();
          return screen({
            id: 'join.waiting', tone: 'waiting', title: words.waitingTitle, busy: true, lines,
            request: { text: request, label: words.requestLabel, testId: 'join.request', ...(code ? { code } : {}) },
            actions: [
              ...comparison(),
              action(words.copy, () => {
                void navigator.clipboard.writeText(request).then(
                  () => { if (!stopped) notice.textContent = words.copied; },
                  () => { if (!stopped) notice.textContent = words.copyFailed; },
                );
              }, compares() ? 'tinted' : 'prominent', 'join.copy'),
              checkNow(), over(),
            ],
          });
        }
      }
    };
    draw();
    // Posted at once, so the library's other devices list it.
    library.scheduler.run(job, 'foreground');
  }

  function show(library: Library, session: ColophonSession, locator: Locator) {
    let content: ReturnType<WebLibraryOptions['content']> | undefined;
    let revision = -1;
    let phase = '';
    let status: HTMLElement | undefined;
    // The question before starting over stays until it is answered.
    let asking = false;
    let synced = session.state.lastSyncedMs;
    /**
     * Keeps the home's word that this browser was removed, for every tab and the next load, until an exchange works again. It is
     * no proof, so nothing is deleted by it.
     */
    const heedHome = () => {
      const removed = removedAtHome(session.state), worked = session.state.lastSyncedMs !== synced;
      synced = session.state.lastSyncedMs;
      if (removed === (here?.removed ?? false) || !removed && !worked) return;
      try { note(locator, { removed }); } catch { /* this page knows it all the same */ }
    };
    /** Removed, by the library's own history or its home's word. Access that only ran out is neither: it can be given again. */
    const removal = (): 'verified' | 'homeSays' | undefined => {
      const { phase, members, memberId } = session.state;
      if (phase.kind === 'denied' && members.some(m => m.id === memberId && m.revokedAt !== undefined)) return 'verified';
      return here?.removed && (phase.kind === 'denied' || session.hasUsableContent) ? 'homeSays' : undefined;
    };
    // The Library section is one element the app places; its insides are drawn again when anything on it changes.
    const pageRoot = document.createElement('div');
    pageRoot.dataset.testid = 'library.page';
    const pageNotice = document.createElement('p');
    pageNotice.setAttribute('role', 'status');
    let confirmingLeave = false;
    let leaving = false;
    const address = libraryAddress(locator.account, locator.home);
    const dateLines = () => {
      const ends = ownAccessEnd(session.state);
      const test = session.testLibraryEndsMs;
      return [ends === undefined ? '' : words.accessUntil(ends), test === undefined ? '' : TestLibraryWords.ends(test)].filter(Boolean);
    };
    const leave = async () => {
      if (leaving) return;
      leaving = true;
      pageNotice.textContent = words.leaving;
      try { await library.leave(); } catch {
        leaving = false;
        pageNotice.textContent = words.leaveFailed;
        if (status) status.replaceWith(status = renderer.status({ lines: [words.leaveFailed], actions: [] }));
        return;
      }
      discard(locator, () => library.close());
    };
    const drawPage = () => {
      const rows: WebLibraryMember[] = session.members.filter(m => m.revokedAt === undefined && !m.provisional).map(m => ({
        id: m.id, name: m.label, isThisDevice: m.id === session.memberId,
        detail: [words.memberKind(m.kind), m.id === session.memberId ? words.thisBrowser : '', m.expiresMs === undefined ? '' : words.memberUntil(m.expiresMs)]
          .filter(Boolean).join(' · '),
      }));
      const actions = confirmingLeave
        ? [action(words.leaveYes, () => { void leave(); }, 'destructive', 'library.leave.confirm'),
          action(words.leaveNo, () => { confirmingLeave = false; drawPage(); }, 'plain', 'library.leave.cancel')]
        : [action(words.leave, () => { confirmingLeave = true; pageNotice.textContent = ''; drawPage(); }, 'destructive', 'library.leave')];
      pageRoot.replaceChildren(renderer.page({
        title: words.pageTitle,
        address: {
          label: words.addressLabel, value: address,
          copy: action(words.copyAddress, () => {
            void navigator.clipboard.writeText(address).then(() => { pageNotice.textContent = words.copied; }, () => { pageNotice.textContent = words.copyFailed; });
          }, 'tinted', 'library.copyAddress'),
        },
        lines: [flowWords.syncLine(librarySyncStatus(session.state, session.homesConfigured)) ?? '', ...dateLines()].filter(Boolean),
        members: { heading: words.membersHeading, note: words.membersNote, rows },
        actions, ...(confirmingLeave ? { confirm: words.leaveConfirm } : {}),
        notice: pageNotice,
      }));
    };
    const handle: WebLibraryHandle = {
      address,
      page: () => { if (!pageRoot.hasChildNodes()) drawPage(); return pageRoot; },
      write: (command, writeOptions) => library.write(command, writeOptions),
      library,
      leave,
    };
    // What waits in this browser, and what was never made: said over the content until it is sent or seen.
    let held: OutboxItem[] = [];
    let reading = false;
    let readAgain = false;
    const readHeld = async () => {
      readAgain = true;
      if (reading) return;
      reading = true;
      try {
        while (readAgain) { readAgain = false; held = (await library.outbox.waiting()).filter(item => item.why); }
        render();
      } catch { /* the private store didn't answer; the next change of fate reads it again */ } finally { reading = false; }
    };
    /** What keeps the library from syncing, unless the gate says it. */
    const syncLines = (status: LibrarySyncStatus, gateStatus?: string): string[] =>
      gateStatus || status.kind === 'synced' || status.kind === 'notYet' ? [] : [flowWords.syncLine(status)].filter(line => line !== undefined);
    const heldLines = (syncSaid: boolean): string[] => {
      const lines = (items: OutboxItem[], count: (n: number) => string): string[] => {
        const why = items[0]?.why;
        if (!why) return [];
        // The line before it says why nothing syncs.
        if (syncSaid && ['offline', 'homeBusy', 'notSyncing', 'homeRefusedChanges'].includes(why.code)) return [count(items.length)];
        const said = reasonWords(why, options.appName);
        return [`${count(items.length)} ${said.title}. ${said.line}`];
      };
      const refused = held.filter(item => item.fate.kind === 'refused');
      return [...lines(held.filter(item => item.fate.kind !== 'refused'), words.changesWaiting), ...lines(refused, words.changeNotMade)];
    };
    const heldActions = (): WebLibraryAction[] => {
      const refused = held.filter(item => item.fate.kind === 'refused');
      return refused.length === 0 ? [] : [action(words.seen, () => { for (const item of refused) void library.outbox.dismiss(item.id).then(readHeld, () => {}); }, 'plain', 'library.changesSeen')];
    };
    const act = (gateAction: GateAction): (() => void) | undefined => {
      switch (gateAction) {
        case 'retry': case 'unlock': case 'checkAgain': return () => { void performGateAction(session, gateAction); };
        case 'rejoin': case 'cancelPairing': return () => { asking = true; void discardAsking(locator, () => { asking = false; render(); }, () => library.close(), () => removal() === undefined && gateContent(session.state, session.hasUsableContent).kind === 'content',
          // The homes and the browser forget its push address first; that never takes long, nor fails.
          () => { void session.push.forget().then(() => discard(locator, () => library.close())); }); };
        // Making a library and choosing one are the apps' on a device; a browser only joins.
        case 'create': case 'join': return undefined;
      }
    };
    const actions = (list: GateAction[]): WebLibraryAction[] => list.flatMap(gateAction => {
      const run = act(gateAction);
      return run ? [action(GateActionWords[gateAction], run, gateAction === 'retry' || gateAction === 'unlock' ? 'prominent' : 'plain', `library.${gateAction}`)] : [];
    });
    const render = () => {
      heedHome();
      if (asking) return;
      const gate = gateContent(session.state, session.hasUsableContent);
      const removed = gate.kind === 'content' || gate.id === 'library.denied' ? removal() : undefined;
      if (removed) {
        content?.dispose();
        content = undefined;
        status = undefined;
        const { title, lines } = flowWords.removed(removed === 'homeSays');
        const again = askAgain(locator, () => { asking = false; render(); }, () => library.close(), () => removal() === undefined, () => session.push.forget());
        const waits = held.filter(item => item.fate.kind !== 'refused').length;
        return screen({ id: 'library.denied', tone: 'ended', title, lines: [...lines, waits ? words.changesWaiting(waits) : ''],
          actions: [{ ...again, id: 'library.rejoin', run: () => { asking = true; again.run(); } }, { ...leaveThis(locator, render), run: act('rejoin')! }] });
      }
      if (gate.kind !== 'content') {
        content?.dispose();
        content = undefined;
        status = undefined;
        const problem = libraryProblem(session.state);
        if (problem) {
          const again = action(words.tryAgain, () => { void performGateAction(session, 'retry').then(() => session.requestSync()); }, 'prominent', 'library.retry');
          screen({ id: triesAgain(problem) ? 'library.unreachable' : gate.id, tone: gateTone(gate.id), ...flowWords.cannotOpen(problem), busy: false,
            actions: problemActions(problem, again, locator, render).map(way => way.id === 'library.problem.leave' || way.id === 'join.startOver' ? { ...way, run: act('rejoin')! } : way),
            ...(gate.detail ? { detail: gate.detail } : {}) });
          return;
        }
        screen({ id: gate.id, tone: gateTone(gate.id), title: gate.title, lines: [gate.message], busy: gate.busy,
          actions: actions(gate.actions), ...(gate.detail ? { detail: gate.detail } : {}) });
        return;
      }
      const syncStatus = librarySyncStatus(session.state, session.homesConfigured), sync = syncLines(syncStatus, gate.status);
      const next = renderer.status({ lines: [gate.status ?? '', ...sync, ...heldLines(sync.length > 0), ...dateLines()].filter(Boolean), actions: [...actions(gate.actions), ...(syncStatus.kind === 'updateNeeded' ? [reload()] : []), ...heldActions()] });
      next.dataset.testid = 'library.status';
      if (!content) {
        content = options.content(session, handle);
        main.replaceChildren(next, content.root);
        revision = -1;
      } else status?.replaceWith(next);
      status = next;
      if (pageRoot.hasChildNodes()) drawPage();
      if (revision !== session.revision || phase !== session.phase.kind) {
        revision = session.revision;
        phase = session.phase.kind;
        void Promise.resolve(content.refresh()).catch(() => {
          status?.replaceWith(status = renderer.status({ lines: [words.refreshFailed], actions: actions(['retry']) }));
        });
      }
    };
    session.subscribe(render);
    changedElsewhere = render;
    library.outbox.subscribe(() => { void readHeld(); });
    render();
    void readHeld();
  }

  /**
   * The first screen: the ways to the library in the order they are offered, what the person has from the app first and the
   * address last. An app that gives no other way starts at the address.
   */
  function landing(said = '') {
    const { hosted, meetingHome } = options;
    if (!hosted && !meetingHome) return byAddress(said);
    screen({
      id: 'join.landing', tone: 'welcome', title: words.landingTitle, lines: [words.waysMessage],
      actions: [
        ...(hosted ? [action(words.findLibrary, () => { void findLibrary(hosted); }, 'tinted', 'join.findLibrary')] : []),
        ...(meetingHome ? [action(words.anotherDevice, () => { void showCode(meetingHome); }, 'tinted', 'join.anotherDevice')] : []),
        action(words.byAddress, () => byAddress(), 'plain', 'join.byAddress'),
      ],
    });
    notice.textContent = said;
  }
  function byAddress(said = '') {
    const others = options.hosted !== undefined || options.meetingHome !== undefined;
    screen({
      id: others ? 'join.address' : 'join.landing', tone: 'welcome', title: words.landingTitle, lines: [words.landingMessage],
      address: {
        label: words.addressLabel, hint: words.addressHint, inputId: `${options.storagePrefix}-library-address`, inputTestId: 'join.address',
        submit: words.ask, submitId: 'join.ask',
        onSubmit: text => {
          const parsed = parseAddress(text);
          if (!parsed) { notice.textContent = words.addressInvalid; return; }
          ask(parsed.libraryId, parsed.home);
        },
      },
      actions: others ? [action(words.cancel, () => landing(), 'plain', 'join.address.cancel')] : [],
    });
    notice.textContent = said;
  }

  /** Find My Library: the app's service says where the library is that the purchase pays for, and this browser asks there. */
  async function findLibrary({ origin, purchase }: NonNullable<WebLibraryOptions['hosted']>) {
    let over = false;
    screen({ id: 'join.finding', tone: 'working', title: words.findLibrary, lines: [words.findingLibrary], busy: true,
      actions: [action(words.cancel, () => { over = true; landing(); }, 'plain', 'join.finding.cancel')] });
    const lookup = await purchase().then(proof => findHostedLibrary(origin, proof), () => ({ kind: 'failed', why: 'unreachable' }) as const);
    if (over) return;
    if (lookup.kind === 'failed') { landing(words.lookup(lookup.why)); return; }
    ask(lookup.library.libraryId, lookup.library.home);
  }
  /** Asks the library at `home` to let this browser in. */
  function ask(account: string, home: string) {
    const locator: Locator = { id: crypto.randomUUID(), account, home };
    try { save(locator); } catch { notice.textContent = words.savingFailed; return; }
    void open(locator).catch(error => failed(locator, error));
  }

  /** From Another Device: a short code to type on a device of the library, which answers with the library's address. */
  async function showCode(home: string) {
    const code = new ShortCode(new MeetingPlace(home, new FetchHomeTransport()), `${options.appName} on the web`);
    const scheduler = new LibraryScheduler(), page = attachPageEvents(scheduler);
    let over = false;
    const end = () => { over = true; page.detach(); scheduler.stop(); };
    const cancel = action(words.cancel, () => { end(); void code.stop(); landing(); }, 'plain', 'join.code.cancel');
    const another = action(words.newCode, () => { end(); void showCode(home); }, 'prominent', 'join.code.new');
    let drawn = '';
    const draw = () => {
      const { state } = code;
      if (JSON.stringify(state) === drawn) return;
      drawn = JSON.stringify(state);
      switch (state.kind) {
        case 'opening': return screen({ id: 'join.code', tone: 'working', title: words.codeTitle, lines: [], busy: true, actions: [cancel] });
        case 'ended': return screen({ id: 'join.code.ended', tone: 'ended', title: words.codeEndedTitle, lines: [words.codeEnded], actions: [another, cancel] });
        case 'shown': return screen({ id: 'join.code', tone: 'waiting', title: words.codeTitle, busy: true,
          lines: [words.codeSteps, words.codeEnds(state.endsMs), state.offline ? words.codeOffline : ''],
          shortCode: { text: state.code, label: words.shortCodeLabel, spoken: [...state.code.replace('-', '')].join(' ') }, actions: [cancel] });
        case 'answered': {
          end();
          const locator: Locator = { id: crypto.randomUUID(), account: state.library.libraryId, home: state.library.home, from: state.from, meeting: code.id, byCode: true };
          try { save(locator); } catch { landing(words.savingFailed); return; }
          void open(locator).catch(error => failed(locator, error));
        }
      }
    };
    draw();
    try { await code.open(); } catch { if (!over) { end(); landing(words.codeFailed); } return; }
    if (over) return void code.stop();
    draw();
    const job = scheduler.register('shortCode', ['foreground', 'networkChange'], async () => {
      await code.look();
      if (over) return undefined;
      draw();
      return code.state.kind === 'shown' ? { afterMs: 3000 } : undefined;
    });
    scheduler.wake(job, 3000);
  }

  function failed(locator: Locator, cause: unknown) {
    const way = startOver(locator, () => failed(locator, cause));
    if (cause === 'otherLibrary') {
      return screen({ id: 'join.failed', tone: 'problem', title: words.otherLibraryTitle, lines: [words.otherLibraryMessage], actions: [way] });
    }
    const problem = problemFor(cause);
    if (triesAgain(problem)) return void unreachable(problem, () => open(locator)).catch(error => failed(locator, error));
    // A home that never answered for this library may not be its home: the address is what to check.
    if (problem.kind === 'homeGone' && !(here?.id === locator.id ? here : locator).reached) {
      return screen({ id: 'join.failed', tone: 'problem', title: flowWords.cannotOpen({ kind: 'other' }).title, lines: [words.notAtAddress],
        actions: [action(words.tryAgain, () => location.reload(), 'prominent', 'join.retry'), way] });
    }
    screen({ id: 'join.failed', tone: 'problem', ...flowWords.cannotOpen(problem),
      actions: problemActions(problem, action(words.tryAgain, () => location.reload(), 'prominent', 'join.retry'), locator, () => failed(locator, cause)) });
  }

  /**
   * No answer: said as what it is, and tried again by itself, at once when the page is shown or online again. Settles when
   * `again` works, or fails for another reason.
   */
  function unreachable(problem: LibraryProblem, again: () => Promise<void>): Promise<void> {
    return new Promise((resolve, reject) => {
      const scheduler = new LibraryScheduler(), page = attachPageEvents(scheduler);
      const end = () => { page.detach(); scheduler.stop(); };
      let wait = FIRST_RETRY_MS;
      const draw = () => screen({ id: 'library.unreachable', tone: 'problem', ...flowWords.cannotOpen(problem),
        actions: [action(words.tryAgain, () => scheduler.run(job, 'foreground'), 'prominent', 'library.retry')] });
      const job = scheduler.register('launch', ['foreground', 'networkChange'], async () => {
        try { await again(); } catch (error) {
          problem = problemFor(error);
          if (!triesAgain(problem)) { end(); reject(error); return undefined; }
          draw();
          wait = Math.min(wait * 2, LAST_RETRY_MS);
          return { afterMs: wait };
        }
        end(); resolve();
        return undefined;
      });
      draw();
      scheduler.wake(job, wait);
    });
  }

  const launch = async (): Promise<void> => {
    await init(options.wasm);
    const removal = removeDiscarded().catch(() => false), locator = savedLocator();
    if (locator) await open(locator).catch(error => failed(locator, error));
    else {
      let said = '';
      try { said = sessionStorage.getItem(saidKey) ?? ''; sessionStorage.removeItem(saidKey); } catch { /* nothing was said */ }
      const removed = await Promise.race([removal, new Promise<boolean>(resolve => setTimeout(() => resolve(false), TABS_CLOSE_WITHIN_MS))]);
      if (!removed) said = [said, words.closeOtherTabs].filter(Boolean).join(' ');
      landing(said);
      // The last of those tabs was closed: what the screen says of them is no longer so.
      if (!removed) void removal.then(done => { if (done && notice.textContent === said) notice.textContent = said.replace(words.closeOtherTabs, '').trim(); });
    }
  };
  try { await launch(); } catch (error) {
    // The engine's own file didn't come: this browser is offline, whatever the library is.
    const problem = problemFor(error);
    if (!triesAgain(problem)) throw error;
    await unreachable(problem, launch);
  }
}
