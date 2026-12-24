/**
 * The web's library screens for a browser that joins an existing library: the one copy every LUFF web app uses, with
 * no framework. The app gives its name, its parts of the library, two small builders in its own look (`card`,
 * `button`), an optional QR renderer and its content; this module asks for the library address, shows the signed
 * request with where to approve it, waits, and renders every gate state with its buttons. The join itself is
 * `ColophonSession.requestJoin` and `join`; the address is `parseAddress`.
 */
import { libraryAddress, parseAddress } from './address.js';
import { HomeTransportError, KeyCustodyError } from './errors.js';
import { dayWords, gateContent, GateActionWords, momentWords, ownAccessEnd, performGateAction, TestLibraryWords, type GateAction } from './gate.js';
import { IndexedDBMedium, IndexedDBPrivateStore, WebCryptoDeviceSecrets, WebCryptoKeyStore } from './indexeddb.js';
import { base64url, WebCryptoKeyProvider } from './keys.js';
import { LibraryLooks, type LookOutcome } from './look.js';
import { ColophonSession } from './session.js';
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
   * Reads a part of the library this app doesn't open, once: beside the open library, in databases of its own, closed
   * afterwards (`LibraryLooks.look`). It never asks for or widens access: `needsAccess` means the person gives this
   * browser access on a device that has the library's key. `read`'s session refuses writes and must not be kept.
   */
  look<T>(namespace: string, read: (session: ColophonSession) => T | Promise<T>): Promise<LookOutcome<T>>;
  /** This browser leaves the library: its access is given up, what it keeps is deleted, and the first screen shows. */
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
  /** This browser's access end and a test library's end, when there are any. */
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
  /** Names this app's storage in the browser: `<prefix>.library` and the `<prefix>-<attempt>-<store>` databases. */
  storagePrefix: string;
  /** What the app asks to read and write, and how its parts are named in a sentence ("your books"). */
  records: { namespace: string; access: 'read' | 'write' }[];
  itemsWords: string;
  /** Where the built wasm is served. */
  wasm: URL;
  /** Draws every screen (Typecase Web's `libraryRenderer`). */
  renderer: WebLibraryRenderer;
  /** Draws the request as a code another device scans; absent, the request is shown as text only. */
  requestCode?(text: string): Node;
  content(session: ColophonSession, library: WebLibraryHandle): WebLibraryContent;
}

/** Which library this browser asked to join. `id` names the attempt's own databases, so a discarded attempt shares
 *  nothing with the next. `asked` is when the request was made. */
interface Locator { id: string; account: string; home: string; asked?: number }
const stores = ['records', 'private', 'keys', 'device'] as const;

/** Every sentence these screens show, for one app. */
export function webLibraryWords(appName: string, items: string) {
  return {
    landingTitle: 'Use Your Library',
    landingMessage: `Paste your library’s address. ${appName} asks your library for access to ${items} only.`,
    addressLabel: 'Library address',
    addressHint: 'On a device that has your library, open a LUFF app, go to Settings › Library and copy the address. It is a long code, a space and an https address.',
    addressInvalid: 'That isn’t a whole library address. Copy the full line from Settings › Library on a device that has your library.',
    ask: 'Ask for Access',
    opening: 'Opening your library…',
    waitingTitle: 'Let this browser in',
    waitingSteps: [
      `On your iPhone, or another device that has your library, open ${appName} or another LUFF app and go to Settings › Library › Let a Device In. Scan this code there, or paste the request.`,
      'On a computer that has your library’s key, run colophon approve with the request.',
    ],
    asked: (ms: number) => `Asked on ${momentWords(ms)}. The request stays open until it is approved or you start over.`,
    requestLabel: 'This browser’s request',
    codeLabel: 'This browser’s request, for a device that has your library to scan',
    copy: 'Copy Request',
    copied: 'Copied.',
    check: GateActionWords.checkAgain,
    checking: 'Checking…',
    notYet: `Not let in yet. ${appName} checks again every few seconds. If the request was turned down, start over to ask again.`,
    offline: 'Check that this device is online.',
    cannotReach: `${appName} can’t reach your library’s home. Check your connection; ${appName} keeps checking.`,
    notAtAddress: 'Your library’s home didn’t answer for this address. Check that you copied the whole line, or start over with the address again.',
    accessUntil: (ms: bigint) => `This browser can use your library until ${dayWords(ms)}.`,
    refreshFailed: `${appName} couldn’t show ${items}. Try again in a moment.`,
    failedTitle: `${appName} couldn’t open your library`,
    failedMessage: 'Nothing is lost. Try again, or start over with your library’s address.',
    otherLibraryTitle: 'This browser holds a different library',
    otherLibraryMessage: 'Start over to use the library at this address. What this browser held for the other library is deleted.',
    keyUnavailableTitle: 'This browser’s key is unavailable',
    keyUnavailableMessage: `Allow this site to keep data, or leave private browsing, then try again. ${appName} needs its key to open your library.`,
    savingFailed: `${appName} couldn’t keep the request in this browser. Allow this site to keep data, then try again.`,
    copyFailed: 'This browser didn’t allow copying. Select the request and copy it.',
    tryAgain: GateActionWords.retry,
    startOver: GateActionWords.cancelPairing,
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
    leaveConfirm: `Leave your library in this browser? ${appName} gives up this browser’s access and deletes what it kept here. Your library stays on your other devices.`,
    leaveYes: 'Leave',
    leaveNo: 'Cancel',
    leaving: 'Leaving…',
    leaveFailed: `${appName} couldn’t leave the library. Check that this browser is online, then try again.`,
  };
}

/** The signed request as one pasteable line: unpadded base64url of its bytes, the form `colophon approve` and Let a
 *  Device In read. */
export function requestText(bytes: Uint8Array): string {
  return base64url(bytes);
}

/** The words for a failed check or open, chosen by kind; the error's own text is never shown. */
function failureWords(words: ReturnType<typeof webLibraryWords>, error: unknown): string {
  return isAccountFault(error) ? words.notAtAddress : words.cannotReach;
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
  const locatorKey = `${options.storagePrefix}.library`;
  const discardedKey = `${options.storagePrefix}.discarded`;
  const database = (id: string, store: typeof stores[number]) => `${options.storagePrefix}-${id}-${store}`;
  /** The parts an attempt looked into, whose databases go with it. */
  const lookedKey = (id: string) => `${options.storagePrefix}.looked.${id}`;
  const lookedParts = (id: string): string[] => {
    try {
      const parts: unknown = JSON.parse(localStorage.getItem(lookedKey(id)) ?? '[]');
      return Array.isArray(parts) ? parts.filter((part): part is string => typeof part === 'string') : [];
    } catch { return []; }
  };
  const lookDatabases = (id: string, part: string) => [`${options.storagePrefix}-${id}-look-${part}-records`, `${options.storagePrefix}-${id}-look-${part}-private`] as const;
  const notice = document.createElement('p');
  notice.setAttribute('role', 'status');
  const action = (label: string, run: () => void, variant: WebButtonVariant, id: string): WebLibraryAction => ({ label, run, variant, id });

  const screen = (view: Omit<WebLibraryScreen, 'notice' | 'busy' | 'actions'> & Partial<Pick<WebLibraryScreen, 'busy' | 'actions'>>) => {
    notice.textContent = '';
    main.replaceChildren(renderer.screen({ busy: false, actions: [], ...view, lines: view.lines.filter(Boolean), notice }));
  };
  const savedLocator = (): Locator | undefined => {
    try {
      const value = JSON.parse(localStorage.getItem(locatorKey) ?? 'null') as Partial<Locator> | null;
      if (value && typeof value.id === 'string' && typeof value.account === 'string' && typeof value.home === 'string') {
        return { id: value.id, account: value.account, home: value.home, asked: typeof value.asked === 'number' ? value.asked : undefined };
      }
    } catch { /* An unreadable entry is the same as none. */ }
    return undefined;
  };
  const save = (locator: Locator) => localStorage.setItem(locatorKey, JSON.stringify(locator));
  const discardedAttempts = (): string[] => {
    try {
      const ids: unknown = JSON.parse(localStorage.getItem(discardedKey) ?? '[]');
      return Array.isArray(ids) ? ids.filter((id): id is string => typeof id === 'string') : [];
    } catch { return []; }
  };
  const saveDiscarded = (ids: string[]) => {
    if (ids.length) localStorage.setItem(discardedKey, JSON.stringify(ids)); else localStorage.removeItem(discardedKey);
  };
  /** Deletes abandoned attempts' databases before anything opens; one held open by another tab is tried next time. */
  const removeDiscarded = async () => {
    const ids = discardedAttempts();
    const removed = await Promise.all(ids.map(async id => {
      const names = [...stores.map(store => database(id, store)), ...lookedParts(id).flatMap(part => lookDatabases(id, part))];
      const deleted = await Promise.all(names.map(name => new Promise<boolean>(resolve => {
        const request = indexedDB.deleteDatabase(name);
        request.onsuccess = () => resolve(true);
        request.onerror = request.onblocked = () => resolve(false);
      })));
      if (!deleted.every(Boolean)) return undefined;
      localStorage.removeItem(lookedKey(id));
      return id;
    }));
    saveDiscarded(discardedAttempts().filter(id => !removed.includes(id)));
  };
  /** Forgets this attempt (its databases are deleted at the next load) and shows the first screen. */
  const discard = (locator: Locator, stop?: () => void) => {
    stop?.();
    saveDiscarded([...discardedAttempts(), locator.id]);
    if (savedLocator()?.id === locator.id) localStorage.removeItem(locatorKey);
    location.reload();
  };
  const startOver = (locator: Locator, stop?: () => void) =>
    action(words.startOver, () => discard(locator, stop), 'plain', 'join.startOver');

  async function open(locator: Locator) {
    screen({ id: 'join.opening', tone: 'working', title: words.opening, lines: [], busy: true });
    const session = new ColophonSession({
      memberLabel: `${options.appName} on the web`, memberKind: glue.AccountMemberKind.App,
      namespaces: options.records.map(r => r.namespace),
      medium: await IndexedDBMedium.open(database(locator.id, 'records')),
      privateStore: new IndexedDBPrivateStore(database(locator.id, 'private')),
      keys: await WebCryptoKeyProvider.openOrCreate('member', new WebCryptoKeyStore(database(locator.id, 'keys'))),
      deviceSecrets: new WebCryptoDeviceSecrets(database(locator.id, 'device')),
      homes: [{ endpoint: locator.home }],
    });
    try {
      await session.restore();
      if (session.libraryId === locator.account) return show(session, locator);
      if (session.libraryId) { session.shutdown(); return failed(locator, 'otherLibrary'); }
      const request = requestText(await session.requestJoin(locator.account, options.records));
      if (locator.asked === undefined) { locator = { ...locator, asked: Date.now() }; save(locator); }
      waiting(session, locator, request);
    } catch (error) {
      session.shutdown();
      throw error;
    }
  }

  function waiting(session: ColophonSession, locator: Locator, request: string) {
    let checking = false;
    let discarded = false;
    let timer: ReturnType<typeof setInterval> | undefined;
    const check = async (quiet: boolean) => {
      if (checking || discarded) return;
      checking = true;
      if (!quiet) notice.textContent = words.checking;
      try {
        const approved = await session.join(locator.account);
        if (discarded) return;
        if (approved) {
          clearInterval(timer);
          session.requestSync();
          show(session, locator);
          return;
        }
        if (!quiet) notice.textContent = words.notYet;
      } catch (error) {
        if (!discarded) notice.textContent = failureWords(words, error);
      } finally { checking = false; }
    };
    const stop = () => { discarded = true; clearInterval(timer); session.shutdown(); };
    let code: Node | undefined;
    if (options.requestCode) {
      try {
        code = options.requestCode(request);
        if (code instanceof Element) { code.setAttribute('role', 'img'); code.setAttribute('aria-label', words.codeLabel); }
      } catch { /* A request too long for one code is still pasteable. */ }
    }
    screen({
      id: 'join.waiting', tone: 'waiting', title: words.waitingTitle, busy: true,
      lines: [...words.waitingSteps, locator.asked === undefined ? '' : words.asked(locator.asked)],
      request: { text: request, label: words.requestLabel, testId: 'join.request', ...(code ? { code } : {}) },
      actions: [
        action(words.copy, () => {
          void navigator.clipboard.writeText(request).then(
            () => { if (!discarded) notice.textContent = words.copied; },
            () => { if (!discarded) notice.textContent = words.copyFailed; },
          );
        }, 'prominent', 'join.copy'),
        action(words.check, () => { void check(false); }, 'tinted', 'join.check'),
        startOver(locator, stop),
      ],
    });
    timer = setInterval(() => { void check(true); }, 5000);
  }

  function show(session: ColophonSession, locator: Locator) {
    let content: ReturnType<WebLibraryOptions['content']> | undefined;
    let revision = -1;
    let phase = '';
    let status: HTMLElement | undefined;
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
      try { await session.leave(); } catch {
        leaving = false;
        pageNotice.textContent = words.leaveFailed;
        if (status) status.replaceWith(status = renderer.status({ lines: [words.leaveFailed], actions: [] }));
        return;
      }
      discard(locator, () => session.shutdown());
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
        lines: dateLines(),
        members: { heading: words.membersHeading, note: words.membersNote, rows },
        actions, ...(confirmingLeave ? { confirm: words.leaveConfirm } : {}),
        notice: pageNotice,
      }));
    };
    const looks = new LibraryLooks(session, {
      open: async part => {
        // Named before anything is stored, so leaving always finds it.
        localStorage.setItem(lookedKey(locator.id), JSON.stringify([...new Set([...lookedParts(locator.id), part])]));
        const [records, saved] = lookDatabases(locator.id, part);
        const medium = await IndexedDBMedium.open(records);
        const privateStore = new IndexedDBPrivateStore(saved);
        return { medium, privateStore, close: async () => { medium.close(); await privateStore.close(); } };
      },
      remove: async part => {
        if (!lookedParts(locator.id).includes(part)) return;
        for (const name of lookDatabases(locator.id, part)) await IndexedDBMedium.destroy(name);
        localStorage.setItem(lookedKey(locator.id), JSON.stringify(lookedParts(locator.id).filter(p => p !== part)));
      },
    });
    const handle: WebLibraryHandle = {
      address,
      look: (part, read) => looks.look(part, read),
      page: () => { if (!pageRoot.hasChildNodes()) drawPage(); return pageRoot; },
      leave,
    };
    const act = (gateAction: GateAction): (() => void) | undefined => {
      switch (gateAction) {
        case 'retry': case 'unlock': case 'checkAgain': return () => { void performGateAction(session, gateAction); };
        case 'rejoin': case 'cancelPairing': return () => discard(locator, () => session.shutdown());
        // Making a library and choosing one are the apps' on a device; a browser only joins.
        case 'create': case 'join': return undefined;
      }
    };
    const actions = (list: GateAction[]): WebLibraryAction[] => list.flatMap(gateAction => {
      const run = act(gateAction);
      return run ? [action(GateActionWords[gateAction], run, gateAction === 'retry' || gateAction === 'unlock' ? 'prominent' : 'plain', `library.${gateAction}`)] : [];
    });
    const render = () => {
      const gate = gateContent(session.state, session.hasUsableContent);
      if (gate.kind !== 'content') {
        content?.dispose();
        content = undefined;
        status = undefined;
        screen({ id: gate.id, tone: gateTone(gate.id), title: gate.title, lines: [gate.message], busy: gate.busy,
          actions: actions(gate.actions), ...(gate.detail ? { detail: gate.detail } : {}) });
        return;
      }
      const next = renderer.status({ lines: [gate.status ?? '', ...dateLines()].filter(Boolean), actions: actions(gate.actions) });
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
    render();
  }

  function landing() {
    screen({
      id: 'join.landing', tone: 'welcome', title: words.landingTitle, lines: [words.landingMessage],
      address: {
        label: words.addressLabel, hint: words.addressHint, inputId: `${options.storagePrefix}-library-address`, inputTestId: 'join.address',
        submit: words.ask, submitId: 'join.ask',
        onSubmit: text => {
          const parsed = parseAddress(text);
          if (!parsed) { notice.textContent = words.addressInvalid; return; }
          const locator: Locator = { id: crypto.randomUUID(), account: parsed.libraryId, home: parsed.home };
          try { save(locator); } catch { notice.textContent = words.savingFailed; return; }
          void open(locator).catch(error => failed(locator, error));
        },
      },
    });
  }

  function failed(locator: Locator, cause: unknown) {
    const way = startOver(locator);
    if (cause === 'otherLibrary') {
      return screen({ id: 'join.failed', tone: 'problem', title: words.otherLibraryTitle, lines: [words.otherLibraryMessage], actions: [way] });
    }
    const keys = cause instanceof KeyCustodyError;
    const why = keys ? words.keyUnavailableMessage
      : isAccountFault(cause) ? words.notAtAddress
      : cause instanceof HomeTransportError || cause instanceof TypeError ? `${words.offline} ${words.failedMessage}` : words.failedMessage;
    screen({ id: 'join.failed', tone: 'problem', title: keys ? words.keyUnavailableTitle : words.failedTitle, lines: [why],
      actions: [action(words.tryAgain, () => location.reload(), 'prominent', 'join.retry'), way] });
  }

  await init(options.wasm);
  await removeDiscarded();
  const locator = savedLocator();
  if (locator) await open(locator).catch(error => failed(locator, error));
  else landing();
}
