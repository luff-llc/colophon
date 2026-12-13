/**
 * The web's library screens for a browser that joins an existing library: the one copy every LUFF web app uses, with
 * no framework. The app gives its name, its parts of the library, two small builders in its own look (`card`,
 * `button`), an optional QR renderer and its content; this module asks for the library address, shows the signed
 * request with where to approve it, waits, and renders every gate state with its buttons. The join itself is
 * `ColophonSession.requestJoin` and `join`; the address is `parseAddress`.
 */
import { libraryAddress, parseAddress } from './address.js';
import { HomeTransportError, KeyCustodyError } from './errors.js';
import { dayWords, gateContent, GateActionWords, momentWords, type GateAction } from './gate.js';
import { IndexedDBMedium, IndexedDBPrivateStore, WebCryptoDeviceSecrets, WebCryptoKeyStore } from './indexeddb.js';
import { WebCryptoKeyProvider } from './keys.js';
import { ColophonSession } from './session.js';
import { glue, init, isAccountFault } from './wasm.js';

export type WebButtonVariant = 'prominent' | 'tinted' | 'plain';
export interface WebLibraryContent { root: HTMLElement; refresh(): void | Promise<void>; dispose(): void }
/** What the app's content can do with the library besides reading it (a Library section in its settings). */
export interface WebLibraryHandle {
  /** The library's address, as an app's Library page shows it. */
  readonly address: string;
  /** This browser leaves the library: its access is given up, what it keeps is deleted, and the first screen shows. */
  leave(): Promise<void>;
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
  /** A card in the app's look, with `id` as its test identifier. */
  card(id: string, children: Node[]): HTMLElement;
  /** A button in the app's look; `action` absent means a form's submit button. */
  button(label: string, action: (() => void) | undefined, variant: WebButtonVariant, id: string): HTMLElement;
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
    check: 'Check Now',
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
    tryAgain: GateActionWords.retry,
    startOver: GateActionWords.cancelPairing,
    leaveFailed: `${appName} couldn’t leave the library. Try again.`,
  };
}

/** The signed request as one pasteable line: unpadded base64url of its bytes, the form `colophon approve` and Let a
 *  Device In read. */
export function requestText(bytes: Uint8Array): string {
  let raw = '';
  for (let i = 0; i < bytes.length; i += 0x8000) raw += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The words for a failed check or open, chosen by kind; the error's own text is never shown. */
function failureWords(words: ReturnType<typeof webLibraryWords>, error: unknown): string {
  return isAccountFault(error) ? words.notAtAddress : words.cannotReach;
}

const text = <K extends keyof HTMLElementTagNameMap>(tag: K, className: string, content = ''): HTMLElementTagNameMap[K] => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = content;
  return node;
};
const row = (...children: Node[]) => { const node = text('div', 'actions tc-cluster'); node.append(...children); return node; };

/** Mounts the library screens in `main`, then the app's content once the library is open. */
export async function mountWebLibrary(main: HTMLElement, options: WebLibraryOptions): Promise<void> {
  const words = webLibraryWords(options.appName, options.itemsWords);
  const locatorKey = `${options.storagePrefix}.library`;
  const discardedKey = `${options.storagePrefix}.discarded`;
  const database = (id: string, store: typeof stores[number]) => `${options.storagePrefix}-${id}-${store}`;
  const notice = text('p', 'form-message');
  notice.setAttribute('role', 'status');

  const screen = (id: string, title: string, lines: string[], ...controls: Node[]) => {
    notice.textContent = '';
    main.replaceChildren(options.card(id, [text('h2', '', title),
      ...lines.filter(Boolean).map(line => text('p', 'tc-text-secondary', line)), ...controls, notice]));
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
      const deleted = await Promise.all(stores.map(store => new Promise<boolean>(resolve => {
        const request = indexedDB.deleteDatabase(database(id, store));
        request.onsuccess = () => resolve(true);
        request.onerror = request.onblocked = () => resolve(false);
      })));
      return deleted.every(Boolean) ? id : undefined;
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
  const startOverButton = (locator: Locator, stop?: () => void) =>
    options.button(words.startOver, () => discard(locator, stop), 'plain', 'join.startOver');

  async function open(locator: Locator) {
    screen('join.opening', words.opening, []);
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
    const area = text('textarea', 'join-request');
    area.readOnly = true;
    area.rows = 6;
    area.value = request;
    area.dataset.testid = 'join.request';
    area.setAttribute('aria-label', words.requestLabel);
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
    const controls: Node[] = [];
    if (options.requestCode) {
      try {
        const code = options.requestCode(request);
        if (code instanceof Element) { code.setAttribute('role', 'img'); code.setAttribute('aria-label', words.codeLabel); }
        controls.push(code);
      } catch { /* A request too long for one code is still pasteable. */ }
    }
    controls.push(area, row(
      options.button(words.copy, () => {
        void navigator.clipboard.writeText(request).then(
          () => { if (!discarded) notice.textContent = words.copied; },
          () => { area.select(); },
        );
      }, 'prominent', 'join.copy'),
      options.button(words.check, () => { void check(false); }, 'tinted', 'join.check'),
      startOverButton(locator, stop),
    ));
    screen('join.waiting', words.waitingTitle,
      [...words.waitingSteps, locator.asked === undefined ? '' : words.asked(locator.asked)], ...controls);
    timer = setInterval(() => { void check(true); }, 5000);
  }

  function show(session: ColophonSession, locator: Locator) {
    const status = text('p', 'library-status');
    status.setAttribute('role', 'status');
    let content: ReturnType<WebLibraryOptions['content']> | undefined;
    let revision = -1;
    let phase = '';
    const handle: WebLibraryHandle = {
      get address() { return libraryAddress(locator.account, locator.home); },
      async leave() {
        try { await session.leave(); } catch { notice.textContent = words.leaveFailed; status.textContent = words.leaveFailed; return; }
        discard(locator, () => session.shutdown());
      },
    };
    const act = (action: GateAction): (() => void) | undefined => {
      switch (action) {
        case 'retry': return () => { void session.retry(); };
        case 'unlock': return () => { void session.unlock(); };
        case 'checkAgain': return () => { void session.syncNow().then(() => session.refresh()); };
        case 'rejoin': case 'cancelPairing': return () => discard(locator, () => session.shutdown());
        // Making a library and choosing one are the apps' on a device; a browser only joins.
        case 'create': case 'join': return undefined;
      }
    };
    const render = () => {
      const gate = gateContent(session.state, session.hasUsableContent);
      if (gate.kind !== 'content') {
        content?.dispose();
        content = undefined;
        const controls = gate.actions.flatMap(action => {
          const run = act(action);
          return run ? [options.button(GateActionWords[action], run, action === 'retry' || action === 'unlock' ? 'prominent' : 'plain', `library.${action}`)] : [];
        });
        screen(gate.id, gate.title, [gate.message], ...(controls.length ? [row(...controls)] : []));
        return;
      }
      if (!content) {
        content = options.content(session, handle);
        main.replaceChildren(status, content.root);
        revision = -1;
      }
      const ends = session.members.find(m => m.id === session.memberId)?.expiresMs;
      status.textContent = gate.status ?? (ends === undefined ? '' : words.accessUntil(ends));
      if (revision !== session.revision || phase !== session.phase.kind) {
        revision = session.revision;
        phase = session.phase.kind;
        void Promise.resolve(content.refresh()).catch(() => { status.textContent = words.refreshFailed; });
      }
    };
    session.subscribe(render);
    render();
  }

  function landing() {
    const address = text('textarea', '');
    address.rows = 3;
    address.maxLength = 1024;
    address.required = true;
    address.autocomplete = 'off';
    address.spellcheck = false;
    address.dataset.testid = 'join.address';
    address.id = `${options.storagePrefix}-library-address`;
    const label = text('label', '', words.addressLabel);
    label.htmlFor = address.id;
    const hint = text('p', 'tc-text-secondary', words.addressHint);
    const form = document.createElement('form');
    form.append(label, address, hint, options.button(words.ask, undefined, 'prominent', 'join.ask'));
    form.addEventListener('submit', event => {
      event.preventDefault();
      const parsed = parseAddress(address.value);
      if (!parsed) { notice.textContent = words.addressInvalid; return; }
      const locator: Locator = { id: crypto.randomUUID(), account: parsed.libraryId, home: parsed.home };
      try { save(locator); } catch { notice.textContent = words.savingFailed; return; }
      void open(locator).catch(error => failed(locator, error));
    });
    screen('join.landing', words.landingTitle, [words.landingMessage], form);
  }

  function failed(locator: Locator, cause: unknown) {
    const startOver = startOverButton(locator);
    if (cause === 'otherLibrary') return screen('join.failed', words.otherLibraryTitle, [words.otherLibraryMessage], row(startOver));
    const keys = cause instanceof KeyCustodyError;
    const why = keys ? words.keyUnavailableMessage
      : isAccountFault(cause) ? words.notAtAddress
      : cause instanceof HomeTransportError || cause instanceof TypeError ? `${words.offline} ${words.failedMessage}` : words.failedMessage;
    screen('join.failed', keys ? words.keyUnavailableTitle : words.failedTitle, [why],
      row(options.button(words.tryAgain, () => location.reload(), 'prominent', 'join.retry'), startOver));
  }

  await init(options.wasm);
  await removeDiscarded();
  const locator = savedLocator();
  if (locator) await open(locator).catch(error => failed(locator, error));
  else landing();
}
