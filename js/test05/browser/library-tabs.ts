// The library screens in real tabs of one site: each tab mounts them over the same storage, reloads when it does in an
// app, tells the test what it shows and presses what the test says.
import { Library, mountWebLibrary, type WebLibraryScreen } from '../../src/session/index.js';
import { assert, sleep } from '../support.ts';

/** The `role` of the page when it is opened as such a tab. */
export const LIBRARY_TAB = 'library-tab';
export interface TabView { id: string; title?: string; lines: string[]; actions: string[]; said: string; request?: string; shortCode?: string }
interface Said { tab: string; load: string; view: TabView }
type Control = <T>(path: string, body?: unknown) => Promise<T>;
const channelOf = (prefix: string): BroadcastChannel => new BroadcastChannel(`colophon-library-tab-${prefix}`);

/** The page of a tab. `tag`: the storage prefix and the tab's own name. */
export async function libraryTab(tag: string): Promise<void> {
  const [prefix = '', tab = ''] = tag.split('.');
  const channel = channelOf(prefix), load = crypto.randomUUID();
  let actions: { id: string; run(): void }[] = [];
  let drawn: (() => TabView) | undefined;
  let last = '';
  const show = (view: () => TabView, can: { id: string; run(): void }[]): void => { drawn = view; actions = can; };
  channel.onmessage = ({ data }: MessageEvent<{ to?: string; press?: string; back?: string; write?: string; sync?: true }>) => {
    if (data.to === tab && data.sync) { void Library.shared?.session?.syncNow(); return; }
    if (data.to === tab && data.write) { void Library.shared?.write({ namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id: data.write, text: data.write }) }); return; }
    if (data.to === tab && data.back !== undefined) {
      // What this document removes itself it gets no `storage` event for, as a page that was put away gets none.
      if (data.back) localStorage.removeItem(data.back);
      dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
    } else if (data.to === tab) { if (data.press) actions.find(a => a.id === data.press)?.run(); else last = ''; }
  };
  setInterval(() => {
    const view = drawn?.(), now = JSON.stringify(view);
    if (!view || now === last) return;
    last = now;
    channel.postMessage({ tab, load, view } satisfies Said);
  }, 50);
  const nothing = (): HTMLElement => document.createElement('div');
  await mountWebLibrary(document.createElement('main'), {
    appName: 'Sepia', storagePrefix: prefix, records: [{ namespace: 'notes', access: 'write' }], itemsWords: 'your notes', meetingHome: location.origin,
    wasm: new URL('/colophon_wasm_bg.wasm', location.href),
    renderer: {
      screen: (view: WebLibraryScreen) => {
        show(() => ({ id: view.id, title: view.title, lines: view.lines, actions: view.actions.map(a => a.id), said: view.notice.textContent ?? '',
          ...(view.request ? { request: view.request.text } : {}), ...(view.shortCode ? { shortCode: view.shortCode.text } : {}) }), view.actions);
        return nothing();
      },
      status: nothing,
      page: view => {
        show(() => ({ id: 'content', lines: view.confirm ? [view.confirm] : [], actions: view.actions.map(a => a.id), said: view.notice.textContent ?? '' }), view.actions);
        return nothing();
      },
    },
    content: (_session, handle) => {
      handle.page();
      return { root: nothing(), refresh: () => {}, dispose: () => {} };
    },
  });
}

/** One such tab, from the test's page. */
export class LibraryTab {
  view: TabView | undefined;
  /** Every screen it showed. */
  readonly shown: string[] = [];
  /** The page it is now: another after each reload. */
  load = '';
  private readonly channel: BroadcastChannel;
  private id: string | undefined;
  private constructor(prefix: string, private readonly name: string, private readonly control: Control) {
    this.channel = channelOf(prefix);
    this.channel.onmessage = ({ data }: MessageEvent<Partial<Said>>) => {
      if (data.tab !== name || !data.view) return;
      this.view = data.view; this.load = data.load ?? '';
      this.shown.push(data.view.id);
    };
  }
  static async open(control: Control, prefix: string, name: string): Promise<LibraryTab> {
    const tab = new LibraryTab(prefix, name, control);
    tab.id = (await control<{ id: string }>('tab', { path: `/?role=${LIBRARY_TAB}.${prefix}.${name}` })).id;
    return tab;
  }
  async at(id: string, also: (view: TabView) => boolean = () => true): Promise<TabView> {
    for (let n = 0; n < 800; n++) {
      if (this.view?.id === id && also(this.view)) return this.view;
      if (n % 40 === 39) this.channel.postMessage({ to: this.name });
      await sleep(25);
    }
    assert(false, () => `tab ${this.name} shows ${JSON.stringify(this.view)}, not ${id}, after ${this.shown.join()}`);
    throw new Error('unreachable');
  }
  press(action: string): void { this.channel.postMessage({ to: this.name, press: action }); }
  /** Asks the library's home now. */
  sync(): void { this.channel.postMessage({ to: this.name, sync: true }); }
  /** Takes a change, as the app does. */
  write(id: string): void { this.channel.postMessage({ to: this.name, write: id }); }
  /** Back brings the page back as it was; `left`: what another tab removed from the site's storage meanwhile. */
  back(left = ''): void { this.channel.postMessage({ to: this.name, back: left }); }
  async close(): Promise<void> { this.channel.close(); if (this.id !== undefined) await this.control('tab-close', { id: this.id }); }
}
