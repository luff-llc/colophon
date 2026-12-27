import { SessionError } from './errors.js';
import type { ChangeOptions } from './types.js';

/** Modules: kinds of record, rules, and what an app or agent asks to do under them, in one document (`colophon/module/1`). */

/** What a document brings and asks for, before anything of it is installed. `text` is the core's words. */
export interface ModuleDocument {
  readonly name: string;
  readonly about: string;
  readonly digest: string;
  /** The section it was put into, and whether it still leaves that open: a module may fit any part of a library. */
  readonly section: string | null;
  readonly anySection: boolean;
  /** The names of the kinds it brings, by namespace. */
  readonly kinds: Readonly<Record<string, readonly string[]>>;
  readonly rules: Readonly<Record<string, { readonly digest: string; readonly document: unknown }>>;
  readonly asks: readonly { readonly id: string; readonly acts: readonly string[]; readonly passOn: boolean; readonly reach: string; readonly rules: unknown }[];
  readonly warnings: readonly string[];
  readonly text: string;
}
/** A module the library's law holds. `ended`: the grant stands in the law, and whoever did its work no longer may. */
export interface InstalledModule {
  readonly name: string;
  readonly account: string | null;
  readonly keys: readonly { readonly id: string; readonly label: string }[];
  readonly grants: readonly { readonly id: string; readonly acts: readonly string[]; readonly reach: string; readonly passOn: boolean; readonly rules: unknown; readonly ended: boolean }[];
}
/** What a change to a module would do, before anyone signs. `text` is the core's words; show it. */
export interface ModulePreview {
  /** Kinds of record still to be added; they go in first and at once. */
  readonly kinds: readonly { readonly namespace: string; readonly kinds: readonly string[]; readonly new: boolean }[];
  /** Translations that go into the library, or are taken out of it, once its rules have the change. */
  readonly translations: readonly { readonly name: string; readonly removed: boolean; /** `namespace/kind` */ readonly from: string; readonly to: string }[];
  /** False when the library's rules stay as they are. */
  readonly changesLaw: boolean;
  /** The library's rules make the change wait; it then shows in `notices.waiting`. */
  readonly held: boolean;
  readonly endsReading: readonly string[];
  readonly endsMembership: boolean;
  /** What someone may write or suggest now and no longer after it. It takes a last sync (`ConfirmFinalSync`). */
  readonly endsWriting: readonly { readonly member: string; readonly namespace: string; readonly level: 'write' | 'propose' }[];
  readonly warnings: readonly unknown[];
  readonly text: string;
}
export interface ModuleChoices {
  /** The section it goes into, for a module that fits any (`anySection`). The library then calls it `name@section`. */
  readonly into?: string;
  /** The members (their IDs) that do what the module asks for. An upgrade keeps those it finds. */
  readonly keys?: readonly string[];
  /** Settings in place of those the document suggests: rule, then field. An upgrade keeps those it finds. */
  readonly settings?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
}

/**
 * Asked before a change that ends someone's writing (`endsWriting`): show the preview and ask to sync one last time. Edits
 * still offline elsewhere will be excluded. Answering false changes nothing.
 */
export type ConfirmFinalSync = (preview: ModulePreview) => boolean | Promise<boolean>;

/** What `Modules` asks of its session. */
export interface ModuleActs {
  read(args: string): Promise<string>;
  list(): Promise<string>;
  preview(act: string, args: unknown): Promise<string>;
  /** Adds the kinds the module in `args` brings and the library lacks. */
  addKinds(args: string, options: ChangeOptions): Promise<void>;
  /** Refuses a session that can't write translations here; the library starts to keep them if it doesn't yet. */
  readyToTranslate(options: ChangeOptions): Promise<void>;
  /** Writes what the act leaves to be written of the module's translations. */
  translate(act: string, args: unknown, options: ChangeOptions): Promise<void>;
  /** `approved`: the writing a person agreed to end. */
  perform(act: string, args: unknown, approved: readonly unknown[], options: ChangeOptions): Promise<void>;
}

/**
 * `session.modules`: the modules a library installs. Each change is one of the library's law, signed by the owner key on
 * this device. Nothing of a module runs here. Give a document as the text it came in, so that it is checked as it was written; an object works too.
 */
export class Modules {
  constructor(private readonly session: ModuleActs) {}

  /** What a document brings and asks for, in the section `into` where it leaves that open. */
  async read(document: unknown, into?: string): Promise<ModuleDocument> {
    return JSON.parse(await this.session.read(JSON.stringify(await this.plain({ module: document, into })))) as ModuleDocument;
  }
  /** The modules installed. */
  async list(): Promise<InstalledModule[]> {
    return (JSON.parse(await this.session.list()) as { modules: InstalledModule[] }).modules;
  }
  previewInstall(document: unknown, choices: ModuleChoices = {}): Promise<ModulePreview> { return this.preview('module.install', { module: document, ...choices }); }
  previewUpgrade(document: unknown, choices: ModuleChoices = {}): Promise<ModulePreview> { return this.preview('module.upgrade', { module: document, ...choices }); }
  previewRemove(name: string): Promise<ModulePreview> { return this.preview('module.remove', { name }); }

  /** Adds the kinds the module brings, then grants what it asks for, then puts in its translations. Under a law with a delay the grants wait; `upgrade`, once they stand, puts the translations in. */
  install(document: unknown, choices: ModuleChoices = {}, confirm?: ConfirmFinalSync, options: ChangeOptions = {}): Promise<void> { return this.change('module.install', { module: document, ...choices }, confirm, options); }
  /** Puts another version of the document in the place of the one installed. Called again, it finishes what is left. */
  upgrade(document: unknown, choices: ModuleChoices = {}, confirm?: ConfirmFinalSync, options: ChangeOptions = {}): Promise<void> { return this.change('module.upgrade', { module: document, ...choices }, confirm, options); }
  /** Ends what the module's key could do, and takes out the translations it brought that nobody changed. Its records and kinds stay. */
  remove(name: string, confirm?: ConfirmFinalSync, options: ChangeOptions = {}): Promise<void> { return this.change('module.remove', { name }, confirm, options); }

  private async change(act: string, args: { module?: unknown; name?: string }, confirm: ConfirmFinalSync | undefined, options: ChangeOptions): Promise<void> {
    args = await this.plain(args);
    // Judged and agreed to whole before its first entry: one that is refused leaves no kinds behind.
    const plan = await this.preview(act, args);
    if (plan.endsWriting.length > 0) {
      if (!confirm) throw new SessionError('invalidCommand', { message: 'Confirm a final sync before reducing write access.' });
      if (!await confirm(plan)) throw new SessionError('cancelled');
    }
    if (plan.translations.length > 0) await this.session.readyToTranslate(options);
    if (plan.kinds.length > 0) await this.session.addKinds(JSON.stringify(args), options);
    if (plan.changesLaw) await this.session.perform(act, args, plan.endsWriting, options);
    // A change that waits is no change yet: called again once it stands, this does what is left.
    if (plan.translations.length > 0 && !(plan.changesLaw && plan.held)) await this.session.translate(act, args, options);
  }
  /** A document given as text is read by the core as it stands, since `JSON.parse` lets through what a library refuses (`1.0`, a field twice). */
  private async plain<T extends { module?: unknown }>(args: T): Promise<T> {
    if (typeof args.module !== 'string') return args;
    await this.session.read(`{"module":${args.module}}`);
    return { ...args, module: JSON.parse(args.module) as unknown };
  }
  private async preview(act: string, args: { module?: unknown; name?: string }): Promise<ModulePreview> {
    return JSON.parse(await this.session.preview(act, await this.plain(args))) as ModulePreview;
  }
}
