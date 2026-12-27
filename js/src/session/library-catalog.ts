import { glue } from './wasm.js';

/** A namespace from Colophon's shared catalog (`kinds/`): its name and kind documents. */
export interface CatalogNamespace { namespace: string; kinds: unknown[] }

let read: (CatalogNamespace & { byDefault: boolean })[] | undefined;
const all = () => read ??= JSON.parse(glue.library_catalog()) as (CatalogNamespace & { byDefault: boolean })[];
const plainNamespace = ({ namespace, kinds }: CatalogNamespace): CatalogNamespace => ({ namespace, kinds });

/**
 * The shared catalog every LUFF app declares in a library that lacks it, so that one app's data can point at another's
 * (`connections`) and the person can say which app opens a kind of data (`library`). It is the core's own copy of
 * `kinds/`. Read it after `init()`.
 */
export const LibraryCatalog = {
  get namespaces(): CatalogNamespace[] { return all().map(plainNamespace); },
  /** What `ensureCatalog` declares: every catalog namespace but display names, tiers and translations, which are declared when first used, and the parts only some apps keep. */
  get defaultNamespaces(): CatalogNamespace[] { return all().filter(n => n.byDefault).map(plainNamespace); },
  get displayNames(): CatalogNamespace { return plainNamespace(all().find(n => n.namespace === 'library.names')!); },
  get tiers(): CatalogNamespace { return plainNamespace(all().find(n => n.namespace === 'library.tiers')!); },
  get translations(): CatalogNamespace { return plainNamespace(all().find(n => n.namespace === 'library.translations')!); },
};

/** `namespaces` without the catalog's: a new library never declares one of those bare, only with its kinds. */
export function withoutCatalog(namespaces: readonly string[]): string[] {
  const catalog = new Set(all().map(n => n.namespace));
  return namespaces.filter(n => !catalog.has(n));
}
