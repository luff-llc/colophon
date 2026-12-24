/** A namespace of Colophon's shared catalog (`kinds/` at the repository root): its name and its kind documents. */
export interface CatalogNamespace {
  readonly namespace: string;
  /** The kind documents as a JSON array, as `kinds/<namespace>.kinds.json` holds them. */
  readonly kindsJSON: string;
}

/** A person's journal: the kind documents of `journal`. `js/test05/catalog.test.ts` compares it with the file in `kinds/`. */
const journalKinds = '[{"fields":{"at":{"type":"timestamp"},"day":{"max":10,"type":"string"},"edited":{"type":"timestamp"},"excerpt":{"max":1200,"type":"string"},"favorite":{"type":"boolean"},"feeling":{"type":"integer"},"feelings":{"max":32,"of":"string","type":"list"},"journal":{"max":256,"type":"string"},"place":{"max":1000,"type":"json"},"prompt":{"max":1000,"type":"string"},"removed":{"type":"boolean"},"tags":{"max":100,"of":"string","type":"list"},"text":{"type":"id"},"title":{"max":500,"type":"string"},"words":{"type":"integer"},"zone":{"max":64,"type":"string"}},"maxBytes":24576,"merge":"fields","name":"entry","required":["at","day"],"version":1},{"fields":{"archived":{"type":"boolean"},"name":{"max":200,"type":"string"},"position":{"type":"integer"},"symbol":{"max":64,"type":"string"},"tone":{"type":"integer"}},"maxBytes":4096,"merge":"fields","name":"journal","required":["name"],"version":1},{"fields":{"blob":{"max":1000,"type":"json"},"caption":{"max":2000,"type":"string"},"entry":{"type":"id"},"height":{"type":"integer"},"milliseconds":{"type":"integer"},"name":{"max":500,"type":"string"},"position":{"type":"integer"},"removed":{"type":"boolean"},"role":{"max":16,"type":"string"},"taken":{"type":"timestamp"},"transcript":{"max":100000,"type":"string"},"width":{"type":"integer"}},"maxBytes":131072,"merge":"fields","name":"media","required":["blob","entry","role"],"version":1},{"fields":{"action":{"max":32,"type":"string"},"at":{"type":"timestamp"},"by":{"max":300,"type":"string"},"entry":{"type":"id"},"item":{"type":"ref"},"label":{"max":500,"type":"string"},"position":{"type":"integer"},"quote":{"max":4000,"type":"string"},"removed":{"type":"boolean"}},"maxBytes":16384,"merge":"fields","name":"mention","required":["entry","item","label"],"version":1},{"fields":{"at":{"type":"timestamp"}},"maxBytes":1024,"merge":"replace","name":"passed","required":["at"],"version":1},{"fields":{"body":{"max":20000,"type":"string"},"name":{"max":200,"type":"string"},"position":{"type":"integer"},"removed":{"type":"boolean"}},"maxBytes":32768,"merge":"fields","name":"template","required":["name"],"version":1},{"fields":{"after":{"max":100,"of":"id","type":"list"},"at":{"type":"timestamp"},"body":{"max":240000,"type":"string"},"entry":{"type":"id"},"title":{"max":500,"type":"string"}},"maxBytes":262144,"merge":"replace","name":"text","required":["body","entry"],"version":1}]';

/**
 * The journal, declared by the app that keeps one when the person starts it. It is never part of a library's normal
 * setup: a new declaration changes a library's rules, and an app made before it could be shut out.
 */
const journal: CatalogNamespace = Object.freeze({ namespace: 'journal', kindsJSON: journalKinds });

/** The catalog namespaces an app declares by name with `ColophonSession.ensureCatalog`. */
export const LibraryCatalog = Object.freeze({
  journalKinds,
  journal,
  namespaces: Object.freeze([journal]) as readonly CatalogNamespace[],
  named: (namespace: string): CatalogNamespace | undefined => namespace === journal.namespace ? journal : undefined,
});

const parts: Readonly<Record<string, string>> = {
  'listening.podcasts': 'podcasts', 'reading.saved': 'saved articles', 'reading.books': 'books', 'reading.projects': 'reading projects',
  notes: 'notes', journal: 'journal', connections: 'connections', library: 'app settings', 'library.purchases': 'purchases',
};
/** What a person calls a part of the library, mid-sentence ("journal"); a part with no word of its own keeps its name. */
export function partWords(namespace: string): string { return Object.hasOwn(parts, namespace) ? parts[namespace]! : namespace; }
