import { expect, test } from 'bun:test';
import * as books from '../src/books/index.js';
import * as notes from '../src/notes/index.js';
import * as podcasts from '../src/podcasts/index.js';
import * as saved from '../src/saved/index.js';

async function fixture(path: string) {
  return Bun.file(new URL('../../conformance/' + path, import.meta.url)).json();
}

test('shared command payloads decode into typed commands and re-encode to the same JSON value', async () => {
  const vectors = await fixture('domain-kits/commands.json');
  // Decode each payload from its own JSON text, so the encoder never sees the fixture's object.
  const text = (namespace: string) => JSON.parse(JSON.stringify(vectors[namespace].payload));
  const commands = [
    books.commands.addBook(books.AddBook(text(books.namespace))),
    notes.commands.createNotebook(notes.CreateNotebook(text(notes.namespace))),
    podcasts.commands.follow(podcasts.Follow(text(podcasts.namespace))),
    saved.commands.capture(saved.Capture(text(saved.namespace))),
  ];
  for (const {namespace, kind, payloadJson} of commands) {
    expect({kind, payload: JSON.parse(payloadJson)}).toEqual(vectors[namespace]);
  }
  // The decoders check shapes: a wrong type or a missing required field is refused.
  expect(() => books.AddBook({...text(books.namespace), pages: 'many'})).toThrow(TypeError);
  expect(() => notes.CreateNotebook({title: 'Notebook'})).toThrow(TypeError);
  expect(() => saved.Capture({...text(saved.namespace), retention: 'forever'})).toThrow(TypeError);
});

test('integers beyond the safe range are refused rather than rounded', () => {
  const page = '{"revision":"r","value":{"rows":[],"total":9007199254740993}}';
  expect(() => books.queries.books().decode(page)).toThrow(TypeError);
});

function withoutNullFields(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutNullFields);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== null).map(([k, v]) => [k, withoutNullFields(v)]));
}

for (const [kit, path] of [
  [books, 'reading.books/expected'], [notes, 'notes'],
  [podcasts, 'listening.podcasts.expected'], [saved, 'reading.saved'],
] as const) {
  test(kit.namespace + ' decodes historical query fixtures', async () => {
    const data = await fixture('0.3/' + path + '.json');
    const aliases: Record<string, string> = {position: 'getPosition', episode: 'getEpisode', queue: 'getQueue'};
    for (const row of data.queries ?? data) {
      const name = row.name ?? row.query;
      const make = kit.queries[(aliases[name] ?? name) as keyof typeof kit.queries];
      const args = row.args ?? row.arguments ?? {};
      const query = make(args);
      expect(withoutNullFields(JSON.parse(query.argumentsJson))).toEqual(withoutNullFields(args));
      const raw = JSON.stringify(row.result ?? row.expected);
      const value = query.decode(raw);
      expect(query.decode(JSON.stringify(value))).toEqual(value);
      // Decoding drops optional fields given as null; nothing else may change.
      if ('revision' in value) expect(withoutNullFields(value)).toEqual(withoutNullFields(JSON.parse(raw)));
    }
  });
}

test('query decoders reject malformed rows and retain core failure reasons', () => {
  const query = books.queries.books();
  expect(() => query.decode('{"revision":"r","value":{"rows":[{}],"total":1}}')).toThrow(TypeError);
  expect(query.decode('{"value":{"ok":false,"reason":"staleCursor"}}')).toEqual({outcome: 'staleCursor'});
});

const kits = {[books.namespace]: books, [notes.namespace]: notes, [podcasts.namespace]: podcasts, [saved.namespace]: saved};
type Case = {name: string; namespace: string; query: string; args: unknown; result?: unknown; normalized?: unknown; text?: string};
function decoder(row: Case) {
  const queries = kits[row.namespace].queries as Record<string, (args: unknown) => {decode: (text: string) => unknown}>;
  return queries[row.query](row.args);
}

test('shared value fixtures decode to the same normalised JSON value', async () => {
  const {accepted, rejected} = await fixture('domain-kits/values.json') as {accepted: Case[]; rejected: Case[]};
  for (const row of accepted) {
    const value = decoder(row).decode(JSON.stringify(row.result));
    expect(JSON.parse(JSON.stringify(value))).toEqual(row.normalized ?? row.result);
  }
  for (const row of rejected) expect(() => decoder(row).decode(row.text as string)).toThrow(TypeError);
});

test('every enum case decodes and an unknown case is refused', async () => {
  const enums = await fixture('domain-kits/enums.json') as Record<string, Record<string, string[]>>;
  for (const [namespace, types] of Object.entries(enums)) {
    const kit = kits[namespace] as unknown as Record<string, (value: unknown) => unknown>;
    for (const [name, values] of Object.entries(types)) {
      for (const value of values) expect(kit[name](value)).toBe(value);
      expect(() => kit[name]('notACase')).toThrow(TypeError);
    }
  }
});

test('commands and queries are read at construction, so unencodable values are refused', () => {
  for (const fraction of [Infinity, -Infinity, NaN]) {
    expect(() => books.Position({id: 'b', fraction})).toThrow(TypeError);
    expect(() => books.commands.position({id: 'b', fraction})).toThrow(TypeError);
  }
  expect(() => books.queries.books({limit: 1.5})).toThrow(TypeError);
  expect(() => saved.queries.sources({item: 'item'} as saved.SourcesQuery)).toThrow(TypeError);
  // Open JSON (here an unknown field) must survive JSON.stringify unchanged.
  const cycle: Record<string, unknown> = {};
  cycle.self = cycle;
  for (const extra of [() => 1, 1n, Symbol('s'), NaN, [1, , 2], cycle, new Date(0), new Map(), {deep: [Infinity]}]) {
    expect(() => books.commands.addBook({id: 'b', title: 'T', creator: 'W', extra})).toThrow(TypeError);
  }
  const added = books.commands.addBook({id: 'b', title: 'T', creator: 'W', extra: undefined, nested: {kept: [1, null]}});
  expect(JSON.parse(added.payloadJson)).toEqual({id: 'b', title: 'T', creator: 'W', nested: {kept: [1, null]}});
});

test('an optional field given as null or undefined is absent, except a nullable patch field', () => {
  const row = {id: 'b', title: 'T', creator: 'W', fraction: 0.5, status: 'reading', noteCount: 0, conflictCount: 0,
    revision: 'r', isbn: null, page: undefined};
  expect(books.BookRow(row)).toEqual({id: 'b', title: 'T', creator: 'W', fraction: 0.5, status: 'reading',
    noteCount: 0, conflictCount: 0, revision: 'r'});
  // `isbn` is a nullable patch field on addBook: null clears it and is sent.
  expect(JSON.parse(books.commands.addBook({id: 'b', title: 'T', creator: 'W', isbn: null}).payloadJson))
    .toEqual({id: 'b', title: 'T', creator: 'W', isbn: null});
  // `reread` is optional but not nullable on setPlan: null reads as absent.
  expect(JSON.parse(books.commands.setPlan({id: 'b', status: 'reading', reread: null} as never).payloadJson))
    .toEqual({id: 'b', status: 'reading'});
  expect(JSON.parse(books.queries.books({cursor: undefined}).argumentsJson)).toEqual({});
  const page = books.queries.books().decode('{"revision":"r","value":{"rows":[],"next":null,"total":0}}');
  expect(page).toEqual({revision: 'r', value: {rows: [], total: 0}});
});
