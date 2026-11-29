import { expect, test } from 'bun:test';
import * as books from '../src/books/index.js';
import * as notes from '../src/notes/index.js';
import * as podcasts from '../src/podcasts/index.js';
import * as saved from '../src/saved/index.js';

async function fixture(path: string) {
  return Bun.file(new URL('../../conformance/' + path, import.meta.url)).json();
}

test('all four command encoders preserve the shared Swift payloads', async () => {
  const vectors = await fixture('domain-kits/commands.json');
  const commands = [
    books.commands.addBook(books.AddBook(vectors[books.namespace].payload)),
    notes.commands.createNotebook(notes.CreateNotebook(vectors[notes.namespace].payload)),
    podcasts.commands.follow(podcasts.Follow(vectors[podcasts.namespace].payload)),
    saved.commands.capture(saved.Capture(vectors[saved.namespace].payload)),
  ];
  for (const {namespace, kind, payloadJson} of commands) {
    expect({kind, payload: JSON.parse(payloadJson)}).toEqual(vectors[namespace]);
  }
});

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
      expect(JSON.parse(query.argumentsJson)).toEqual(args);
      const raw = JSON.stringify(row.result ?? row.expected);
      const value = query.decode(raw);
      expect(query.decode(JSON.stringify(value))).toEqual(value);
      if ('revision' in value) expect(value).toEqual(JSON.parse(raw));
    }
  });
}

test('query decoders reject malformed rows and retain core failure reasons', () => {
  const query = books.queries.books();
  expect(() => query.decode('{"revision":"r","value":{"rows":[{}],"total":1}}')).toThrow();
  expect(query.decode('{"value":{"ok":false,"reason":"staleCursor"}}')).toEqual({outcome: 'staleCursor'});
});
