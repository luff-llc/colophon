import { expect, test } from 'bun:test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { addFolderNoise } from './folder.js';
import { rollback } from './attacks/rollback.js';
import { withhold } from './attacks/withhold.js';

test('folder noise creates five distinct files per run without replacing existing bytes', async () => {
  const root = await mkdtemp(join(tmpdir(), 'colophon-folder-'));
  try {
    const first = await addFolderNoise(root);
    const second = await addFolderNoise(root);
    expect(new Set([...first, ...second]).size).toBe(10);
    for (const path of first) expect(await readFile(join(root, path), 'utf8')).toBe('unrelated folder file\n');
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('withholding leaves an empty page alone and only matches authority reads', async () => {
  expect(withhold.matches('POST', '/authority')).toBe(false);
  expect(withhold.matches('GET', '/pending')).toBe(false);
  expect(await withhold.transform(Response.json({ entries: [] }))).toBeUndefined();
});

test('rollback replays exact bytes only after the head changes', async () => {
  const mode = rollback();
  const old = '{ "body": "opaque" }';
  expect(await mode.transform(new Response(old))).toBeUndefined();
  expect(await mode.transform(new Response(old))).toBeUndefined();
  expect(await (await mode.transform(new Response('{}'))).text()).toBe(old);
});
