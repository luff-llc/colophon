// The named acts of a library's law (docs/colophon-0.7-acts.md) from the session: previewed, then done by the owner key.
import { beforeAll, expect, test } from 'bun:test';
import { init } from '../src/session/index.js';
import { Device } from './support.ts';

beforeAll(async () => { await init(); });

test('a named act is previewed, then done by the owner key', async () => {
  const first = await Device.make();
  try {
    await first.session.create();
    const add = { name: 'reader', holder: { key: 'k-agent' }, scope: { notes: 'read' }, expires: 4102444800, sessions: false };
    expect(await first.session.previewAct('agent.add', add)).toContain('notes.read');
    await first.session.performAct('agent.add', add);
    // In force now: adding it again is refused, and removing it takes the reading away.
    await expect(first.session.previewAct('agent.add', add)).rejects.toThrow();
    expect(await first.session.previewAct('agent.remove', { name: 'reader' })).toContain('notes.read');
    await first.session.performAct('agent.remove', { name: 'reader' });
    await expect(first.session.performAct('app.default', {})).rejects.toThrow();
  } finally { first.close(); }
});
