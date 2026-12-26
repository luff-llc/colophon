// The named acts of a library's law (docs/colophon-0.7-acts.md) from the session: previewed, then done by the owner key.
import { beforeAll, expect, test } from 'bun:test';
import { init } from '../src/session/index.js';
import { admitted, Device, note } from './support.ts';

beforeAll(async () => { await init(); });

test('a named act is previewed, then done by the owner key', async () => {
  const first = await Device.make();
  try {
    await first.session.create();
    const add = { name: 'reader', holder: { key: 'a'.repeat(32) }, scope: { notes: 'read' }, expires: 4102444800, sessions: false };
    expect(await first.session.previewAct('agent.add', add)).toContain('notes.read');
    await first.session.performAct('agent.add', add);
    // In force now: adding it again is refused, and removing it takes the reading away.
    await expect(first.session.previewAct('agent.add', add)).rejects.toThrow();
    expect(await first.session.previewAct('agent.remove', { name: 'reader' })).toContain('notes.read');
    await first.session.performAct('agent.remove', { name: 'reader' });
    await expect(first.session.performAct('app.default', {})).rejects.toThrow();
  } finally { first.close(); }
});

test('an act the core refuses leaves the session as it was', async () => {
  const first = await Device.make();
  try {
    await first.session.create();
    const nobody = { member: '0'.repeat(64), records: [{ namespace: 'notes', access: 'read' }] };
    const refused = await first.session.performAct('member.access', nobody).then(() => undefined, (error: unknown) => error);
    expect(refused).toMatchObject({ code: 'invalidCommand', cause: { kind: 'Malformed' } });
    expect((refused as Error).message).toBe(((refused as Error).cause as { detail: string }).detail);
    // The sync that follows a creation may be running.
    expect(['ready', 'refreshing']).toContain(first.session.phase.kind);
    await note(first.session, 'after');
    expect(await admitted(first.session)).toBe(1);
  } finally { first.close(); }
});
