import { beforeAll, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { agentRule, init, isAccountFault } from '../src/session/index.js';

const area = JSON.parse(readFileSync(new URL('../../crates/colophon-agent/conformance/area-reading.json', import.meta.url).pathname, 'utf8')) as object;
beforeAll(() => init());

describe('agentRule', () => {
  test('takes and gives values', () => {
    const pressed = agentRule('press', { area, by: 'agent', action: 'show_links', input: { links: [{ url: 'https://example.com' }] } });
    expect(pressed).toMatchObject({ ok: true, step: { control: 'links.list', does: 'draft' } });
    const refused = agentRule('press', { area, by: 'agent', action: 'open_app' });
    expect(refused).toEqual({ ok: false, why: 'personOnly' });
    expect(agentRule('outcome', { changes: {} })).toBe('nothing');
  });

  test('one yes holds for all or for none', () => {
    const kinds = [{ name: 'item', version: 1, merge: 'fields', fields: { count: { type: 'integer' }, removed: { type: 'boolean' } }, required: [] }];
    const offer = (count: number) => ({ form: 'offer', kind: 'item', id: 'milk', label: `Milk: ${count}`, set: { count }, was: { count: 3 } });
    const changes = { 0: offer(4), 1: offer(5) };
    const records = { item: { milk: { count: 3 } } };
    const made = agentRule('changesCard', { id: 'r1', changes, kinds, touch: { item: ['count'] } });
    if (!made.ok) throw new Error(made.why);
    expect(made.card.items?.map(i => i.ticked)).toEqual([true, false]);
    expect(agentRule('accept', { card: made.card, changes, kinds, records, ticked: ['0', '1'] })).toEqual({ ok: false, why: 'clash', place: '1' });
    expect(agentRule('accept', { card: made.card, changes, kinds, records, ticked: ['1'] })).toEqual({ ok: true, places: ['1'], lasting: [] });
    expect(agentRule('take', { changes, place: '1', records, kinds })).toEqual([{ kind: 'item', fields: { id: 'milk', count: 5 } }]);
  });

  test('refuses what is no input', () => {
    let fault: unknown;
    try { agentRule('sudo', {}); } catch (error) { fault = error; }
    expect(isAccountFault(fault)).toBe(true);
  });
});
