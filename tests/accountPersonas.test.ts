import { describe, expect, it } from 'vitest';
import { listAccountPersonas } from '@buckitup/pq-client/identitySet';
import { KEYRING_DETACHED, PERSONA_MIGRATION, type KeyringEntry } from '@buckitup/pq-client/keyring';
import type { PersonaEntry } from '@buckitup/pq-client/personas';

// The listing reads entries whose lineage the caller checked: their keys play no part here.
const entry = (label: string, persona: KeyringEntry['persona'], added_at = 7): KeyringEntry =>
	({ label, server: '', card: { name: `${label} card` }, keys: {}, added_at, persona }) as unknown as KeyringEntry;
const v1 = (index: number) => `v1.${index}`;
const v2 = (index: number) => `v2.${index}`;
const legacyOf = (entries: Record<number, PersonaEntry>) => new Map(Object.entries(entries).map(([k, v]) => [Number(k), v]));
const summary = (list: ReturnType<typeof listAccountPersonas>) =>
	[...list.personas.values()].map((p) => [p.userHash, p.name, p.hidden, p.legacy ? 'legacy' : 'keyring', !!p.entry]);

describe('an account\'s personas from its legacy slot and keyring', () => {
	const legacy = legacyOf({ 0: { name: 'Work', created_at: 1 }, 1: { name: 'Home', created_at: 2, hidden: true } });

	it('lists a recorded move from the keyring in either mode: its name and hidden state are the entry\'s', () => {
		const entries = new Map([[v1(1), entry('Renamed', { index: 1 })]]);
		const record = { entries: Object.fromEntries(entries), [PERSONA_MIGRATION]: { 1: v1(1) } };
		for (const unrecordedMove of ['legacy', 'keyring'] as const) {
			const list = listAccountPersonas({ legacy, entries, record, v1Hash: v1, unrecordedMove });
			expect(summary(list)).toEqual([[v1(1), 'Renamed', false, 'keyring', true], [v1(0), 'Work', false, 'legacy', false]]);
		}
	});

	it('lists a move written but not recorded from the mode it is asked: the legacy slot, its entry beside it, or the entry', () => {
		const entries = new Map([[v1(1), entry('Renamed', { index: 1 })]]);
		const record = { entries: Object.fromEntries(entries) };
		const fromLegacy = listAccountPersonas({ legacy, entries, record, v1Hash: v1, unrecordedMove: 'legacy' });
		expect(fromLegacy.personas.get(v1(1))).toMatchObject({ name: 'Home', hidden: true, created_at: 2, version: 1, legacy: { name: 'Home' }, entry: { label: 'Renamed' } });
		const fromKeyring = listAccountPersonas({ legacy, entries, record, v1Hash: v1, unrecordedMove: 'keyring' });
		expect(fromKeyring.personas.get(v1(1))).toMatchObject({ name: 'Renamed', hidden: false, created_at: 7, legacy: null });
	});

	it('leaves out a recorded move whose entry was detached or removed, keeps its index reserved, and lists the slot as it is without a record', () => {
		const record = { entries: { [v1(1)]: null }, [KEYRING_DETACHED]: { [v1(1)]: { detached_at: 5 } }, [PERSONA_MIGRATION]: { 1: v1(1) } };
		const ended = listAccountPersonas({ legacy, entries: new Map(), record, v1Hash: v1, unrecordedMove: 'legacy' });
		expect([...ended.personas.keys()]).toEqual([v1(0)]);
		expect([...ended.reserved]).toEqual([1]);
		expect([...ended.byIndex]).toEqual([[0, v1(0)]]);
		const unproven = listAccountPersonas({ legacy, entries: new Map(), record: undefined, v1Hash: v1, unrecordedMove: 'keyring' });
		expect([...unproven.personas.keys()]).toEqual([v1(0), v1(1)]);
		expect([...unproven.reserved]).toEqual([]);
	});

	it('lists a v1 and a v2 persona of one index as two identities, the index given to the one the legacy slot lists', () => {
		const entries = new Map([[v2(0), entry('Home v2', { index: 0, version: 2 })], [v1(0), entry('Work moved', { index: 0 })]]);
		const record = { entries: Object.fromEntries(entries), [PERSONA_MIGRATION]: { 0: v1(0) } };
		const list = listAccountPersonas({ legacy: legacyOf({ 0: { name: 'Work', created_at: 1 } }), entries, record, v1Hash: v1, unrecordedMove: 'legacy' });
		expect([...list.personas.values()].map((p) => [p.userHash, p.index, p.version])).toEqual([[v2(0), 0, 2], [v1(0), 0, 1]]);
		expect(list.byIndex.get(0)).toBe(v1(0));
		expect([...list.reserved]).toEqual([0]);
		// without the legacy slot, the keyring's last entry at the index
		const keyringOnly = listAccountPersonas({ legacy: null, entries: new Map([...entries].reverse()), record, v1Hash: v1, unrecordedMove: 'legacy' });
		expect(keyringOnly.byIndex.get(0)).toBe(v2(0));
	});
});
