// The SDK decisions about personas made from reads alone:
// which index is free, and what a scan of the server's cards recovers.
// Reads are scripted per index, so every rule is checked at its edge.
import { describe, it, expect } from 'vitest';
import { lowestFreePersonaIndex as lowestFreeIndex, scanPersonaCards, personaEntriesOf as entriesOf, PersonaReadUnavailableError, type PersonaCardRead as CardRead } from '@buckitup/pq-client/personas';
import type { UserCardRow } from '@buckitup/pq-client/types';

const hashOf = (index: number) => `u_persona_${index}`;
const indexOf = (hash: string) => Number(hash.slice('u_persona_'.length));
const card = (name: string, { verified = true, deleted = false } = {}): CardRead =>
	({ kind: 'found', verified, row: { user_hash: '', name, deleted_flag: deleted } as unknown as UserCardRow });
const ABSENT: CardRead = { kind: 'absent' };
const UNAVAILABLE: CardRead = { kind: 'unavailable', error: new TypeError('Failed to fetch') };

/** Reads that answer per index, `rest` beyond the script, and remember what was asked. */
const scripted = (answers: Record<number, CardRead>, rest: CardRead = ABSENT) => {
	const asked: number[] = [];
	const read = async (hash: string) => {
		const index = indexOf(hash);
		asked.push(index);
		return answers[index] ?? rest;
	};
	return { read, asked };
};

describe('the lowest free index', () => {
	it('is free in both the slot and the server\'s cards', async () => {
		const { read, asked } = scripted({ 1: card('on another device'), 3: card('not ours', { verified: false }) });
		expect(await lowestFreeIndex(new Set([0, 2]), hashOf, read)).toBe(4);
		// a listed index needs no read; a card of any kind takes its index
		expect(asked).toEqual([1, 3, 4]);
	});

	it('counts a deleted card as taken', async () => {
		const { read } = scripted({ 0: card('gone', { deleted: true }) });
		expect(await lowestFreeIndex(new Set(), hashOf, read)).toBe(1);
	});

	it('is never decided on a read with no answer', async () => {
		const { read } = scripted({ 1: UNAVAILABLE });
		await expect(lowestFreeIndex(new Set([0]), hashOf, read)).rejects.toBeInstanceOf(PersonaReadUnavailableError);
	});
});

describe('a scan of the server\'s cards', () => {
	it('stops after five confirmed absences in a row', async () => {
		const { read, asked } = scripted({ 0: card('Work'), 6: card('Too far') });
		const scan = await scanPersonaCards(hashOf, read);
		expect(scan).toEqual({ found: new Map([[0, 'Work']]), complete: true });
		expect(asked).toEqual([0, 1, 2, 3, 4, 5]);
	});

	it('reaches a persona after four absences, and counts the run again from it', async () => {
		const { read, asked } = scripted({ 0: card('Work'), 5: card('Home') });
		const scan = await scanPersonaCards(hashOf, read);
		expect(scan.found).toEqual(new Map([[0, 'Work'], [5, 'Home']]));
		expect(asked.at(-1)).toBe(10);
	});

	it('leaves out a card that does not verify, without counting it as an absence', async () => {
		const { read, asked } = scripted({ 0: card('Work'), 1: card('forged', { verified: false }), 6: card('Home') });
		const scan = await scanPersonaCards(hashOf, read);
		expect(scan.found).toEqual(new Map([[0, 'Work'], [6, 'Home']]));
		expect(asked).toContain(6);
	});

	it('leaves out a deleted card', async () => {
		const { read } = scripted({ 0: card('Work', { deleted: true }) });
		expect((await scanPersonaCards(hashOf, read)).found.size).toBe(0);
	});

	it('ends inconclusive on a read with no answer: an unavailable read is no absence', async () => {
		const { read, asked } = scripted({ 0: card('Work'), 2: UNAVAILABLE });
		const scan = await scanPersonaCards(hashOf, read);
		expect(scan).toEqual({ found: new Map([[0, 'Work']]), complete: false });
		expect(asked).toEqual([0, 1, 2]);
	});
});

describe('the slot\'s entries', () => {
	it('keep only well-formed entries under persona indexes', () => {
		const entries = entriesOf({ personas: {
			0: { name: 'Work', created_at: 1 },
			1: { name: 'Hidden', created_at: 2, hidden: true },
			'01': { name: 'not an index', created_at: 3 },
			'-1': { name: 'negative', created_at: 4 },
			2: { name: 7, created_at: 5 },
		} });
		expect([...entries]).toEqual([[0, { name: 'Work', created_at: 1 }], [1, { name: 'Hidden', created_at: 2, hidden: true }]]);
		expect(entriesOf(null).size).toBe(0);
		expect(entriesOf({ personas: [] }).size).toBe(0);
	});
});
