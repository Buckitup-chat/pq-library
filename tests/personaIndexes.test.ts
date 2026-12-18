// One index space for personas v1 and v2: an index is free only when the
// list, the keyring and the cards of both versions leave it free, and a scan
// of the cards finds a persona of either version, with its version.
import { describe, it, expect } from 'vitest';
import {
	lowestFreePersonaIndex, scanPersonaCards, scanPersonaCardsByVersion, PersonaReadUnavailableError,
	type PersonaCardRead, type PersonaVersion,
} from '@buckitup/pq-client/personas';
import type { UserCardRow } from '@buckitup/pq-client/types';

const hashOf = (index: number, version: PersonaVersion) => `v${version}.${index}`;
const both = (index: number) => [hashOf(index, 1), hashOf(index, 2)];
const cards = (held: Record<string, PersonaCardRead['kind'] | { name: string; verified?: boolean }>) => {
	const reads: string[] = [];
	const readCard = async (userHash: string): Promise<PersonaCardRead> => {
		reads.push(userHash);
		const card = held[userHash] ?? 'absent';
		if (card === 'absent') return { kind: 'absent' };
		if (card === 'unavailable') return { kind: 'unavailable', error: new Error('no answer') };
		const { name, verified = true } = card as { name: string; verified?: boolean };
		return { kind: 'found', row: { user_hash: userHash, name, deleted_flag: false } as unknown as UserCardRow, verified };
	};
	return { readCard, reads };
};

describe('the lowest free persona index across versions', () => {
	it('skips an index listed or reserved, and one whose card of either version is published', async () => {
		const { readCard } = cards({ 'v1.1': { name: 'Old' }, 'v2.2': { name: 'New' } });
		expect(await lowestFreePersonaIndex(new Set([0]), both, readCard)).toBe(3);
	});

	it('still takes one hash per index, as for v1 alone', async () => {
		const { readCard, reads } = cards({ 'v1.0': { name: 'Old' } });
		expect(await lowestFreePersonaIndex(new Set(), (i) => hashOf(i, 1), readCard)).toBe(1);
		expect(reads).toEqual(['v1.0', 'v1.1']);
	});

	it('creates nothing when either version\'s card cannot be read', async () => {
		const { readCard } = cards({ 'v2.0': 'unavailable' });
		await expect(lowestFreePersonaIndex(new Set(), both, readCard)).rejects.toBeInstanceOf(PersonaReadUnavailableError);
	});
});

describe('the card scan across versions', () => {
	it('finds personas of both versions with their version, counting an index absent only when no version has a card', async () => {
		const { readCard } = cards({ 'v1.0': { name: 'Work' }, 'v2.1': { name: 'Home' }, 'v2.7': { name: 'Far' }, 'v1.2': { name: 'Forged', verified: false } });
		const scan = await scanPersonaCardsByVersion(hashOf, readCard);
		expect(scan.complete).toBe(true);
		expect(scan.found).toEqual([{ index: 0, name: 'Work', version: 1 }, { index: 1, name: 'Home', version: 2 }, { index: 7, name: 'Far', version: 2 }]);
	});

	it('finds both versions of one index when each has a verified card', async () => {
		const { readCard } = cards({ 'v1.0': { name: 'Work' }, 'v2.0': { name: 'Home' } });
		const scan = await scanPersonaCardsByVersion(hashOf, readCard);
		expect(scan.complete).toBe(true);
		expect(scan.found).toEqual([{ index: 0, name: 'Work', version: 1 }, { index: 0, name: 'Home', version: 2 }]);
	});

	it('says it is incomplete when a read gets no answer', async () => {
		const { readCard } = cards({ 'v2.0': { name: 'Home' }, 'v1.1': 'unavailable' });
		const scan = await scanPersonaCardsByVersion(hashOf, readCard);
		expect(scan).toEqual({ found: [{ index: 0, name: 'Home', version: 2 }], complete: false });
	});

	it('leaves the v1 scan as it was', async () => {
		const { readCard } = cards({ 'v1.0': { name: 'Work' }, 'v2.1': { name: 'Home' } });
		expect(await scanPersonaCards((i) => hashOf(i, 1), readCard)).toEqual({ found: new Map([[0, 'Work']]), complete: true });
	});
});
