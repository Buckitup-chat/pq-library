import { describe, expect, it } from 'vitest';
import {
	INSERT_ONLY, KEYRING_DETACHED, OVER_DETACHED, PERSONA_MIGRATION, insertGuardBlocks, planKeyringCopyRestore, planKeyringSnapshotRestore,
	type KeyringEntry, type KeyringView,
} from '@buckitup/pq-client/keyring';

// The planners take entries the caller checked: their keys play no part here.
const entry = (label: string, persona?: KeyringEntry['persona']) =>
	({ label, server: '', card: { name: label }, keys: {}, added_at: 1, ...(persona ? { persona } : {}) }) as unknown as KeyringEntry;
const checkedOf = (entries: Record<string, KeyringEntry>, damaged: Record<string, string> = {}) => ({
	entries: new Map(Object.entries(entries)),
	views: [...Object.keys(entries), ...Object.keys(damaged)].map((userHash) => ({ userHash, ...(damaged[userHash] ? { damaged: damaged[userHash] } : {}) }) as unknown as KeyringView),
});

describe('a keyring copy written back to the server\'s record', () => {
	it('restores only what the record holds nothing of, with the copy\'s tombstones and migration records of what it lacks', () => {
		const record = {
			entries: { held: entry('Held'), gone: null }, [KEYRING_DETACHED]: { tomb: { detached_at: 5 } }, [PERSONA_MIGRATION]: { 3: 'v1.3' },
		};
		const copy = {
			[KEYRING_DETACHED]: { lost: { detached_at: 4 }, tomb: { detached_at: 2 }, held: { detached_at: 1 } },
			[PERSONA_MIGRATION]: { 3: 'v1.3', 6: 'v1.6' },
		};
		const copyEntries = new Map(Object.entries({
			held: entry('Held, older'), gone: entry('Gone'), tomb: entry('Tomb'), fresh: entry('Fresh'),
			'v1.3': entry('Moved', { index: 3 }), 'v2.3': entry('Second', { index: 3, version: 2 }),
		}));
		const plan = planKeyringCopyRestore(record, copy, copyEntries);
		expect(Object.keys(plan.restore).sort()).toEqual(['fresh', 'v2.3']);
		expect(plan.detached).toEqual({ lost: { detached_at: 4 } });
		expect(plan.migrated).toEqual({ 6: 'v1.6' });
		expect(plan.patch?.[INSERT_ONLY]).toMatchObject({
			[KEYRING_DETACHED]: { lost: { entries: 'lost' } }, [PERSONA_MIGRATION]: { 6: {} },
			entries: { fresh: { [KEYRING_DETACHED]: 'fresh' }, 'v2.3': { [KEYRING_DETACHED]: 'v2.3' } },
		});
	});

	it('writes nothing to a record that already holds all of the copy, and writes the whole copy where the server holds none', () => {
		const copy = { entries: { a: entry('A') }, [KEYRING_DETACHED]: { b: { detached_at: 3 } } };
		expect(planKeyringCopyRestore(copy, copy, new Map([['a', entry('A')]])).patch).toBeNull();
		const plan = planKeyringCopyRestore(null, copy, new Map([['a', entry('A')]]));
		expect(Object.keys(plan.restore)).toEqual(['a']);
		expect(plan.detached).toEqual({ b: { detached_at: 3 } });
	});
});

describe('a backup file\'s keyring snapshot merged into the server\'s record', () => {
	const takenAt = 100;
	it('keeps what the record holds, writes over a detach older than the snapshot, and skips a newer one, a recorded move, the owner and damage', () => {
		const record = {
			entries: { held: entry('Held'), oldDetach: null, newDetach: null, bare: null },
			[KEYRING_DETACHED]: { oldDetach: { detached_at: 50 }, newDetach: { detached_at: 100 } },
			[PERSONA_MIGRATION]: { 2: 'v1.2' },
		};
		const entries = {
			held: entry('Held'), oldDetach: entry('Old'), newDetach: entry('New'), bare: entry('Bare'), owner: entry('Owner'),
			'v1.2': entry('Moved', { index: 2 }), 'v2.2': entry('Second', { index: 2, version: 2 }), fresh: entry('Fresh'),
		};
		const plan = planKeyringSnapshotRestore(record, { entries, taken_at: takenAt }, checkedOf(entries, { broken: 'bad keys' }), 'owner');
		expect(Object.keys(plan.restore).sort()).toEqual(['fresh', 'oldDetach', 'v2.2']);
		expect(plan.overDetached).toEqual({ oldDetach: 50 });
		expect(plan.kept).toEqual(['held']);
		expect(plan.skipped).toEqual([
			{ userHash: 'broken', reason: 'invalid', detail: 'bad keys' },
			{ userHash: 'newDetach', reason: 'detached' },
			{ userHash: 'bare', reason: 'detached' },
			{ userHash: 'owner', reason: 'invalid', detail: 'It is this account itself.' },
			{ userHash: 'v1.2', reason: 'recorded' },
		]);
		expect(plan.patch?.[INSERT_ONLY]).toEqual({ entries: {
			oldDetach: { [OVER_DETACHED]: '50' }, 'v2.2': { [KEYRING_DETACHED]: 'v2.2' }, fresh: { [KEYRING_DETACHED]: 'fresh' },
		} });
		// a snapshot carries no tombstone and no migration record
		expect(plan.patch).not.toHaveProperty(KEYRING_DETACHED);
		expect(plan.patch).not.toHaveProperty(PERSONA_MIGRATION);
	});

	it('differs from a copy\'s write-back over a tombstone: a copy never restores over it, a snapshot taken after it does', () => {
		const record = { entries: { b: null }, [KEYRING_DETACHED]: { b: { detached_at: 50 } } };
		expect(planKeyringCopyRestore(record, {}, new Map([['b', entry('B')]])).patch).toBeNull();
		const entries = { b: entry('B') };
		expect(Object.keys(planKeyringSnapshotRestore(record, { entries, taken_at: 51 }, checkedOf(entries), 'owner').restore)).toEqual(['b']);
		expect(planKeyringSnapshotRestore(record, { entries, taken_at: 50 }, checkedOf(entries), 'owner').patch).toBeNull();
	});
});

describe('an insert-only guard on the revision a patch lands on', () => {
	it('holds an entry back where anything stands under it, a detach\'s null included, or where its other map holds the key', () => {
		expect(insertGuardBlocks({ entries: {} }, 'entries', 'a', { [KEYRING_DETACHED]: 'a' })).toBe(false);
		expect(insertGuardBlocks({ entries: { a: null } }, 'entries', 'a', { [KEYRING_DETACHED]: 'a' })).toBe(true);
		expect(insertGuardBlocks({ [KEYRING_DETACHED]: { a: { detached_at: 1 } } }, 'entries', 'a', { [KEYRING_DETACHED]: 'a' })).toBe(true);
		expect(insertGuardBlocks({ [PERSONA_MIGRATION]: { 3: 'x' } }, 'entries', 'a', { [PERSONA_MIGRATION]: '3' })).toBe(true);
		expect(insertGuardBlocks(null, 'entries', 'a', { [PERSONA_MIGRATION]: '3' })).toBe(false);
	});

	it('lets an entry over a detach only while the tombstone reads its detached_at and no live entry stands', () => {
		const guard = { [OVER_DETACHED]: '50' };
		const base = (at: number, held: unknown) => ({ entries: { a: held }, [KEYRING_DETACHED]: { a: { detached_at: at } } });
		expect(insertGuardBlocks(base(50, null), 'entries', 'a', guard)).toBe(false);
		expect(insertGuardBlocks(base(60, null), 'entries', 'a', guard)).toBe(true);
		expect(insertGuardBlocks(base(50, entry('A')), 'entries', 'a', guard)).toBe(true);
		expect(insertGuardBlocks({ entries: {} }, 'entries', 'a', guard)).toBe(true);
	});
});
