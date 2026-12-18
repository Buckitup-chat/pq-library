import { describe, expect, it } from 'vitest';
import { bytesToHex } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import { cardKeyFields, generateIdentityKeys, wipeIdentityKeys } from '@buckitup/pq-client/identity';
import { backupAccountCardOf, backupAccountKeysFrom } from '@buckitup/pq-client/accountBackup';
import { generateAccount } from '@buckitup/pq-client/accountSeed';
import {
	INSERT_ONLY, KEYRING_DETACHED, KEYRING_SLOT, OVER_DETACHED, PERSONA_MIGRATION, keyringPatch, keyringRestorePatch, movedPersonaEnded, personaMigrationPatch, readKeyring,
	readKeyringDetached, readPersonaMigration, type KeyringDamage,
} from '@buckitup/pq-client/keyring';
import { toBase64 } from '@buckitup/pq-client/signature';
import { accountPersonas, accountPersonasV2, derivePersonaV2, type PersonaVersion } from '@buckitup/pq-client/personas';

const account = () => {
	const raw = generateIdentityKeys();
	const entry = {
		label: 'Other', server: 'https://other.example', added_at: 1,
		card: backupAccountCardOf({ ...cardKeyFields(raw), name: 'Other' }),
		keys: {
			sign_skey: toBase64(raw.signSkey), crypt_skey: toBase64(raw.cryptSkey),
			contact_skey: bytesToHex(raw.contactSkey), evm_skey: bytesToHex(secp.utils.randomPrivateKey()),
		},
	};
	wipeIdentityKeys(raw);
	return entry;
};
/** An account with a seed: what a v2 persona's entry is. */
const seededAccount = () => {
	const seeded = generateAccount();
	return {
		label: 'Seeded', server: 'https://other.example', added_at: 1,
		card: backupAccountCardOf({ ...cardKeyFields(seeded), name: 'Seeded' }),
		keys: backupAccountKeysFrom(seeded),
	};
};
const describeDamage = (damage: KeyringDamage) => damage.kind;

describe('portable keyring records', () => {
	it('uses the named keyed slot patch', () => {
		const entry = account();
		expect(KEYRING_SLOT).toBe('keyring');
		expect(keyringPatch({ [entry.card.user_hash]: entry })).toEqual({ $keyed: ['entries'], entries: { [entry.card.user_hash]: entry } });
	});

	it('admits valid keys but never includes them in the view', () => {
		const entry = account();
		const result = readKeyring({ entries: { [entry.card.user_hash]: entry } }, describeDamage);
		expect(result.entries.get(entry.card.user_hash)).toEqual(entry);
		expect(result.views).toEqual([{ userHash: entry.card.user_hash, label: 'Other', name: 'Other', server: entry.server, added_at: 1, noGuardianKeys: true }]);
		expect(JSON.stringify(result.views)).not.toContain('sign_skey');
	});

	it('ignores a detached entry and lists bad entries without admitting their keys', () => {
		const entry = account();
		const wrong = 'u_' + '0'.repeat(128);
		const result = readKeyring({ entries: { [entry.card.user_hash]: null, [wrong]: entry } }, describeDamage);
		expect(result.entries.size).toBe(0);
		expect(result.views).toEqual([{ userHash: wrong, label: 'Other', name: 'Other', server: entry.server, added_at: 1, damaged: 'stored-under-other-account' }]);
	});

	it('rejects malformed guardian seeds before field selection', () => {
		const entry = account();
		const invalid = { ...entry, keys: { ...entry.keys, meta_seed: 123 } };
		const result = readKeyring({ entries: { [entry.card.user_hash]: invalid } }, describeDamage);
		expect(result.entries.size).toBe(0);
		expect(result.views[0].damaged).toBe('meta_seed');
	});

	it('keeps an entry seed it has checked, and lists an entry whose seed does not derive its keys as damaged', () => {
		const seeded = generateAccount();
		const entry = {
			label: 'Seeded', server: 'https://other.example', added_at: 2,
			card: backupAccountCardOf({ ...cardKeyFields(seeded), name: 'Seeded' }),
			keys: backupAccountKeysFrom(seeded),
		};
		const userHash = entry.card.user_hash;
		const kept = readKeyring({ entries: { [userHash]: entry } }, describeDamage);
		expect(kept.entries.get(userHash)?.keys.account_seed).toBe(bytesToHex(seeded.accountSeed));
		expect(kept.views[0].damaged).toBeUndefined();

		const foreign = { ...entry, keys: { ...entry.keys, account_seed: bytesToHex(generateAccount().accountSeed) } };
		const damaged = readKeyring({ entries: { [userHash]: foreign } }, describeDamage);
		expect(damaged.entries.size).toBe(0);
		expect(damaged.views[0].damaged).toBe('account_seed_mismatch');

		const { meta_seed: _meta, ...withoutMeta } = entry.keys;
		for (const [keys, damage] of [
			[withoutMeta, 'missing'],
			[{ ...entry.keys, account_seed: null }, 'account_seed'],
			[{ ...entry.keys, account_seed: '' }, 'account_seed'],
		] as const) {
			const result = readKeyring({ entries: { [userHash]: { ...entry, keys } } }, describeDamage);
			expect(result.entries.size).toBe(0);
			expect(result.views[0].damaged).toBe(damage);
		}
	});

	it('still admits a seedless entry, and refuses a null seed beside seedless keys', () => {
		const entry = account();
		const userHash = entry.card.user_hash;
		expect(readKeyring({ entries: { [userHash]: entry } }, describeDamage).entries.size).toBe(1);
		const nullSeed = readKeyring({ entries: { [userHash]: { ...entry, keys: { ...entry.keys, account_seed: null } } } }, describeDamage);
		expect(nullSeed.entries.size).toBe(0);
		expect(nullSeed.views[0].damaged).toBe('account_seed');
	});
});

describe('persona entries and the persona migration map', () => {
	it('keeps a well-formed persona index and hidden flag on the entry and its view', () => {
		const entry = { ...account(), persona: { index: 4, hidden: true } };
		const userHash = entry.card.user_hash;
		const result = readKeyring({ entries: { [userHash]: entry } }, describeDamage);
		expect(result.entries.get(userHash)?.persona).toEqual({ index: 4, hidden: true });
		expect(result.views[0].persona).toEqual({ index: 4, hidden: true });
		const shown = readKeyring({ entries: { [userHash]: { ...entry, persona: { index: 0, hidden: false } } } }, describeDamage);
		expect(shown.entries.get(userHash)?.persona).toEqual({ index: 0 });
	});

	it('reads malformed persona metadata as none: the entry stays an account', () => {
		const entry = account();
		const userHash = entry.card.user_hash;
		for (const persona of [{ index: -1 }, { index: 1.5 }, { index: '2' }, { index: 2 ** 32 }, { index: 1, hidden: 'yes' }, [], 'p']) {
			const result = readKeyring({ entries: { [userHash]: { ...entry, persona } } }, describeDamage);
			expect(result.entries.get(userHash)).toEqual(entry);
			expect(result.views[0]).not.toHaveProperty('persona');
		}
	});

	it('writes migrated indexes in the same keyed patch, and reads back only well-formed ones', () => {
		const entry = account();
		const userHash = entry.card.user_hash;
		expect(keyringPatch({ [userHash]: entry }, { 3: userHash })).toEqual({
			$keyed: ['entries', PERSONA_MIGRATION], entries: { [userHash]: entry }, [PERSONA_MIGRATION]: { 3: userHash },
		});
		expect(keyringPatch({}, {})).toEqual({ $keyed: ['entries'], entries: {} });
		const read = readPersonaMigration({ [PERSONA_MIGRATION]: { 0: 'u_a', 7: 'u_b', '-1': 'u_c', '01': 'u_d', x: 'u_e', 2: '', 3: 4 } });
		expect([...read]).toEqual([[0, 'u_a'], [7, 'u_b']]);
		expect(readPersonaMigration(null).size).toBe(0);
		expect(readPersonaMigration({ [PERSONA_MIGRATION]: [] }).size).toBe(0);
	});
});

describe('persona lineage checked by the keyring\'s owner', () => {
	it('lists an entry whose index does not derive its user_hash as damaged, and admits a matching one and one with no lineage', () => {
		const forged = { ...account(), persona: { index: 2 } };
		const moved = { ...account(), persona: { index: 0, hidden: true } };
		const imported = account();
		const record = { entries: { [forged.card.user_hash]: forged, [moved.card.user_hash]: moved, [imported.card.user_hash]: imported } };
		// the owner's persona 0 derives `moved`'s hash; persona 2 derives some other one
		const personaHash = (index: number) => (index === 0 ? moved.card.user_hash : 'u_' + String(index).repeat(128));
		const result = readKeyring(record, describeDamage, { personaHash });
		expect([...result.entries.keys()].sort()).toEqual([moved.card.user_hash, imported.card.user_hash].sort());
		expect(result.views.find((v) => v.userHash === forged.card.user_hash)).toMatchObject({ damaged: 'persona-lineage', persona: { index: 2 } });
		expect(result.views.find((v) => v.userHash === imported.card.user_hash)).not.toHaveProperty('damaged');
		// a reader without the owner's keys checks no lineage
		expect(readKeyring(record, describeDamage).entries.size).toBe(3);
	});
});

describe('the persona migration\'s write', () => {
	it('adds each entry only where its base holds none and has not recorded its index', () => {
		const entry = { ...account(), persona: { index: 3 } };
		const userHash = entry.card.user_hash;
		expect(personaMigrationPatch({ [userHash]: entry })).toEqual({
			$keyed: ['entries'], [INSERT_ONLY]: { entries: { [userHash]: { [PERSONA_MIGRATION]: '3' } } }, entries: { [userHash]: entry },
		});
		expect(() => personaMigrationPatch({ [userHash]: { ...entry, persona: undefined } })).toThrow(RangeError);
	});
});

describe('detach tombstones', () => {
	it('writes a detach as the null every release reads, with its tombstone, and an add clears the tombstone', () => {
		const entry = account();
		const userHash = entry.card.user_hash;
		expect(keyringPatch({ [userHash]: null }, {}, { [userHash]: { detached_at: 7 } })).toEqual({
			$keyed: ['entries', KEYRING_DETACHED], entries: { [userHash]: null }, [KEYRING_DETACHED]: { [userHash]: { detached_at: 7 } },
		});
		expect(keyringPatch({ [userHash]: entry }, { 2: 'u_x' }, { [userHash]: null })).toEqual({
			$keyed: ['entries', PERSONA_MIGRATION, KEYRING_DETACHED], entries: { [userHash]: entry }, [PERSONA_MIGRATION]: { 2: 'u_x' }, [KEYRING_DETACHED]: { [userHash]: null },
		});
		expect(keyringPatch({ [userHash]: entry })).toEqual({ $keyed: ['entries'], entries: { [userHash]: entry } });
	});

	it('reads tombstones, skipping cleared and malformed ones; readKeyring ignores the map', () => {
		const entry = account();
		const record = { entries: { [entry.card.user_hash]: entry }, [KEYRING_DETACHED]: { u_a: { detached_at: 5 }, u_b: null, u_c: { detached_at: '5' }, u_d: {} } };
		expect([...readKeyringDetached(record)]).toEqual([['u_a', 5]]);
		expect(readKeyringDetached(null).size).toBe(0);
		expect(readKeyring(record, describeDamage).views.map((v) => v.userHash)).toEqual([entry.card.user_hash]);
	});

	it('restores entries of a copy only where nothing of them stands: no entry, no tombstone, no recorded persona index', () => {
		const added = account();
		// a v1 persona: its index is what persona_migration records
		const persona = { ...account(), persona: { index: 3 } };
		const [a, p] = [added.card.user_hash, persona.card.user_hash];
		expect(keyringRestorePatch({ [a]: added, [p]: persona }, { migrated: { 1: 'u_m' }, detached: { u_gone: { detached_at: 9 } } })).toEqual({
			$keyed: ['entries', PERSONA_MIGRATION, KEYRING_DETACHED],
			entries: { [a]: added, [p]: persona },
			[PERSONA_MIGRATION]: { 1: 'u_m' },
			[KEYRING_DETACHED]: { u_gone: { detached_at: 9 } },
			[INSERT_ONLY]: { entries: { [a]: { [KEYRING_DETACHED]: a }, [p]: { [KEYRING_DETACHED]: p, [PERSONA_MIGRATION]: '3' } } },
		});
		expect(keyringRestorePatch({ [a]: added })).toEqual({
			$keyed: ['entries'], entries: { [a]: added }, [INSERT_ONLY]: { entries: { [a]: { [KEYRING_DETACHED]: a } } },
		});
	});

	it('restores over a tombstone only while the base still holds that same tombstone', () => {
		const added = account();
		const persona = { ...account(), persona: { index: 4, version: 2 as const } };
		const a = added.card.user_hash;
		const p = persona.card.user_hash;
		expect(OVER_DETACHED).toBe('$overDetached');
		expect(keyringRestorePatch({ [a]: added, [p]: persona }, { overDetached: { [a]: 1700, [p]: 1800 } })).toEqual({
			$keyed: ['entries'],
			entries: { [a]: added, [p]: persona },
			// a v2 persona: no migration record guards it (persona_migration records v1 indexes)
			[INSERT_ONLY]: { entries: { [a]: { [OVER_DETACHED]: '1700' }, [p]: { [OVER_DETACHED]: '1800' } } },
		});
	});

	it('guards a v1 persona entry by its recorded migration index, and a v2 one at the same index by nothing of it', () => {
		const v1 = { ...account(), persona: { index: 0 } };
		const v1Explicit = { ...account(), persona: { index: 0, version: 1 as const } };
		const v2 = { ...account(), persona: { index: 0, version: 2 as const } };
		const [h1, h1e, h2] = [v1, v1Explicit, v2].map((e) => e.card.user_hash);
		const patch = keyringRestorePatch({ [h1]: v1, [h1e]: v1Explicit, [h2]: v2 });
		expect(patch[INSERT_ONLY].entries).toEqual({
			[h1]: { [KEYRING_DETACHED]: h1, [PERSONA_MIGRATION]: '0' },
			[h1e]: { [KEYRING_DETACHED]: h1e, [PERSONA_MIGRATION]: '0' },
			[h2]: { [KEYRING_DETACHED]: h2 },
		});
	});
});

describe('versioned persona lineage', () => {
	it('reads an unversioned or version 1 lineage as v1, keeps version 2, and reads any other version as none', () => {
		const entry = seededAccount();
		const userHash = entry.card.user_hash;
		const read = (persona: unknown) => readKeyring({ entries: { [userHash]: { ...entry, persona } } }, describeDamage).entries.get(userHash)?.persona;
		expect(read({ index: 3 })).toEqual({ index: 3 });
		expect(read({ index: 3, version: 1 })).toEqual({ index: 3 });
		expect(read({ index: 3, version: 2, hidden: true })).toEqual({ index: 3, version: 2, hidden: true });
		expect(read({ index: 3, version: 3 })).toBeUndefined();
		expect(read({ index: 3, version: '2' })).toBeUndefined();
	});

	it('checks each entry\'s lineage under its own version', () => {
		const v1 = { ...account(), persona: { index: 0 } };
		const v2 = { ...seededAccount(), persona: { index: 0, version: 2 } };
		const crossed = { ...account(), persona: { index: 1, version: 2 } };
		const record = { entries: { [v1.card.user_hash]: v1, [v2.card.user_hash]: v2, [crossed.card.user_hash]: crossed } };
		const hashes: Record<string, string> = { '0.1': v1.card.user_hash, '0.2': v2.card.user_hash, '1.1': crossed.card.user_hash, '1.2': 'u_other' };
		const result = readKeyring(record, describeDamage, { personaHash: (index, version) => hashes[`${index}.${version}`] });
		expect([...result.entries.keys()].sort()).toEqual([v1.card.user_hash, v2.card.user_hash].sort());
		// index 1 derives `crossed` under v1, but the entry claims v2
		expect(result.views.find((v) => v.userHash === crossed.card.user_hash)?.damaged).toBe('persona-lineage');
	});

	it('lists a v2 persona entry without its account_seed as damaged, and admits it with the seed', () => {
		const owner = generateAccount();
		const persona = derivePersonaV2(owner, 0);
		const card = backupAccountCardOf({ ...cardKeyFields(persona), name: 'Home' });
		const keys = backupAccountKeysFrom(persona);
		const { account_seed: _seed, ...seedless } = keys;
		const entry = { label: 'Home', server: 'https://other.example', added_at: 1, card, keys: seedless, persona: { index: 0, version: 2 } };
		const personaHash = (index: number, version: PersonaVersion) => (version === 2 ? accountPersonasV2(owner) : accountPersonas(owner)).userHash(index);
		const userHash = card.user_hash;
		expect(personaHash(0, 2)).toBe(userHash);

		const missing = readKeyring({ entries: { [userHash]: entry } }, describeDamage, { personaHash });
		expect(missing.entries.size).toBe(0);
		expect(missing.views[0].damaged).toBe('missing');
		expect(readKeyring({ entries: { [userHash]: { ...entry, keys } } }, describeDamage, { personaHash }).entries.size).toBe(1);
	});

	it('guards a new v2 entry\'s write like a moved one\'s', () => {
		const entry = { ...account(), persona: { index: 4, version: 2 as const } };
		expect(personaMigrationPatch({ [entry.card.user_hash]: entry })[INSERT_ONLY]).toEqual({ entries: { [entry.card.user_hash]: { [PERSONA_MIGRATION]: '4' } } });
	});
});

describe('a moved v1 persona whose entry is gone', () => {
	const v1 = 'u_' + '1'.repeat(128);
	it.each([
		['recorded, its entry absent', true, { [PERSONA_MIGRATION]: { 3: v1 } }],
		['recorded, its entry null', true, { [PERSONA_MIGRATION]: { 3: v1 }, entries: { [v1]: null } }],
		['recorded, with a tombstone', true, { [PERSONA_MIGRATION]: { 3: v1 }, [KEYRING_DETACHED]: { [v1]: { detached_at: 9 } } }],
		['recorded, its entry there', false, { [PERSONA_MIGRATION]: { 3: v1 }, entries: { [v1]: { label: 'x' } } }],
		['recorded for another user_hash', false, { [PERSONA_MIGRATION]: { 3: 'u_other' } }],
		['not recorded', false, { entries: {} }],
		['no record', false, null],
	])('%s: ended is %s', (_, ended, record) => {
		expect(movedPersonaEnded(record, 3, v1)).toBe(ended);
	});
});
