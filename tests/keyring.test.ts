import { describe, expect, it } from 'vitest';
import { bytesToHex } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import { cardKeyFields, generateIdentityKeys, wipeIdentityKeys } from '@buckitup/pq-client/identity';
import { backupAccountCardOf } from '@buckitup/pq-client/accountBackup';
import { KEYRING_SLOT, keyringPatch, readKeyring, type KeyringDamage } from '@buckitup/pq-client/keyring';
import { toBase64 } from '@buckitup/pq-client/signature';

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
});
