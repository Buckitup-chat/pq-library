import { describe, expect, it } from 'vitest';
import { bytesToHex } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import { cardKeyFields, generateIdentityKeys, wipeIdentityKeys } from '@buckitup/pq-client/identity';
import {
	backupAccountCardOf, backupAccountKeysFrom, backupAccountKeysOf, inspectAccountBackup, inspectBackupSigner,
} from '@buckitup/pq-client/accountBackup';
import { accountFromSeed, accountSeedFromHex, generateAccount } from '@buckitup/pq-client/accountSeed';
import { toBase64 } from '@buckitup/pq-client/signature';

const backup = () => {
	const identityKeys = generateIdentityKeys();
	const identity = { ...cardKeyFields(identityKeys), name: 'Work' };
	const keys = {
		sign_skey: toBase64(identityKeys.signSkey),
		crypt_skey: toBase64(identityKeys.cryptSkey),
		contact_skey: bytesToHex(identityKeys.contactSkey),
		evm_skey: bytesToHex(secp.utils.randomPrivateKey()),
		meta_seed: 'a'.repeat(64),
	};
	wipeIdentityKeys(identityKeys);
	return { identity, keys };
};

const seededBackup = () => {
	const account = generateAccount();
	return { account, identity: { ...cardKeyFields(account), name: 'Seeded' }, keys: backupAccountKeysFrom(account) };
};

describe('account seed in the account payload', () => {
	it('carries the seed through serialization and the field picker', () => {
		const { account, identity, keys } = seededBackup();
		expect(keys.account_seed).toBe(bytesToHex(account.accountSeed));
		const parsed = JSON.parse(JSON.stringify({ identity, keys })) as { identity: unknown; keys: unknown };
		expect(backupAccountKeysOf(parsed.keys)).toEqual(keys);
		const verdict = inspectAccountBackup(parsed);
		expect(verdict).toMatchObject({ ok: true, keys: { account_seed: keys.account_seed }, noGuardianKeys: false });
		expect(inspectBackupSigner(parsed)).toBeNull();
		// the payload restores the account: its seed derives every key it carries
		const restored = accountFromSeed(accountSeedFromHex(keys.account_seed!));
		const { account_seed: _seed, ...withoutSeed } = keys;
		expect(backupAccountKeysFrom(restored)).toEqual(withoutSeed);
	});

	it('accepts a seedless payload as before: the seed field absent', () => {
		const whole = backup();
		expect(inspectAccountBackup(whole)).toMatchObject({ ok: true });
		expect(inspectBackupSigner(whole)).toBeNull();
		expect(backupAccountKeysOf(whole.keys)).not.toHaveProperty('account_seed');
		const { meta_seed: _meta, ...noGuardian } = whole.keys;
		expect(inspectAccountBackup({ identity: whole.identity, keys: noGuardian })).toMatchObject({ ok: true, noGuardianKeys: true });
		const undefinedSeed = { identity: whole.identity, keys: { ...whole.keys, account_seed: undefined } };
		expect(inspectAccountBackup(undefinedSeed)).toMatchObject({ ok: true });
		expect(inspectBackupSigner(undefinedSeed)).toBeNull();
	});

	it('refuses a seed field that is present but null, empty or not a string, instead of reading a seedless account', () => {
		for (const payload of [seededBackup(), backup()]) {
			for (const bad of [null, '', 0, false, [], {}]) {
				const keys = { ...payload.keys, account_seed: bad };
				expect(inspectAccountBackup({ identity: payload.identity, keys })).toEqual({ ok: false, fault: { kind: 'account_seed' } });
				expect(inspectBackupSigner({ identity: payload.identity, keys })).toEqual({ kind: 'account_seed' });
				// the field picker keeps the field, so the picked keys are refused again rather than read as seedless
				const picked = backupAccountKeysOf(keys);
				expect(picked).toHaveProperty('account_seed');
				expect(inspectAccountBackup({ identity: payload.identity, keys: picked })).toEqual({ ok: false, fault: { kind: 'account_seed' } });
			}
		}
	});

	it('keeps a seed wrapped in a JSON array invalid before and after the field picker', () => {
		const { identity, keys } = seededBackup();
		const wrapped = JSON.parse(JSON.stringify({ ...keys, account_seed: [keys.account_seed] })) as Record<string, unknown>;
		const picked = backupAccountKeysOf(wrapped);
		for (const k of [wrapped, picked]) {
			expect(inspectAccountBackup({ identity, keys: k })).toEqual({ ok: false, fault: { kind: 'account_seed' } });
			expect(inspectBackupSigner({ identity, keys: k })).toEqual({ kind: 'account_seed' });
		}
	});

	it('keeps array-wrapped keys and card fields invalid after the pickers too', () => {
		const { identity, keys } = seededBackup();
		const wrappedKeys = { ...keys, sign_skey: [keys.sign_skey] };
		const wrappedCard = { ...identity, sign_pkey: [identity.sign_pkey] };
		for (const payload of [
			{ identity, keys: wrappedKeys },
			{ identity, keys: backupAccountKeysOf(wrappedKeys) },
			{ identity: wrappedCard, keys },
			{ identity: backupAccountCardOf(wrappedCard), keys },
		]) {
			expect(inspectAccountBackup(payload)).toMatchObject({ ok: false, fault: { kind: 'missing' } });
		}
	});

	it('round-trips a valid seed and a genuinely absent one through JSON and the picker', () => {
		const seeded = seededBackup();
		const seededKeys = backupAccountKeysOf(JSON.parse(JSON.stringify(seeded.keys)));
		expect(seededKeys.account_seed).toBe(seeded.keys.account_seed);
		expect(inspectAccountBackup({ identity: seeded.identity, keys: seededKeys })).toMatchObject({ ok: true, keys: seeded.keys });

		const plain = backup();
		const plainKeys = backupAccountKeysOf(JSON.parse(JSON.stringify(plain.keys)));
		expect(plainKeys).not.toHaveProperty('account_seed');
		expect(inspectAccountBackup({ identity: plain.identity, keys: plainKeys })).toMatchObject({ ok: true, keys: plain.keys });
	});

	it('refuses a seeded payload without its guardian seed, whether absent, null or empty', () => {
		const { identity, keys } = seededBackup();
		const { meta_seed: _meta, ...withoutMeta } = keys;
		for (const k of [withoutMeta, { ...keys, meta_seed: null }, { ...keys, meta_seed: '' }]) {
			expect(inspectAccountBackup({ identity, keys: k })).toEqual({ ok: false, fault: { kind: 'missing', field: 'meta_seed' } });
			expect(inspectBackupSigner({ identity, keys: k })).toEqual({ kind: 'missing', field: 'meta_seed' });
		}
	});

	it('holds every key of a seeded payload to the seed in the signer check too', () => {
		const { identity, keys } = seededBackup();
		const other = backupAccountKeysFrom(generateAccount());
		for (const field of ['crypt_skey', 'contact_skey', 'evm_skey', 'meta_seed'] as const) {
			const expected = { crypt_skey: 'crypt', contact_skey: 'contact', evm_skey: 'evm', meta_seed: 'meta' }[field];
			expect(inspectBackupSigner({ identity, keys: { ...keys, [field]: other[field] } }))
				.toEqual({ kind: 'account_seed_mismatch', field: expected });
			expect(inspectAccountBackup({ identity, keys: { ...keys, [field]: other[field] } }))
				.toMatchObject({ ok: false });
		}
		// undecodable keys beside a seed are mismatches, not a pass
		expect(inspectBackupSigner({ identity, keys: { ...keys, crypt_skey: 'x' } })).toEqual({ kind: 'account_seed_mismatch', field: 'crypt' });
		expect(inspectBackupSigner({ identity, keys: { ...keys, meta_seed: 'zz' } })).toEqual({ kind: 'meta_seed' });
	});

	it('reads the seed in either case of hex', () => {
		const { identity, keys } = seededBackup();
		expect(inspectAccountBackup({ identity, keys: { ...keys, account_seed: keys.account_seed!.toUpperCase() } })).toMatchObject({ ok: true });
	});

	it('refuses a malformed seed and a seed that does not derive every stored key', () => {
		const { identity, keys } = seededBackup();
		const other = generateAccount();
		for (const bad of ['xyz', 'ab'.repeat(31), 'ab'.repeat(33), 42, {}]) {
			expect(inspectAccountBackup({ identity, keys: { ...keys, account_seed: bad } })).toEqual({ ok: false, fault: { kind: 'account_seed' } });
			expect(inspectBackupSigner({ identity, keys: { ...keys, account_seed: bad } })).toEqual({ kind: 'account_seed' });
		}
		const otherSeed = bytesToHex(other.accountSeed);
		expect(inspectAccountBackup({ identity, keys: { ...keys, account_seed: otherSeed } }))
			.toEqual({ ok: false, fault: { kind: 'account_seed_mismatch', field: 'sign' } });
		expect(inspectBackupSigner({ identity, keys: { ...keys, account_seed: otherSeed } }))
			.toEqual({ kind: 'account_seed_mismatch', field: 'sign' });
		// a valid but foreign EVM key or guardian seed beside a matching seed
		expect(inspectAccountBackup({ identity, keys: { ...keys, evm_skey: bytesToHex(other.evmSkey) } }))
			.toEqual({ ok: false, fault: { kind: 'account_seed_mismatch', field: 'evm' } });
		expect(inspectAccountBackup({ identity, keys: { ...keys, meta_seed: bytesToHex(other.metaSeed) } }))
			.toEqual({ ok: false, fault: { kind: 'account_seed_mismatch', field: 'meta' } });
		// a seedless account's keys with someone's seed added
		const seedless = backup();
		expect(inspectAccountBackup({ identity: seedless.identity, keys: { ...seedless.keys, account_seed: keys.account_seed } }))
			.toEqual({ ok: false, fault: { kind: 'account_seed_mismatch', field: 'sign' } });
	});
});

describe('account backup inspection', () => {
	it('checks the signer independently of the other keypairs for early recovery decisions', () => {
		const whole = backup();
		const minimal = { identity: { user_hash: whole.identity.user_hash, sign_pkey: whole.identity.sign_pkey }, keys: { ...whole.keys, crypt_skey: 'x', contact_skey: 'y', evm_skey: 'z' } };
		expect(inspectBackupSigner(minimal)).toBeNull();
		expect(inspectBackupSigner({ ...minimal, identity: { ...minimal.identity, user_hash: 'u_wrong' } })).toEqual({ kind: 'hash' });
		expect(inspectBackupSigner({ ...minimal, keys: { ...minimal.keys, sign_skey: backup().keys.sign_skey } })).toEqual({ kind: 'sign' });
	});

	it('accepts a whole account, returns only the account fields, and reports a missing guardian seed', () => {
		const whole = backup();
		expect(inspectAccountBackup(whole)).toMatchObject({ ok: true, card: whole.identity, keys: whole.keys, noGuardianKeys: false });
		const { meta_seed: _seed, ...withoutSeed } = whole.keys;
		expect(inspectAccountBackup({ identity: whole.identity, keys: withoutSeed })).toMatchObject({ ok: true, noGuardianKeys: true });
	});

	it('rejects mixed keys, invalid certificates, malformed guardian seeds and missing fields', () => {
		const whole = backup();
		const other = backup();
		expect(inspectAccountBackup({ identity: whole.identity, keys: { ...whole.keys, sign_skey: other.keys.sign_skey } }))
			.toMatchObject({ ok: false, fault: { kind: 'keypair', field: 'sign' } });
		expect(inspectAccountBackup({ identity: whole.identity, keys: { ...whole.keys, crypt_skey: other.keys.crypt_skey } }))
			.toMatchObject({ ok: false, fault: { kind: 'keypair', field: 'crypt' } });
		expect(inspectAccountBackup({ identity: whole.identity, keys: { ...whole.keys, contact_skey: other.keys.contact_skey } }))
			.toMatchObject({ ok: false, fault: { kind: 'keypair', field: 'contact' } });
		expect(inspectAccountBackup({ identity: { ...whole.identity, crypt_cert: other.identity.crypt_cert }, keys: whole.keys }))
			.toMatchObject({ ok: false, fault: { kind: 'certificate', field: 'crypt' } });
		expect(inspectAccountBackup({ identity: whole.identity, keys: { ...whole.keys, meta_seed: 123 } }))
			.toMatchObject({ ok: false, fault: { kind: 'meta_seed' } });
		expect(inspectAccountBackup({ identity: whole.identity, keys: { ...whole.keys, contact_skey: '' } }))
			.toMatchObject({ ok: false, fault: { kind: 'missing', field: 'contact_skey' } });
	});
});
