import { describe, expect, it } from 'vitest';
import { bytesToHex } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import { cardKeyFields, generateIdentityKeys, wipeIdentityKeys } from '@buckitup/pq-client/identity';
import { inspectAccountBackup, inspectBackupSigner } from '@buckitup/pq-client/accountBackup';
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
