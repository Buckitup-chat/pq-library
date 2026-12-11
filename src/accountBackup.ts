// A backup carries an unsigned account card and its secret keys. Verify the
// binding here, before a client stores or opens it as an account. A published
// user_cards row has a separate self-signature checked by verifyUserCard.
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as secp from '@noble/secp256k1';
import { identityKeysFromSecrets, userHashOf, wipeIdentityKeys, type IdentityKeysError } from './identity.js';
import { toBytes } from './signature.js';

export interface BackupAccountCard {
	user_hash: string;
	name: string;
	sign_pkey: string;
	crypt_pkey: string;
	crypt_cert: string;
	contact_pkey: string;
	contact_cert: string;
}

export interface BackupAccountKeys {
	sign_skey: string;
	crypt_skey: string;
	evm_skey: string;
	contact_skey: string;
	meta_seed?: string;
}

export type BackupAccountFault =
	| { kind: 'missing'; field: keyof BackupAccountCard | keyof BackupAccountKeys }
	| { kind: 'keypair'; field: 'sign' | 'crypt' | 'contact' }
	| { kind: 'hash' }
	| { kind: 'certificate'; field: 'crypt' | 'contact' }
	| { kind: 'evm' }
	| { kind: 'meta_seed' };

export type BackupAccountVerdict =
	| { ok: true; card: BackupAccountCard; keys: BackupAccountKeys; noGuardianKeys: boolean }
	| { ok: false; fault: BackupAccountFault };

const cardFields = ['sign_pkey', 'crypt_pkey', 'crypt_cert', 'contact_pkey', 'contact_cert'] as const;
const keyFields = ['sign_skey', 'crypt_skey', 'evm_skey', 'contact_skey'] as const;
const bindingChallenge = new TextEncoder().encode('buckitup/backup/account-binding/v1');
const objectOf = (value: unknown): Record<string, unknown> =>
	value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};

export type BackupSignerFault =
	| { kind: 'missing'; field: (typeof keyFields)[number] | 'sign_pkey' }
	| { kind: 'unreadable' | 'hash' | 'sign' };

/** A cheap first boundary for a parsed backup; full account inspection also checks the other keypairs and certificates. */
export const inspectBackupSigner = ({ identity, keys }: { identity: unknown; keys: unknown }): BackupSignerFault | null => {
	const card = objectOf(identity);
	const secrets = objectOf(keys);
	for (const field of keyFields) {
		if (typeof secrets[field] !== 'string' || !secrets[field]) return { kind: 'missing', field };
	}
	if (typeof card.sign_pkey !== 'string' || !card.sign_pkey) return { kind: 'missing', field: 'sign_pkey' };
	let signPkey: Uint8Array;
	let signSkey: Uint8Array;
	try {
		signPkey = toBytes(card.sign_pkey);
		signSkey = toBytes(secrets.sign_skey as string);
	} catch {
		return { kind: 'unreadable' };
	}
	try {
		if (card.user_hash !== userHashOf(signPkey)) return { kind: 'hash' };
		try {
			if (!ml_dsa87.verify(ml_dsa87.sign(bindingChallenge, signSkey), bindingChallenge, signPkey)) return { kind: 'sign' };
		} catch {
			return { kind: 'sign' };
		}
		return null;
	} finally {
		signSkey.fill(0);
	}
};

/** The card fields a backup carries, without vault-local or profile fields. Validation is separate. */
export const backupAccountCardOf = (value: unknown): BackupAccountCard => {
	const source = objectOf(value);
	return {
		user_hash: String(source.user_hash ?? ''),
		name: typeof source.name === 'string' ? source.name : '',
		...Object.fromEntries(cardFields.map((field) => [field, String(source[field] ?? '')])) as Pick<BackupAccountCard, (typeof cardFields)[number]>,
	};
};

/** The account's exportable secrets. Inspect the raw input before using this on untrusted data. */
export const backupAccountKeysOf = (value: unknown): BackupAccountKeys => {
	const source = objectOf(value);
	return {
		...Object.fromEntries(keyFields.map((field) => [field, String(source[field] ?? '')])) as Pick<BackupAccountKeys, (typeof keyFields)[number]>,
		...(typeof source.meta_seed === 'string' && source.meta_seed ? { meta_seed: source.meta_seed } : {}),
	};
};

/** An unsigned card and the secrets in an account backup belong to one whole account. */
export const inspectAccountBackup = ({ identity, keys }: { identity: unknown; keys: unknown }): BackupAccountVerdict => {
	const cardInput = objectOf(identity);
	const keyInput = objectOf(keys);
	for (const field of cardFields) {
		if (typeof cardInput[field] !== 'string' || !cardInput[field]) return { ok: false, fault: { kind: 'missing', field } };
	}
	if (typeof cardInput.user_hash !== 'string' || !cardInput.user_hash) return { ok: false, fault: { kind: 'missing', field: 'user_hash' } };
	for (const field of keyFields) {
		if (typeof keyInput[field] !== 'string' || !keyInput[field]) return { ok: false, fault: { kind: 'missing', field } };
	}
	const seed = keyInput.meta_seed;
	if (seed !== undefined && seed !== null && seed !== '' && (typeof seed !== 'string' || !/^[0-9a-f]{64}$/i.test(seed))) {
		return { ok: false, fault: { kind: 'meta_seed' } };
	}
	const card = backupAccountCardOf(cardInput);
	const accountKeys = backupAccountKeysOf(keyInput);
	let signPkey: Uint8Array;
	let cryptPkey: Uint8Array;
	let contactPkey: Uint8Array;
	try { signPkey = toBytes(card.sign_pkey); } catch { return { ok: false, fault: { kind: 'keypair', field: 'sign' } }; }
	if (card.user_hash !== userHashOf(signPkey)) return { ok: false, fault: { kind: 'hash' } };
	try { cryptPkey = toBytes(card.crypt_pkey); } catch { return { ok: false, fault: { kind: 'keypair', field: 'crypt' } }; }
	try { contactPkey = toBytes(card.contact_pkey); } catch { return { ok: false, fault: { kind: 'keypair', field: 'contact' } }; }
	let opened: ReturnType<typeof identityKeysFromSecrets>;
	try {
		opened = identityKeysFromSecrets(
			{ signSkey: accountKeys.sign_skey, cryptSkey: accountKeys.crypt_skey, contactSkey: accountKeys.contact_skey },
			{ signPkey, cryptPkey, contactPkey },
		);
	} catch (error) {
		const reason = (error as IdentityKeysError)?.reason;
		if (reason === 'user_hash') return { ok: false, fault: { kind: 'hash' } };
		if (reason === 'crypt_pkey' || reason === 'crypt_keypair') return { ok: false, fault: { kind: 'keypair', field: 'crypt' } };
		if (reason === 'contact_pkey' || reason === 'contact_keypair') return { ok: false, fault: { kind: 'keypair', field: 'contact' } };
		return { ok: false, fault: { kind: 'keypair', field: 'sign' } };
	}
	try {
		for (const [field, cert] of [['crypt_pkey', 'crypt_cert'], ['contact_pkey', 'contact_cert']] as const) {
			try {
				if (!ml_dsa87.verify(toBytes(card[cert]), toBytes(card[field]), opened.signPkey)) {
					return { ok: false, fault: { kind: 'certificate', field: field === 'crypt_pkey' ? 'crypt' : 'contact' } };
				}
			} catch {
				return { ok: false, fault: { kind: 'certificate', field: field === 'crypt_pkey' ? 'crypt' : 'contact' } };
			}
		}
		try {
			if (!secp.utils.isValidPrivateKey(accountKeys.evm_skey)) return { ok: false, fault: { kind: 'evm' } };
		} catch {
			return { ok: false, fault: { kind: 'evm' } };
		}
		return { ok: true, card, keys: accountKeys, noGuardianKeys: !accountKeys.meta_seed };
	} finally {
		wipeIdentityKeys(opened);
	}
};
