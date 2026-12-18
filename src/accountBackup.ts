// A backup carries an unsigned account card and its secret keys. Verify the
// binding here, before a client stores or opens it as an account. A published
// user_cards row has a separate self-signature checked by verifyUserCard.
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import {
	accountSeedField, accountSeedFromHex, accountSeedMismatch, accountSeedToHex, type AccountSeedKey,
} from './accountSeed.js';
import type { DerivedAccount } from './derivedIdentity.js';
import {
	cardKeyFields, contactSkeyBytes, identityKeysFromSecrets, userHashOf, wipeIdentityKeys, type IdentityKeysError,
} from './identity.js';
import { wireBool } from './schema.js';
import { toBase64, toBytes } from './signature.js';
import type { UserCardRow } from './types.js';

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
	/** The seed every key above derives from, 64 hex digits; absent for an account created before seeds. */
	account_seed?: string;
}

export type BackupAccountFault =
	| { kind: 'missing'; field: keyof BackupAccountCard | keyof BackupAccountKeys }
	| { kind: 'keypair'; field: 'sign' | 'crypt' | 'contact' }
	| { kind: 'hash' }
	| { kind: 'certificate'; field: 'crypt' | 'contact' }
	| { kind: 'evm' }
	| { kind: 'meta_seed' }
	/** `account_seed` is not 64 hex digits. */
	| { kind: 'account_seed' }
	/** `account_seed` does not derive the stored key `field`. */
	| { kind: 'account_seed_mismatch'; field: AccountSeedKey };

export type BackupAccountVerdict =
	| { ok: true; card: BackupAccountCard; keys: BackupAccountKeys; noGuardianKeys: boolean }
	| { ok: false; fault: BackupAccountFault };

const cardFields = ['sign_pkey', 'crypt_pkey', 'crypt_cert', 'contact_pkey', 'contact_cert'] as const;
const keyFields = ['sign_skey', 'crypt_skey', 'evm_skey', 'contact_skey'] as const;
const bindingChallenge = new TextEncoder().encode('buckitup/backup/account-binding/v1');
const objectOf = (value: unknown): Record<string, unknown> =>
	value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};

export type BackupSignerFault =
	| { kind: 'missing'; field: (typeof keyFields)[number] | 'sign_pkey' | 'meta_seed' }
	| { kind: 'unreadable' | 'hash' | 'sign' | 'meta_seed' | 'account_seed' }
	| { kind: 'account_seed_mismatch'; field: AccountSeedKey };

type SeededKeysFault =
	| { kind: 'account_seed' }
	| { kind: 'missing'; field: 'meta_seed' }
	| { kind: 'meta_seed' }
	| { kind: 'account_seed_mismatch'; field: AccountSeedKey };

const META_SEED_HEX = /^[0-9a-f]{64}$/i;

/**
 * Payload `keys` that carry `account_seed` are a seeded account: the seed is
 * 64 hex digits and derives every key the account has, the guardian seed
 * included, which must therefore be present. Without the field the account
 * predates seeds and nothing is checked here. Expects the four required key
 * fields to be non-empty strings already.
 */
const seededKeysFault = (keys: Record<string, unknown>): SeededKeysFault | null => {
	const seedField = accountSeedField(keys.account_seed);
	if (seedField === 'absent') return null;
	if (seedField === 'malformed') return { kind: 'account_seed' };
	const meta = keys.meta_seed;
	if (meta === undefined || meta === null || meta === '') return { kind: 'missing', field: 'meta_seed' };
	if (typeof meta !== 'string' || !META_SEED_HEX.test(meta)) return { kind: 'meta_seed' };
	const decoded: Uint8Array[] = [];
	// A key that does not decode is compared as no bytes, which matches nothing the seed derives.
	const bytesOf = (read: () => Uint8Array): Uint8Array => {
		try {
			const bytes = read();
			decoded.push(bytes);
			return bytes;
		} catch {
			return new Uint8Array(0);
		}
	};
	const seed = accountSeedFromHex(keys.account_seed as string);
	try {
		const field = accountSeedMismatch(seed, {
			signSkey: bytesOf(() => toBytes(keys.sign_skey as string)),
			cryptSkey: bytesOf(() => toBytes(keys.crypt_skey as string)),
			contactSkey: bytesOf(() => contactSkeyBytes(keys.contact_skey as string)),
			evmSkey: keys.evm_skey as string,
			metaSeed: bytesOf(() => hexToBytes(meta.toLowerCase())),
		});
		return field ? { kind: 'account_seed_mismatch', field } : null;
	} finally {
		seed.fill(0);
		for (const bytes of decoded) bytes.fill(0);
	}
};

/**
 * A cheap first boundary for a parsed backup; full account inspection also
 * checks the other keypairs and certificates. A seeded payload is checked
 * whole: its seed must derive every key it carries.
 */
export const inspectBackupSigner = ({ identity, keys }: { identity: unknown; keys: unknown }): BackupSignerFault | null => {
	const card = objectOf(identity);
	const secrets = objectOf(keys);
	for (const field of keyFields) {
		if (typeof secrets[field] !== 'string' || !secrets[field]) return { kind: 'missing', field };
	}
	if (typeof card.sign_pkey !== 'string' || !card.sign_pkey) return { kind: 'missing', field: 'sign_pkey' };
	if (accountSeedField(secrets.account_seed) === 'malformed') return { kind: 'account_seed' };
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
		// A seed settles every key at once, so a seeded payload is held to all of them here already.
		return seededKeysFault(secrets);
	} finally {
		signSkey.fill(0);
	}
};

/** The card fields a backup carries, without vault-local or profile fields. Validation is separate. */
// The pickers never turn a non-string into text: String(['…']) is the string
// inside, which would make a malformed field read as a valid one.
const textOf = (value: unknown): string => (typeof value === 'string' ? value : '');

export const backupAccountCardOf = (value: unknown): BackupAccountCard => {
	const source = objectOf(value);
	return {
		user_hash: textOf(source.user_hash),
		name: textOf(source.name),
		...Object.fromEntries(cardFields.map((field) => [field, textOf(source[field])])) as Pick<BackupAccountCard, (typeof cardFields)[number]>,
	};
};

/** The account's exportable secrets. Inspect the raw input before using this on untrusted data. */
export const backupAccountKeysOf = (value: unknown): BackupAccountKeys => {
	const source = objectOf(value);
	return {
		...Object.fromEntries(keyFields.map((field) => [field, textOf(source[field])])) as Pick<BackupAccountKeys, (typeof keyFields)[number]>,
		...(typeof source.meta_seed === 'string' && source.meta_seed ? { meta_seed: source.meta_seed } : {}),
		// A present seed field stays present, and one that is not a string becomes "", which stays malformed:
		// dropping it would make a damaged account read as seedless.
		...(source.account_seed !== undefined ? { account_seed: textOf(source.account_seed) } : {}),
	};
};

/**
 * The `keys` of an account payload for a derived or seeded account: ML-DSA and
 * ML-KEM secret keys in padded base64, the rest in lowercase hex, and
 * `account_seed` when the account has one.
 */
export const backupAccountKeysFrom = (account: DerivedAccount & { accountSeed?: Uint8Array }): BackupAccountKeys => ({
	sign_skey: toBase64(account.signSkey),
	crypt_skey: toBase64(account.cryptSkey),
	evm_skey: bytesToHex(account.evmSkey),
	contact_skey: bytesToHex(account.contactSkey),
	meta_seed: bytesToHex(account.metaSeed),
	...(account.accountSeed ? { account_seed: accountSeedToHex(account.accountSeed) } : {}),
});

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
	const meta = keyInput.meta_seed;
	if (meta !== undefined && meta !== null && meta !== '' && (typeof meta !== 'string' || !META_SEED_HEX.test(meta))) {
		return { ok: false, fault: { kind: 'meta_seed' } };
	}
	if (accountSeedField(keyInput.account_seed) === 'malformed') return { ok: false, fault: { kind: 'account_seed' } };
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
		const seeded = seededKeysFault(keyInput);
		if (seeded) return { ok: false, fault: seeded };
		return { ok: true, card, keys: accountKeys, noGuardianKeys: !accountKeys.meta_seed };
	} finally {
		wipeIdentityKeys(opened);
	}
};

// ---- An account's published card, for keys derived on a device ----------

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

/** A card field's bytes, read as shape binary columns are; null when it does not read. */
const cardBinary = (value: unknown): Uint8Array | null => {
	try {
		return typeof value === 'string' && value ? toBytes(value) : null;
	} catch {
		return null;
	}
};

type PublicKeys = { signPkey: Uint8Array; signSkey: Uint8Array; cryptPkey: Uint8Array; contactPkey: Uint8Array };

/**
 * The identity of the account `keys` belong to, as its published card `row`
 * shows it: the card's own certificates and name, its keys in base64. Null
 * unless the row carries exactly these public keys and both certificates.
 * The row's signature is the caller's to have verified.
 */
export const publishedIdentityOf = (keys: PublicKeys, row: UserCardRow) => {
	const derived = cardKeyFields(keys);
	if (row.user_hash !== derived.user_hash) return null;
	const keysMatch = ([['sign_pkey', keys.signPkey], ['crypt_pkey', keys.cryptPkey], ['contact_pkey', keys.contactPkey]] as const)
		.every(([field, key]) => {
			const published = cardBinary(row[field]);
			return published !== null && sameBytes(published, key);
		});
	const cryptCert = cardBinary(row.crypt_cert);
	const contactCert = cardBinary(row.contact_cert);
	if (!keysMatch || !cryptCert || !contactCert) return null;
	return { ...derived, crypt_cert: toBase64(cryptCert), contact_cert: toBase64(contactCert), name: String(row.name ?? '') };
};

export type PublishedCardMatch =
	| { ok: true; identity: NonNullable<ReturnType<typeof publishedIdentityOf>>; keys: BackupAccountKeys }
	/** `deleted`: the card is a deletion; `mismatch`: not verified, or not this account's keys, or the keys do not check out. */
	| { ok: false; reason: 'deleted' | 'mismatch' };

/**
 * Whether `card`, the server's card for an account derived on this device
 * (from a recovery phrase, or a persona of an open account), is that
 * account's: live, verified by the caller, carrying exactly its public keys
 * and certificates, with the derived keys a healthy backup of it
 * (inspectAccountBackup). The account's secret keys stay the caller's to
 * wipe; the returned keys are their backup encoding.
 */
export const matchPublishedCard = (
	account: DerivedAccount & { accountSeed?: Uint8Array },
	card: { row: UserCardRow; verified: boolean },
): PublishedCardMatch => {
	if (wireBool(card.row.deleted_flag)) return { ok: false, reason: 'deleted' };
	const identity = card.verified ? publishedIdentityOf(account, card.row) : null;
	if (!identity) return { ok: false, reason: 'mismatch' };
	const keys = { ...backupAccountKeysFrom(account) };
	if (!inspectAccountBackup({ identity, keys }).ok) return { ok: false, reason: 'mismatch' };
	return { ok: true, identity, keys };
};
