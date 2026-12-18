// Account seed (chat/docs/pq/reqs/pq_account_seed.proposed.md).
//
// One random 32-byte `account_seed` per account; every key of the account is
// derived from it, so the seed alone restores the account and is what the
// recovery phrase writes down. The keys come from the derived-identity
// family with the seed as input key material, the salt below and no prefix:
// the same labels and lengths as an account a parent derives.
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39';
import { wordlist as englishWords } from '@scure/bip39/wordlists/english';
import { seedFamily, wipeAccount, type DerivedAccount } from './derivedIdentity.js';

export const ACCOUNT_SEED_SALT = 'buckitup/account/v1';
export const ACCOUNT_SEED_BYTES = 32;
export const RECOVERY_PHRASE_WORDS = 24;

/** An account together with the seed its keys derive from. */
export interface SeededAccount extends DerivedAccount {
	accountSeed: Uint8Array;
}

const assertSeed = (seed: Uint8Array): void => {
	if (!(seed instanceof Uint8Array) || seed.length !== ACCOUNT_SEED_BYTES) {
		throw new RangeError(`account seed: ${ACCOUNT_SEED_BYTES} bytes`);
	}
};

/**
 * Every key of the account `seed` stands for: HKDF-SHA3-256 with
 * IKM = seed, salt `buckitup/account/v1` and info = label ("sign" 32, "crypt"
 * 64, "contact" 48, "evm" 48, "meta" 32). The caller keeps and wipes `seed`.
 */
export const accountFromSeed = (seed: Uint8Array): DerivedAccount => {
	assertSeed(seed);
	const family = seedFamily(seed, ACCOUNT_SEED_SALT);
	try {
		return family.account();
	} finally {
		family.wipe();
	}
};

/** Only the account's user_hash: the signing key alone. */
export const accountSeedUserHash = (seed: Uint8Array): string => {
	assertSeed(seed);
	const family = seedFamily(seed, ACCOUNT_SEED_SALT);
	try {
		return family.userHash();
	} finally {
		family.wipe();
	}
};

/** The keys of an account restored from its seed; the result holds its own copy of the seed. */
export const seededAccount = (seed: Uint8Array): SeededAccount => ({
	...accountFromSeed(seed),
	accountSeed: new Uint8Array(seed),
});

/** A new account: a random seed and every key derived from it. */
export const generateAccount = (): SeededAccount => {
	const seed = randomBytes(ACCOUNT_SEED_BYTES);
	try {
		return seededAccount(seed);
	} finally {
		seed.fill(0);
	}
};

export const wipeSeededAccount = (account: SeededAccount): void => {
	wipeAccount(account);
	account.accountSeed.fill(0);
};

// ---- Recovery phrase ------------------------------------------------------

export type RecoveryPhraseFault = 'length' | 'word' | 'checksum';

export class RecoveryPhraseError extends Error {
	constructor(readonly reason: RecoveryPhraseFault, message = `recovery phrase: ${reason}`) {
		super(message);
		this.name = 'RecoveryPhraseError';
	}
}

const ENGLISH = new Set(englishWords);

/** The seed as 24 BIP-39 English words: the 256 bits and an 8-bit SHA-256 checksum. No PBKDF2, no passphrase. */
export const accountSeedToPhrase = (seed: Uint8Array): string => {
	assertSeed(seed);
	return entropyToMnemonic(seed, englishWords);
};

/** The words in the form a phrase is checked in: lowercase, NFKD, single spaces. */
export const normalizeRecoveryPhrase = (phrase: string): string =>
	phrase.normalize('NFKD').trim().toLowerCase().split(/\s+/u).join(' ');

/**
 * The seed a phrase encodes. Throws RecoveryPhraseError for anything but 24
 * words from the English list whose checksum matches.
 */
export const accountSeedFromPhrase = (phrase: string): Uint8Array => {
	if (typeof phrase !== 'string') throw new RecoveryPhraseError('length');
	const normalized = normalizeRecoveryPhrase(phrase);
	const words = normalized ? normalized.split(' ') : [];
	if (words.length !== RECOVERY_PHRASE_WORDS) throw new RecoveryPhraseError('length', `recovery phrase: ${RECOVERY_PHRASE_WORDS} words`);
	const unknown = words.findIndex((word) => !ENGLISH.has(word));
	if (unknown >= 0) throw new RecoveryPhraseError('word', `recovery phrase: word ${unknown + 1} is not on the list`);
	let seed: Uint8Array;
	try {
		seed = mnemonicToEntropy(normalized, englishWords);
	} catch {
		throw new RecoveryPhraseError('checksum', 'recovery phrase: the checksum does not match');
	}
	if (seed.length !== ACCOUNT_SEED_BYTES) {
		seed.fill(0);
		throw new RecoveryPhraseError('length');
	}
	return seed;
};

// ---- Stored form and checks -----------------------------------------------

const SEED_HEX = /^[0-9a-f]{64}$/i;

/** `account_seed` in an account payload or keyring entry: 64 hex digits, written lowercase. */
export const accountSeedToHex = (seed: Uint8Array): string => {
	assertSeed(seed);
	return bytesToHex(seed);
};

export const isAccountSeedHex = (value: unknown): value is string => typeof value === 'string' && SEED_HEX.test(value);

/**
 * How a stored `account_seed` field reads: `absent` (undefined: an account
 * created before seeds), `seed`, or `malformed` for anything else present,
 * null and the empty string included.
 */
export const accountSeedField = (value: unknown): 'absent' | 'seed' | 'malformed' =>
	value === undefined ? 'absent' : isAccountSeedHex(value) ? 'seed' : 'malformed';

export const accountSeedFromHex = (value: string): Uint8Array => {
	if (!isAccountSeedHex(value)) throw new RangeError('account seed: 64 hex digits');
	return hexToBytes(value.toLowerCase());
};

/** Every stored secret key of an account, each compared with the seed's. */
export interface StoredAccountSecrets {
	signSkey: Uint8Array;
	cryptSkey: Uint8Array;
	contactSkey: Uint8Array;
	/** secp256k1 secret key, bytes or hex */
	evmSkey: Uint8Array | string;
	metaSeed: Uint8Array;
}

export type AccountSeedKey = 'sign' | 'crypt' | 'contact' | 'evm' | 'meta';

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
	return diff === 0;
};

const sameScalar = (stored: Uint8Array | string, derived: Uint8Array): boolean => {
	try {
		return secp.utils.normPrivateKeyToScalar(stored) === secp.utils.normPrivateKeyToScalar(derived);
	} catch {
		return false;
	}
};

/**
 * The first stored key that the seed does not derive, or null when every key
 * of the account is the seed's. A seeded account has all five: a caller that
 * lacks one has a damaged account, not a smaller comparison.
 */
export const accountSeedMismatch = (seed: Uint8Array, stored: StoredAccountSecrets): AccountSeedKey | null => {
	const derived = accountFromSeed(seed);
	try {
		if (!sameBytes(stored.signSkey, derived.signSkey)) return 'sign';
		if (!sameBytes(stored.cryptSkey, derived.cryptSkey)) return 'crypt';
		if (!sameBytes(stored.contactSkey, derived.contactSkey)) return 'contact';
		if (!sameScalar(stored.evmSkey, derived.evmSkey)) return 'evm';
		if (!sameBytes(stored.metaSeed, derived.metaSeed)) return 'meta';
		return null;
	} finally {
		wipeAccount(derived);
	}
};
