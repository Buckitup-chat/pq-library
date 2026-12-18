// Account seed (chat/docs/pq/reqs/pq_account_seed.proposed.md at dff1506e).
//
// The pinned values were computed outside the SDK: HKDF-SHA3-256 and the
// secp256k1 reduction in Python (hashlib/hmac) from the specification, and
// the ML-DSA-87 / ML-KEM-1024 / secp256k1 public values with noble's
// primitives directly. The recovery phrases are BIP-39's published English
// test vectors (trezor/python-mnemonic vectors.json).
import { describe, expect, it } from 'vitest';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { sha3_256 } from '@noble/hashes/sha3';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import {
	ACCOUNT_SEED_SALT, RecoveryPhraseError, accountFromSeed, accountSeedField, accountSeedFromHex, accountSeedFromPhrase, accountSeedMismatch,
	accountSeedToHex, accountSeedToPhrase, accountSeedUserHash, generateAccount, isAccountSeedHex, normalizeRecoveryPhrase,
	seededAccount, wipeSeededAccount,
} from '@buckitup/pq-client/accountSeed';
import { deriveAccount, type DerivedAccount } from '@buckitup/pq-client/derivedIdentity';
import { openIdentity } from '@buckitup/pq-client/identity';

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);

// Independent vector for SEED.
const ACCOUNT = {
	signSeed: 'a4171d103b6ed5738626e32b2b950eb36c25a3adcc4dec134d89807aba4f2067',
	cryptSeed: '80b1438a334e0a485fc3abd2c032a76946bc8b6624e67bff3dc871a727d60e3c2f4da4a844e9e5d6ae10ddfc6ae137bca783e7e13283c85c778c07f6a4522dc5',
	contactSkey: '28d4fcde40bcb1e92ebc055cc3330be91d0eb7dc7db6a6c7df2cce95b3dd0c1d',
	evmSkey: '8e79f06efed1fe56a194fedb53b4b7361e94941a125032d5846066026ff65058',
	metaSeed: 'f11700d7cec865d7124820f817ee6e76025622f0159c79f18379a43942892ce9',
	userHash: 'u_777fb9bc7a51c620d6041e897cd4a90f728ddffc911db564a061cf37f89410bdd505d9756b0355efe54bf499c19745bc68ef531831a905c4eac8c2f938b9fd0d',
	cryptPkeySha3: 'bee2ac3018f8696f4f471fe34927da65a840b7e16484982e4cea713ece6dd45b',
	contactPkey: '039b6995d095bed35aafed81c04e4a5c31da947f60008df090c41740748845a193',
};

const BIP39_VECTORS: [string, string][] = [
	['0000000000000000000000000000000000000000000000000000000000000000',
		'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'],
	['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f',
		'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title'],
	['8080808080808080808080808080808080808080808080808080808080808080',
		'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless'],
	['ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
		'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote'],
];

const hexOf = (a: DerivedAccount) => ({
	userHash: a.userHash,
	signSkey: bytesToHex(a.signSkey),
	signPkey: bytesToHex(a.signPkey),
	cryptSkey: bytesToHex(a.cryptSkey),
	cryptPkey: bytesToHex(a.cryptPkey),
	contactSkey: bytesToHex(a.contactSkey),
	contactPkey: bytesToHex(a.contactPkey),
	evmSkey: bytesToHex(a.evmSkey),
	metaSeed: bytesToHex(a.metaSeed),
});

const wiped = (bytes: Uint8Array) => bytes.every((b) => b === 0);

describe('account seed derivation', () => {
	it('derives every key of the pinned account from its seed', () => {
		const account = accountFromSeed(SEED);
		const sign = ml_dsa87.keygen(hexToBytes(ACCOUNT.signSeed));
		const crypt = ml_kem1024.keygen(hexToBytes(ACCOUNT.cryptSeed));
		expect(account.userHash).toBe(ACCOUNT.userHash);
		expect(bytesToHex(account.signSkey)).toBe(bytesToHex(sign.secretKey));
		expect(bytesToHex(account.signPkey)).toBe(bytesToHex(sign.publicKey));
		expect(bytesToHex(account.cryptSkey)).toBe(bytesToHex(crypt.secretKey));
		expect(bytesToHex(sha3_256(account.cryptPkey))).toBe(ACCOUNT.cryptPkeySha3);
		expect(bytesToHex(account.contactSkey)).toBe(ACCOUNT.contactSkey);
		expect(bytesToHex(account.contactPkey)).toBe(ACCOUNT.contactPkey);
		expect(bytesToHex(account.evmSkey)).toBe(ACCOUNT.evmSkey);
		expect(bytesToHex(account.metaSeed)).toBe(ACCOUNT.metaSeed);
		expect(accountSeedUserHash(SEED)).toBe(ACCOUNT.userHash);
	});

	it('uses the account salt and the derived-identity labels with the seed as IKM', () => {
		expect(ACCOUNT_SEED_SALT).toBe('buckitup/account/v1');
		// a parent-derived account with IKM = sign_skey || crypt_skey is another derivation of the same family
		const half = SEED.length / 2;
		expect(hexOf(deriveAccount({ signSkey: SEED.subarray(0, half), cryptSkey: SEED.subarray(half) }, ACCOUNT_SEED_SALT)))
			.toEqual(hexOf(accountFromSeed(SEED)));
	});

	it('rejects a seed that is not 32 bytes', () => {
		for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0)]) {
			expect(() => accountFromSeed(bad)).toThrow(RangeError);
			expect(() => accountSeedToPhrase(bad)).toThrow(RangeError);
		}
	});

	it('leaves the caller seed untouched and gives the account its own copy', () => {
		const seed = new Uint8Array(SEED);
		accountFromSeed(seed);
		expect(seed).toEqual(SEED);
		const account = seededAccount(seed);
		seed.fill(0);
		expect(account.accountSeed).toEqual(SEED);
		expect(account.userHash).toBe(ACCOUNT.userHash);
	});

	it('wipes every secret of a seeded account', () => {
		const account = seededAccount(SEED);
		wipeSeededAccount(account);
		for (const secret of [account.accountSeed, account.signSkey, account.cryptSkey, account.contactSkey, account.evmSkey, account.metaSeed]) {
			expect(wiped(secret)).toBe(true);
		}
	});
});

describe('new account generation', () => {
	it('draws a fresh seed and derives every key from it', () => {
		const a = generateAccount();
		const b = generateAccount();
		expect(a.accountSeed).toHaveLength(32);
		expect(bytesToHex(a.accountSeed)).not.toBe(bytesToHex(b.accountSeed));
		expect(hexOf(a)).toEqual(hexOf(accountFromSeed(a.accountSeed)));
		expect(hexOf(b)).toEqual(hexOf(accountFromSeed(b.accountSeed)));
		const handle = openIdentity(a);
		expect(handle.userHash).toBe(a.userHash);
		handle.close();
	});

	it('restores the same account from its recovery phrase', () => {
		const original = generateAccount();
		const phrase = accountSeedToPhrase(original.accountSeed);
		const restored = seededAccount(accountSeedFromPhrase(phrase));
		expect(hexOf(restored)).toEqual(hexOf(original));
		expect(restored.accountSeed).toEqual(original.accountSeed);
	});
});

describe('recovery phrase', () => {
	it('encodes and decodes the published BIP-39 vectors without PBKDF2 or passphrase', () => {
		for (const [entropy, phrase] of BIP39_VECTORS) {
			expect(accountSeedToPhrase(hexToBytes(entropy))).toBe(phrase);
			expect(bytesToHex(accountSeedFromPhrase(phrase))).toBe(entropy);
		}
	});

	it('round-trips 24 words for the pinned account', () => {
		const phrase = accountSeedToPhrase(SEED);
		expect(phrase.split(' ')).toHaveLength(24);
		const seed = accountSeedFromPhrase(phrase);
		expect(seed).toEqual(SEED);
		expect(accountFromSeed(seed).userHash).toBe(ACCOUNT.userHash);
	});

	it('accepts case and whitespace differences only', () => {
		const phrase = BIP39_VECTORS[1][1];
		const messy = `  ${phrase.toUpperCase().split(' ').join(' \n\t ')}  `;
		expect(normalizeRecoveryPhrase(messy)).toBe(phrase);
		expect(bytesToHex(accountSeedFromPhrase(messy))).toBe(BIP39_VECTORS[1][0]);
	});

	it('rejects a wrong checksum', () => {
		const reasonOf = (phrase: string) => {
			try {
				accountSeedFromPhrase(phrase);
				return null;
			} catch (e) {
				expect(e).toBeInstanceOf(RecoveryPhraseError);
				return (e as RecoveryPhraseError).reason;
			}
		};
		expect(reasonOf(Array(24).fill('abandon').join(' '))).toBe('checksum');
		const words = BIP39_VECTORS[2][1].split(' ');
		words[0] = 'zoo';
		expect(reasonOf(words.join(' '))).toBe('checksum');
		const swapped = BIP39_VECTORS[2][1].split(' ');
		[swapped[0], swapped[1]] = [swapped[1], swapped[0]];
		expect(reasonOf(swapped.join(' '))).toBe('checksum');
	});

	it('rejects other lengths and words off the English list', () => {
		const reasonOf = (phrase: string) => {
			try {
				accountSeedFromPhrase(phrase);
				return null;
			} catch (e) {
				return (e as RecoveryPhraseError).reason;
			}
		};
		// a valid 12-word BIP-39 phrase is still not an account seed
		expect(reasonOf('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about')).toBe('length');
		expect(reasonOf(BIP39_VECTORS[0][1].split(' ').slice(0, 23).join(' '))).toBe('length');
		expect(reasonOf(`${BIP39_VECTORS[0][1]} art`)).toBe('length');
		expect(reasonOf('')).toBe('length');
		expect(reasonOf(BIP39_VECTORS[0][1].replace('art', 'arts'))).toBe('word');
	});
});

describe('stored seed', () => {
	it('is 64 hex digits, written lowercase and read in either case', () => {
		expect(accountSeedToHex(SEED)).toBe(bytesToHex(SEED));
		expect(accountSeedFromHex(bytesToHex(SEED).toUpperCase())).toEqual(SEED);
		expect(isAccountSeedHex(bytesToHex(SEED))).toBe(true);
		for (const bad of ['', 'zz'.repeat(32), '00'.repeat(31), '00'.repeat(33), 42, null]) {
			expect(isAccountSeedHex(bad)).toBe(false);
		}
		expect(() => accountSeedFromHex('00'.repeat(31))).toThrow(RangeError);
	});

	it('tells an absent seed field from a present but malformed one', () => {
		expect(accountSeedField(undefined)).toBe('absent');
		expect(accountSeedField(bytesToHex(SEED))).toBe('seed');
		for (const bad of [null, '', 'ab', 0, false, {}, []]) expect(accountSeedField(bad)).toBe('malformed');
	});

	it('names the first stored key its seed does not derive', () => {
		const account = accountFromSeed(SEED);
		const other = generateAccount();
		const stored = {
			signSkey: account.signSkey, cryptSkey: account.cryptSkey, contactSkey: account.contactSkey,
			evmSkey: bytesToHex(account.evmSkey), metaSeed: account.metaSeed,
		};
		expect(accountSeedMismatch(SEED, stored)).toBeNull();
		expect(accountSeedMismatch(other.accountSeed, stored)).toBe('sign');
		expect(accountSeedMismatch(SEED, { ...stored, cryptSkey: other.cryptSkey })).toBe('crypt');
		expect(accountSeedMismatch(SEED, { ...stored, contactSkey: other.contactSkey })).toBe('contact');
		expect(accountSeedMismatch(SEED, { ...stored, evmSkey: other.evmSkey })).toBe('evm');
		expect(accountSeedMismatch(SEED, { ...stored, evmSkey: 'not hex' })).toBe('evm');
		expect(accountSeedMismatch(SEED, { ...stored, metaSeed: other.metaSeed })).toBe('meta');
		// the comparison neither wipes nor changes what it is given
		expect(bytesToHex(stored.signSkey)).toBe(bytesToHex(accountFromSeed(SEED).signSkey));
		expect(SEED).toEqual(Uint8Array.from({ length: 32 }, (_, i) => i));
	});
});
