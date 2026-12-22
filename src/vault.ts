import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import * as secp from '@noble/secp256k1';
import {
	ACCOUNT_SEED_BYTES, accountSeedField, accountSeedFromHex, accountSeedMismatch, accountSeedToHex,
} from './accountSeed.js';
import type { DerivedAccount } from './derivedIdentity.js';
import {
	assertPrf,
	createPrfPasskey,
	lockSaltOf,
	lockSeedFromPrf,
	readLockSeed,
	PasskeyMismatchError,
	PrfMissingError,
	PrfUnsupportedError,
	type Credentials,
	type PrfLockRecord,
} from './vaultLock.js';
import {
	IdentityKeysError,
	identityKeypairFault,
	identityKeysFromSecrets,
	openIdentity,
	userHashOf,
	wipeIdentityKeys,
	type ExpectedPublicKeys,
	type IdentityHandle,
	type IdentityKeys,
} from './identity.js';

export { PasskeyMismatchError, PrfMissingError, PrfUnsupportedError, type Credentials, type PrfLockRecord };

export class VaultLockedError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = 'VaultLockedError';
	}
}

export class VaultMissingError extends Error {
	constructor(readonly vaultId: string) {
		super(`No vault ${vaultId} on this device`);
		this.name = 'VaultMissingError';
	}
}

interface LockKey {
	iv: Uint8Array;
	privateKey: Uint8Array;
	encSK: Uint8Array;
	localIdentity?: string;
	[key: string]: unknown;
}

interface LofiVault {
	id: string;
	get(name: string, options: { useLockKey: LockKey }): Promise<unknown>;
	set(name: string, value: unknown, options: { useLockKey: LockKey }): Promise<unknown>;
	entries(options: { useLockKey: LockKey }): Promise<Array<[string, unknown]>>;
	clear(options: { useLockKey: LockKey }): Promise<unknown>;
	lock(): unknown;
}

export interface RawStorage {
	get(key: string): Promise<unknown>;
	set(key: string, value: unknown): Promise<unknown>;
	remove(key: string): Promise<unknown>;
	keys(): Promise<string[]>;
}

interface LocalVaultModule {
	connect(options: Record<string, unknown>): Promise<LofiVault>;
	rawStorage(type: 'idb'): RawStorage;
}

interface LocalDataLockModule {
	deriveLockKey(seed: Uint8Array): LockKey;
}

let localVault: Promise<LocalVaultModule> | null = null;
let localDataLock: Promise<LocalDataLockModule> | null = null;

const loadLocalVault = (): Promise<LocalVaultModule> =>
	(localVault ??= (async () => {
		// @ts-ignore
		const mod = (await import('@lo-fi/local-vault')) as LocalVaultModule;
		// @ts-ignore
		await import('@lo-fi/local-vault/adapter/idb');
		return mod;
	})());

const loadLocalDataLock = (): Promise<LocalDataLockModule> =>
	// @ts-ignore
	(localDataLock ??= import('@lo-fi/local-data-lock') as Promise<LocalDataLockModule>);

export const vaultStorage = async (): Promise<RawStorage> => (await loadLocalVault()).rawStorage('idb');

const lockKeyOf = (vaultId: string) => `pq-vault-lock-${vaultId}`;
const vaultKeyOf = (vaultId: string) => `local-vault-${vaultId}`;

export const prfLockOf = async (vaultId: string | null | undefined): Promise<PrfLockRecord | null> =>
	vaultId ? (((await (await vaultStorage()).get(lockKeyOf(vaultId))) as PrfLockRecord | undefined) ?? null) : null;

/** Whether the vault's stored entries are on this device (without opening it), as openPrfVault requires. */
export const prfVaultStored = async (vaultId: string): Promise<boolean> =>
	!!((await (await vaultStorage()).get(vaultKeyOf(vaultId))) as { data?: unknown } | undefined)?.data;

export const newPrfVaultId = (): string => {
	const bytes = crypto.getRandomValues(new Uint8Array(12));
	return btoa(String.fromCharCode(...bytes)).replace(/[^a-zA-Z0-9]+/g, '');
};

export interface PrfVault {
	readonly id: string;
	readonly lockMode: 'prf';
	readonly locked: boolean;
	get(name: string): Promise<unknown>;
	set(name: string, value: unknown): Promise<unknown>;
	entries(): Promise<Array<[string, unknown]>>;
	clear(): Promise<unknown>;
	lock(): true;
}

const wipeLockKey = (key: LockKey) => {
	key.iv.fill(0);
	key.privateKey.fill(0);
	key.encSK.fill(0);
};

/**
 * local-vault keeps one decrypted copy of a vault's entries per JS realm,
 * shared by every handle, and changes it before storing the whole record. When
 * the store fails, that copy holds what storage does not; dropping it makes
 * the next read, from any handle, load the record storage kept.
 */
const forgetCachedEntries = (vault: LofiVault) => {
	try { vault.lock(); } catch { /* nothing cached */ }
};

const prfHandle = (vault: LofiVault, lockKey: LockKey): PrfVault => {
	let key: LockKey | null = lockKey;
	const withKey = () => {
		if (!key) throw new VaultLockedError('the vault is locked; its passkey has to open it again');
		return { useLockKey: key };
	};
	const changing = async (change: () => Promise<unknown>) => {
		try {
			return await change();
		} catch (error) {
			forgetCachedEntries(vault);
			throw error;
		}
	};
	return Object.freeze({
		id: vault.id,
		lockMode: 'prf' as const,
		get locked() { return key === null; },
		get: async (name: string) => vault.get(name, withKey()),
		entries: async () => vault.entries(withKey()),
		set: async (name: string, value: unknown) => {
			const options = withKey();
			return changing(() => vault.set(name, value, options));
		},
		clear: async () => {
			const options = withKey();
			return changing(() => vault.clear(options));
		},
		lock: () => {
			if (key) {
				wipeLockKey(key);
				key = null;
			}
			try { vault.lock(); } catch { return true as const; }
			return true as const;
		},
	});
};

export const isPrfVault = (vault: unknown): vault is PrfVault => (vault as PrfVault | null)?.lockMode === 'prf';

const openWithSeed = async (vaultId: string, lock: PrfLockRecord, seed: Uint8Array): Promise<PrfVault> => {
	const [{ connect }, { deriveLockKey }] = await Promise.all([loadLocalVault(), loadLocalDataLock()]);
	const lockKey: LockKey = { ...deriveLockKey(seed), localIdentity: vaultId };
	try {
		const vault = await connect({
			storageType: 'idb',
			vaultID: vaultId,
			keyOptions: { useLockKey: lockKey, cacheManualLockKey: false, relyingPartyID: lock.rpId },
		});
		return prfHandle(vault, lockKey);
	} catch (e) {
		wipeLockKey(lockKey);
		if (/decryption failed/i.test((e as Error)?.message ?? '')) throw new PasskeyMismatchError();
		throw e;
	}
};

const createWithSeed = async (vaultId: string, lock: PrfLockRecord, seed: Uint8Array) => {
	const vault = await openWithSeed(vaultId, lock, seed);
	try {
		await (await vaultStorage()).set(lockKeyOf(vaultId), lock);
	} catch (e) {
		vault.lock();
		throw e;
	}
	return { vault, lock };
};

export interface CreatePrfVaultOptions {
	name: string;
	credentials: Credentials;
	rpId: string;
	vaultId?: string;
}

export const createPrfVault = async ({
	name,
	credentials,
	rpId,
	vaultId = newPrfVaultId(),
}: CreatePrfVaultOptions): Promise<{ vault: PrfVault; lock: PrfLockRecord }> => {
	const { record, seed } = await createPrfPasskey(credentials, { rpId, vaultId, name });
	return createWithSeed(vaultId, record, seed);
};

export const createPrfVaultWithSeed = ({ lock, seed, vaultId = newPrfVaultId() }: {
	lock: PrfLockRecord;
	seed: Uint8Array;
	vaultId?: string;
}): Promise<{ vault: PrfVault; lock: PrfLockRecord }> => createWithSeed(vaultId, lock, seed);

export interface RecoverySaltRequest {
	salt: Uint8Array<ArrayBuffer>;
	prf?: Uint8Array | null;
	flags?: { backupEligible: boolean; backupState: boolean } | null;
}

const TWO_SALT_REFUSALS = ['NotSupportedError', 'TypeError'];

const assertWithRecoverySalt = async (credentials: Credentials, lock: PrfLockRecord, recoverySalt: Uint8Array<ArrayBuffer>) => {
	try {
		return await assertPrf(credentials, {
			rpId: lock.rpId,
			credentialId: lock.credentialId,
			transports: lock.transports,
			first: lockSaltOf(lock),
			second: recoverySalt,
		});
	} catch (e) {
		if (TWO_SALT_REFUSALS.includes((e as Error)?.name)) return null;
		throw e;
	}
};

export const openPrfVault = async (
	vaultId: string,
	lock: PrfLockRecord,
	{ credentials, recovery = null }: { credentials: Credentials; recovery?: RecoverySaltRequest | null },
): Promise<PrfVault> => {
	const stored = (await (await vaultStorage()).get(vaultKeyOf(vaultId))) as { data?: unknown } | undefined;
	if (!stored?.data) throw new VaultMissingError(vaultId);
	if (!recovery) return openWithSeed(vaultId, lock, await readLockSeed(credentials, lock));
	let answer = await assertWithRecoverySalt(credentials, lock, recovery.salt);
	const twoSaltRefused = !answer;
	if (!answer) {
		recovery.prf = null;
		recovery.flags = null;
		answer = await assertPrf(credentials, {
			rpId: lock.rpId,
			credentialId: lock.credentialId,
			transports: lock.transports,
			first: lockSaltOf(lock),
		});
	}
	const assertion = answer;
	try {
		let seed: Uint8Array;
		try {
			seed = lockSeedFromPrf(assertion.first);
		} finally {
			assertion.first.fill(0);
		}
		const vault = await openWithSeed(vaultId, lock, seed);
		recovery.prf = twoSaltRefused ? null : assertion.second;
		recovery.flags = assertion.flags;
		if (twoSaltRefused) assertion.second?.fill(0);
		return vault;
	} catch (e) {
		assertion.second?.fill(0);
		throw e;
	}
};

export const dropPrfVault = async (vaultId: string, handle: PrfVault | null = null): Promise<void> => {
	if (handle) {
		await handle.clear().catch(() => {});
		handle.lock();
	}
	const storage = await vaultStorage();
	await storage.remove(vaultKeyOf(vaultId));
	await storage.remove(lockKeyOf(vaultId));
};

export interface VaultEntries {
	/** The vault's id; handles with the same id are one vault to writeAccountKeys. */
	readonly id?: string;
	get(name: string): Promise<unknown>;
	set(name: string, value: unknown): Promise<unknown>;
}

export const writeIdentityKeys = async (vault: VaultEntries, keys: IdentityKeys): Promise<void> => {
	await vault.set('sign_skey', new Uint8Array(keys.signSkey));
	await vault.set('crypt_skey', new Uint8Array(keys.cryptSkey));
	await vault.set('contact_skey', bytesToHex(keys.contactSkey));
};

export const storedKeyBytes = (value: unknown): Uint8Array | string | null => {
	if (value instanceof Uint8Array) return new Uint8Array(value);
	if (typeof value === 'string' && value) return value;
	if (value && typeof value === 'object' && !ArrayBuffer.isView(value)) {
		return new Uint8Array(Object.values(value as Record<string, unknown>).map((v) => Number(v)));
	}
	return null;
};

/** The vault already holds entries of another account; nothing was written. */
export class VaultOccupiedError extends Error {
	constructor(readonly entry: string) {
		super(`the vault holds another account (its ${entry} differs); an account is written into an empty vault`);
		this.name = 'VaultOccupiedError';
	}
}

type AccountToStore = DerivedAccount & { accountSeed?: Uint8Array };

const seedError = (detail: string) => new IdentityKeysError('account_seed', `identity keys: ${detail}`);

/** Every key of the account belongs to it, and a seed derives all of them. */
const accountFault = (account: AccountToStore): IdentityKeysError | null => {
	const fault = identityKeypairFault(account);
	if (fault) return new IdentityKeysError(fault);
	if (account.userHash !== userHashOf(account.signPkey)) return new IdentityKeysError('user_hash');
	if (!secp.utils.isValidPrivateKey(account.evmSkey)) return new IdentityKeysError('malformed', 'identity keys: the EVM key is not a secp256k1 secret key');
	if (account.metaSeed.length !== 32) return new IdentityKeysError('malformed', 'identity keys: the meta seed is not 32 bytes');
	if (account.accountSeed === undefined) return null;
	if (account.accountSeed.length !== ACCOUNT_SEED_BYTES) return seedError('the account seed is not 32 bytes');
	const field = accountSeedMismatch(account.accountSeed, account);
	return field ? seedError(`the account seed does not derive its ${field} key`) : null;
};

/** The writer's own copy of every value it may store, taken before its first await. */
const snapshotAccount = (account: AccountToStore): AccountToStore => ({
	userHash: account.userHash,
	signSkey: new Uint8Array(account.signSkey),
	signPkey: new Uint8Array(account.signPkey),
	cryptSkey: new Uint8Array(account.cryptSkey),
	cryptPkey: new Uint8Array(account.cryptPkey),
	contactSkey: new Uint8Array(account.contactSkey),
	contactPkey: new Uint8Array(account.contactPkey),
	evmSkey: new Uint8Array(account.evmSkey),
	metaSeed: new Uint8Array(account.metaSeed),
	...(account.accountSeed !== undefined ? { accountSeed: new Uint8Array(account.accountSeed) } : {}),
});

const wipeSnapshot = (account: AccountToStore): void => {
	for (const secret of [account.signSkey, account.cryptSkey, account.contactSkey, account.evmSkey, account.metaSeed, account.accountSeed]) {
		secret?.fill(0);
	}
};

/**
 * The entries an account is stored as, in the order they are written. The
 * seed goes first and the signing key last. Until the signing key is in, the
 * vault holds no identity to open; and a vault with account entries but no
 * seed is a seedless account, never a seeded write under way.
 */
const accountEntries = (account: AccountToStore): Array<[string, Uint8Array | string]> => [
	...(account.accountSeed ? [['account_seed', accountSeedToHex(account.accountSeed)] as [string, string]] : []),
	['crypt_skey', account.cryptSkey],
	['contact_skey', bytesToHex(account.contactSkey)],
	['evm_skey', bytesToHex(account.evmSkey)],
	['meta_seed', bytesToHex(account.metaSeed)],
	['sign_skey', account.signSkey],
];

const ACCOUNT_ENTRY_NAMES = ['account_seed', 'sign_skey', 'crypt_skey', 'contact_skey', 'evm_skey', 'meta_seed'];

// Account writes and SDK account reads of one vault run one after another within this JS realm,
// so a read never sees entries of a write that has not settled: a PRF handle shares local-vault's
// in-memory copy, which holds a value before storage has committed it.
const accountQueues = new Map<unknown, Promise<void>>();

const accountQueueKey = (vault: VaultEntries): unknown => (typeof vault.id === 'string' && vault.id ? `vault:${vault.id}` : vault);

const oneAtATime = async <T>(vault: VaultEntries, task: () => Promise<T>): Promise<T> => {
	const key = accountQueueKey(vault);
	const run = (accountQueues.get(key) ?? Promise.resolve()).then(task);
	const settled = run.then(() => undefined, () => undefined);
	accountQueues.set(key, settled);
	try {
		return await run;
	} finally {
		if (accountQueues.get(key) === settled) accountQueues.delete(key);
	}
};

/** Refuses, before writing anything, a vault whose account entries are not a prefix of this write. */
const installAccount = async (vault: VaultEntries, entries: Array<[string, Uint8Array | string]>): Promise<void> => {
	const target = new Map(entries);
	const stored = new Map<string, unknown>();
	for (const name of ACCOUNT_ENTRY_NAMES) stored.set(name, await vault.get(name));
	const occupied = [...stored.values()].some((value) => value !== undefined);
	if (occupied && target.has('account_seed') && stored.get('account_seed') === undefined) throw new VaultOccupiedError('account_seed');
	for (const [name, value] of stored) {
		if (value === undefined) continue;
		const wanted = target.get(name);
		if (wanted === undefined || !sameStored(value, wanted)) throw new VaultOccupiedError(name);
	}
	// Storage gets a copy of each key of its own: the writer wipes its copies, never what storage keeps.
	for (const [name, value] of entries) await vault.set(name, value instanceof Uint8Array ? new Uint8Array(value) : value);
};

const sameStored = (stored: unknown, value: Uint8Array | string): boolean => {
	if (typeof value === 'string') return typeof stored === 'string' && stored.toLowerCase() === value;
	const bytes = storedKeyBytes(stored);
	const same = bytes instanceof Uint8Array && bytes.length === value.length && bytes.every((b, i) => b === value[i]);
	if (bytes instanceof Uint8Array) bytes.fill(0);
	return same;
};

/**
 * Every key of an account, and its seed when it has one, as the device vault
 * keeps them: `sign_skey` and `crypt_skey` as bytes, `contact_skey`,
 * `evm_skey`, `meta_seed` and `account_seed` as lowercase hex.
 *
 * The account is copied and checked when the call is made, before anything
 * awaits: the caller may wipe its own copy as soon as the call returns. Nothing
 * is written unless the copy is whole and consistent (its keys pair up, its
 * `user_hash` is its signing key's, and a seed derives every key) and the vault
 * holds no account entries, or only those an earlier failed write of this same
 * account left; then the write is simply repeated. The seed is written first
 * and the signing key last, so an unfinished write never opens. Any other
 * account entry, a seed the vault lacks or one this write lacks included, is
 * refused with VaultOccupiedError before anything is written: an account is
 * never replaced or upgraded in place; it gets a new vault.
 *
 * Concurrency: calls for one vault (one `id`, or one handle without an id) run
 * one at a time within this JS realm, so of two accounts written at once
 * exactly one is installed and the other is refused. readIdentityKeys,
 * readAccountSeed and openVaultIdentity wait in the same line, so they see a
 * write committed or, if it failed, the record storage kept. Writers in other tabs or
 * workers, and direct `set` calls, are not coordinated: the PRF vault keeps a
 * per-realm copy of its entries and stores the whole record on each write.
 */
export const writeAccountKeys = async (vault: VaultEntries, account: AccountToStore): Promise<void> => {
	const owned = snapshotAccount(account);
	let entries: Array<[string, Uint8Array | string]>;
	try {
		const fault = accountFault(owned);
		if (fault) throw fault;
		entries = accountEntries(owned);
	} catch (error) {
		wipeSnapshot(owned);
		throw error;
	}
	try {
		await oneAtATime(vault, () => installAccount(vault, entries));
	} finally {
		wipeSnapshot(owned);
	}
};

/**
 * A vault without an `account_seed` entry holds an account created before
 * seeds and is not checked. One with the entry holds a seeded account: the
 * entry is 64 hex digits, and the EVM key and meta seed are there and, with
 * the identity keys, are what the seed derives. Returns the seed it checked,
 * which the caller wipes, or null.
 */
const checkVaultSeed = async (vault: VaultEntries, keys: IdentityKeys): Promise<Uint8Array | null> => {
	const stored = await vault.get('account_seed');
	const seedField = accountSeedField(stored);
	if (seedField === 'absent') return null;
	if (seedField === 'malformed') throw seedError('the vault account seed is malformed');
	const [evm, meta] = await Promise.all([vault.get('evm_skey'), vault.get('meta_seed')]);
	if (typeof evm !== 'string' || !evm) throw seedError('the seeded vault holds no EVM key');
	if (typeof meta !== 'string' || !meta) throw seedError('the seeded vault holds no meta seed');
	let metaSeed: Uint8Array;
	try {
		metaSeed = hexToBytes(meta.toLowerCase());
	} catch {
		throw seedError('the seeded vault meta seed is malformed');
	}
	const seed = accountSeedFromHex(stored as string);
	try {
		const field = accountSeedMismatch(seed, { ...keys, evmSkey: evm, metaSeed });
		if (field) throw seedError(`the vault account seed does not derive its ${field} key`);
		return seed;
	} catch (error) {
		seed.fill(0);
		throw error;
	} finally {
		metaSeed.fill(0);
	}
};

/**
 * The identity keys and, for a seeded account, the seed checked against them
 * in the same read, made after any account write to this vault has settled.
 */
const readVaultAccount = (
	vault: VaultEntries,
	expected: ExpectedPublicKeys,
): Promise<{ keys: IdentityKeys; seed: Uint8Array | null }> => oneAtATime(vault, () => readSettledAccount(vault, expected));

const readSettledAccount = async (
	vault: VaultEntries,
	expected: ExpectedPublicKeys,
): Promise<{ keys: IdentityKeys; seed: Uint8Array | null }> => {
	const [signSkey, cryptSkey, contactSkey] = await Promise.all(
		['sign_skey', 'crypt_skey', 'contact_skey'].map(async (name) => storedKeyBytes(await vault.get(name))),
	);
	if (!signSkey || !cryptSkey || !contactSkey) throw new IdentityKeysError('malformed', 'the vault holds no identity keys');
	let keys: IdentityKeys;
	try {
		keys = identityKeysFromSecrets({ signSkey, cryptSkey, contactSkey }, expected);
	} finally {
		for (const key of [signSkey, cryptSkey, contactSkey]) if (key instanceof Uint8Array) key.fill(0);
	}
	try {
		return { keys, seed: await checkVaultSeed(vault, keys) };
	} catch (error) {
		wipeIdentityKeys(keys);
		throw error;
	}
};

export const readIdentityKeys = async (vault: VaultEntries, expected: ExpectedPublicKeys = {}): Promise<IdentityKeys> => {
	const { keys, seed } = await readVaultAccount(vault, expected);
	seed?.fill(0);
	return keys;
};

/**
 * The vault's account seed, exactly the one checked against the expected
 * identity and every key the vault holds, or null for an account created
 * before seeds. The caller wipes it.
 */
export const readAccountSeed = async (vault: VaultEntries, expected: ExpectedPublicKeys = {}): Promise<Uint8Array | null> => {
	const { keys, seed } = await readVaultAccount(vault, expected);
	wipeIdentityKeys(keys);
	return seed;
};

/**
 * The identity keys and whether the vault holds a whole account (a seed,
 * checked against the keys in the same read and wiped), in one read.
 */
export const readIdentityKeysWhole = async (vault: VaultEntries, expected: ExpectedPublicKeys = {}): Promise<{ keys: IdentityKeys; whole: boolean }> => {
	const { keys, seed } = await readVaultAccount(vault, expected);
	seed?.fill(0);
	return { keys, whole: seed !== null };
};

export const openVaultIdentity = async (vault: VaultEntries, expected: ExpectedPublicKeys = {}): Promise<IdentityHandle> => {
	const keys = await readIdentityKeys(vault, expected);
	try {
		return openIdentity(keys);
	} finally {
		wipeIdentityKeys(keys);
	}
};
