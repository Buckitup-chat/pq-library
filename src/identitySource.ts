import { bytesToHex } from '@noble/hashes/utils';
import { generateAccount, wipeSeededAccount } from './accountSeed.js';
import { forgetDeviceAccount, isFailedRestore, readDeviceAccounts, rememberDeviceAccount, type DeviceAccount } from './deviceAccounts.js';
import { identityKeysFromSecrets, wipeIdentityKeys, type IdentityKeys } from './identity.js';
import { toBase64 } from './signature.js';
import {
	PasskeyMismatchError,
	PrfMissingError,
	PrfUnsupportedError,
	VaultMissingError,
	createPrfVault,
	dropPrfVault,
	openPrfVault,
	prfLockOf,
	readIdentityKeys,
	writeAccountKeys,
	writeIdentityKeys,
	type Credentials,
	type PrfLockRecord,
	type PrfVault,
} from './vault.js';
import { forgetUnusablePasskey } from './vaultLock.js';

/**
 * Where an identity's secret keys live between visits. The embedding app
 * chooses: prfVaultSource (a PRF passkey vault, as BuckitUp's app), its own
 * key store, or — for development only — devLocalSource.
 */
export interface IdentitySource {
	load(): Promise<IdentityKeys | null>;
	save(keys: IdentityKeys): Promise<void>;
	/** Forget the stored keys. */
	clear(): Promise<void>;
	/** Whether load() would find keys, without unlocking anything (no passkey prompt). */
	has(): Promise<boolean>;
	/**
	 * Make and keep a new account the way BuckitUp's app does; without it,
	 * startIdentity generates keys and calls save(). `name` is the account's
	 * name where the source lists it; startIdentity passes the card's name.
	 */
	create?(opts?: { name?: string }): Promise<IdentityKeys>;
}

type KeyValueStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/** What the device's list derives an account's card fields from. */
type CardKeys = Pick<IdentityKeys, 'signSkey' | 'signPkey' | 'cryptPkey' | 'contactPkey'>;

/** Serialized secrets, the same encodings the `origins` slot uses. */
export interface ExportedKeys {
	v: 1;
	user_hash?: string;
	sign_skey: string;
	crypt_skey: string;
	contact_skey: string;
}

export const exportKeys = (keys: IdentityKeys, userHash?: string): ExportedKeys => ({
	v: 1,
	...(userHash ? { user_hash: userHash } : {}),
	sign_skey: toBase64(keys.signSkey),
	crypt_skey: toBase64(keys.cryptSkey),
	contact_skey: bytesToHex(keys.contactSkey),
});

/** Rebuilds and checks the keys (public keys are derived; user_hash, when given, must match). */
export const importKeys = (value: ExportedKeys | string): IdentityKeys => {
	const parsed: ExportedKeys = typeof value === 'string' ? JSON.parse(value) : value;
	if (!parsed || parsed.v !== 1) throw new Error('importKeys: not an exported identity (v1)');
	return identityKeysFromSecrets(
		{ signSkey: parsed.sign_skey, cryptSkey: parsed.crypt_skey, contactSkey: parsed.contact_skey },
		parsed.user_hash ? { userHash: parsed.user_hash } : {},
	);
};

/** Keys held in memory only: tests, or an identity that must not outlive the tab. */
export function memorySource(initial: IdentityKeys | null = null): IdentitySource {
	let stored = initial ? exportKeys(initial) : null;
	return {
		load: async () => (stored ? importKeys(stored) : null),
		save: async (keys) => {
			stored = exportKeys(keys);
		},
		clear: async () => {
			stored = null;
		},
		has: async () => stored !== null,
	};
}

export interface PrfVaultSourceOptions {
	/**
	 * Where this source remembers the id of its vault (the id is not secret).
	 * A browser holds one BuckitUp account; a site's other identities are
	 * personas of it, not vaults of their own. So a source with no id here
	 * opens the account already on the device's list (deviceAccounts), made by
	 * BuckitUp's app or another frontend of the origin, and remembers its id
	 * once it opened; a guest and an owner on one site are the same account.
	 * `<storageKey>:adopted` holds the id of a vault the source opened that
	 * way rather than made, which the source never drops.
	 */
	storageKey: string;
	/** The passkey's name in the browser's passkey list, e.g. "YourTake guest". Also the account's name on the device's list when create() gets none. */
	passkeyName: string;
	credentials?: Credentials;
	/** The passkey's relying party: the site's host name. A vault made on one domain does not open on another. */
	rpId?: string;
	storage?: KeyValueStorage;
	/**
	 * libsodium for the vault's storage, which reads it from `globalThis.sodium`:
	 * e.g. `() => import('libsodium-wrappers').then((m) => m.default)`. Fetched when
	 * the source is made, set as the global once ready, fetched again after a
	 * failure. Without it the page sets the global itself.
	 */
	sodium?: () => Promise<{ ready: Promise<unknown> }>;
	/**
	 * Which device account a source with no vault id of its own opens. Called
	 * with the accounts on the device's list that a PRF passkey of this `rpId`
	 * locks, in list order (at least one), less those BuckitUp's app hides as
	 * failed restores (deviceAccounts `isFailedRestore`). Default: the first. null: none, and
	 * startIdentity creates a new account.
	 */
	pick?: (accounts: DeviceAccount[]) => DeviceAccount | null;
	/**
	 * Told of a failed write of the device's list. The list is written after
	 * the vault is stored or opened, and a failure keeps the vault and the keys:
	 * the call still succeeds, and the account is listed on a later load(). An
	 * entry of a dropped vault that could not be removed stays on the list.
	 */
	onDeviceListError?: (error: unknown) => void;
}

/**
 * Secret keys in a PRF passkey vault (./vault), as BuckitUp's own app keeps
 * them: encrypted in IndexedDB with a key that only the passkey's PRF output
 * opens. save() and create() make the passkey, load() asks for it; each needs
 * a user gesture. Either replaces a vault this source made, once the new one
 * holds the keys. Browsers or authenticators without PRF fail with
 * PrfUnsupportedError and keep what was stored.
 *
 * One account per browser. The source's vaults are on the device's list of
 * accounts (deviceAccounts), the one BuckitUp's app signs in from: a vault
 * it stores is added (named by create()'s `name`, else `passkeyName`), one it
 * drops is taken off, and load() adds a vault listed nowhere yet (made by
 * pq-client 1.7.0). A source with no vault id under `storageKey` opens the
 * account on that list (see `pick`): has() is true, load() opens it and
 * remembers its id. So startIdentity opens the device's account rather than
 * making a second one; create() called directly still makes a new one.
 *
 * A source never destroys an account it did not make. For a vault it opened
 * from the list, clear() forgets only its id, and save() or create() make
 * their new vault beside it: the vault and its entry stay, for BuckitUp's
 * app. A vault the source made (or one of pq-client 1.7.0) it replaces and
 * drops as before.
 *
 * A remembered vault that is gone (site data cleared) fails load() with
 * VaultMissingError rather than starting a new identity unnoticed; clear()
 * forgets it. A vault this source drops, or a passkey that turned out
 * unusable, is reported to the browser's passkey list where it supports that
 * (forgetUnusablePasskey), so dead passkeys do not pile up.
 *
 * create() makes a whole account, as BuckitUp's app does: a seed and every
 * key derived from it (writeAccountKeys). save() keeps the given keys only,
 * as an import does.
 */
export function prfVaultSource({
	storageKey,
	passkeyName,
	credentials = globalThis.navigator?.credentials,
	rpId = globalThis.location?.hostname,
	storage: givenStorage,
	sodium,
	pick = (accounts) => accounts[0] ?? null,
	onDeviceListError,
}: PrfVaultSourceOptions): IdentitySource {
	// Looked up on use: where the browser blocks site storage, touching it throws,
	// and that belongs to the call (shown to the user), not to making the source.
	const storage = () => givenStorage ?? globalThis.localStorage;
	// The id of a vault opened from the device's list; it counts only while the pointer holds the same id.
	const adoptedKey = `${storageKey}:adopted`;
	const adopted = (vaultId: string) => storage().getItem(adoptedKey) === vaultId;
	let sodiumReady: Promise<void> | undefined;
	const requireSodium = async () => {
		if ((globalThis as { sodium?: unknown }).sodium) return;
		if (!sodium) throw new Error('prfVaultSource: pass the sodium option or set globalThis.sodium');
		await (sodiumReady ??= sodium()
			.then(async (lib) => {
				await lib.ready;
				(globalThis as { sodium?: unknown }).sodium = lib;
			})
			.catch((e: unknown) => {
				sodiumReady = undefined;
				throw e;
			}));
	};
	if (sodium) requireSodium().catch(() => {}); // a failure shows on the call that needs it
	const list = async (change: () => Promise<unknown>) => {
		try {
			await change();
		} catch (e) {
			try { onDeviceListError?.(e); } catch { /* the caller's handler */ }
		}
	};
	const remember = (keys: CardKeys, vaultId: string, name: string, rename = true) =>
		list(() => rememberDeviceAccount({ keys, vaultId, vaultLock: 'prf', name, rename }));
	const drop = async (vaultId: string, handle?: PrfVault) => {
		const lock = await prfLockOf(vaultId);
		await dropPrfVault(vaultId, handle);
		if (lock) forgetUnusablePasskey(lock.credentialId, lock.rpId);
		await list(() => forgetDeviceAccount({ vaultId }));
	};
	/** A new vault, filled by `write`, replaces the one this source made once it holds the keys; an adopted one stays. */
	const store = async (write: (vault: PrfVault) => Promise<void>, keys: CardKeys, name?: string) => {
		await requireSodium();
		const previous = storage().getItem(storageKey);
		const previousAdopted = previous !== null && adopted(previous);
		const { vault } = await createPrfVault({ name: passkeyName, credentials, rpId }).catch((e: unknown) => {
			// The passkey exists by now; it can never open a vault.
			if (e instanceof PrfUnsupportedError) forgetUnusablePasskey(e.credentialId, rpId);
			throw e;
		});
		try {
			await write(vault);
			storage().setItem(storageKey, vault.id);
		} catch (e) {
			await drop(vault.id, vault);
			throw e;
		}
		vault.lock();
		// A mark left behind names another vault than the pointer, so it no longer counts.
		try { storage().removeItem(adoptedKey); } catch { /* stale, harmless */ }
		await remember(keys, vault.id, name || passkeyName);
		if (previous && !previousAdopted) await drop(previous);
	};
	const readKeys = async (vaultId: string, lock: PrfLockRecord, expected: { userHash?: string } = {}) => {
		const vault = await openPrfVault(vaultId, lock, { credentials });
		try {
			return await readIdentityKeys(vault, expected);
		} finally {
			vault.lock();
		}
	};
	/** The device account a source with no vault of its own opens. */
	const deviceAccount = async () => {
		await requireSodium();
		const eligible: Array<{ account: DeviceAccount; lock: PrfLockRecord }> = [];
		for (const account of await readDeviceAccounts()) {
			if (account.vaultLock !== 'prf') continue;
			const lock = await prfLockOf(account.vaultId);
			if (lock && lock.rpId === rpId && !(await isFailedRestore(account))) eligible.push({ account, lock });
		}
		if (!eligible.length) return null;
		const chosen = pick(eligible.map(({ account }) => account));
		return eligible.find(({ account }) => chosen && account.vaultId === chosen.vaultId && account.user_hash === chosen.user_hash) ?? null;
	};
	return {
		load: async () => {
			const vaultId = storage().getItem(storageKey);
			if (!vaultId) {
				const found = await deviceAccount();
				if (!found) return null;
				// The vault must hold the account its entry names.
				const keys = await readKeys(found.account.vaultId, found.lock, { userHash: found.account.user_hash });
				try {
					// The mark first: a pointer without it would let clear() drop the account.
					storage().setItem(adoptedKey, found.account.vaultId);
					storage().setItem(storageKey, found.account.vaultId);
				} catch (e) {
					wipeIdentityKeys(keys);
					throw e;
				}
				return keys;
			}
			await requireSodium();
			const lock = await prfLockOf(vaultId);
			if (!lock) throw new VaultMissingError(vaultId);
			const keys = await readKeys(vaultId, lock);
			// A vault listed nowhere (made by pq-client 1.7.0) is added; a listed one keeps its name.
			await remember(keys, vaultId, passkeyName, false);
			return keys;
		},
		save: (keys) => store((vault) => writeIdentityKeys(vault, keys), keys),
		create: async ({ name }: { name?: string } = {}) => {
			const account = generateAccount();
			try {
				await store((vault) => writeAccountKeys(vault, account), account, name);
				// Copies of the secrets, which the wipe below zeroes.
				const copy = (bytes: Uint8Array) => new Uint8Array(bytes);
				return {
					signSkey: copy(account.signSkey),
					signPkey: account.signPkey,
					cryptSkey: copy(account.cryptSkey),
					cryptPkey: account.cryptPkey,
					contactSkey: copy(account.contactSkey),
					contactPkey: account.contactPkey,
				};
			} finally {
				wipeSeededAccount(account);
			}
		},
		clear: async () => {
			const vaultId = storage().getItem(storageKey);
			if (vaultId && !adopted(vaultId)) {
				await requireSodium();
				await drop(vaultId);
			}
			// The pointer first: the mark must outlive it.
			storage().removeItem(storageKey);
			storage().removeItem(adoptedKey);
		},
		has: async () => storage().getItem(storageKey) !== null || (await deviceAccount()) !== null,
	};
}

/**
 * INSECURE — proof of concept only. Secret keys in plain localStorage: any
 * script on the origin (an XSS, a compromised dependency, a browser
 * extension) reads them. A product build replaces this with a vault.
 */
export function devLocalSource(storageKey: string, storage: KeyValueStorage = globalThis.localStorage): IdentitySource {
	return {
		load: async () => {
			const raw = storage.getItem(storageKey);
			return raw ? importKeys(raw) : null;
		},
		save: async (keys) => storage.setItem(storageKey, JSON.stringify(exportKeys(keys))),
		clear: async () => storage.removeItem(storageKey),
		has: async () => storage.getItem(storageKey) !== null,
	};
}

/** One line for a person, from a failed identity start (startIdentity). */
export function describeIdentityError(error: unknown): string {
	if (error instanceof PrfUnsupportedError) return `This ${error.reason} cannot lock keys with a passkey (no WebAuthn PRF). Try another browser or device.`;
	if (error instanceof VaultMissingError) return 'The keys this browser had are gone (site data cleared).';
	if (error instanceof PasskeyMismatchError) return 'A different passkey answered; choose the one this site saved for these keys.';
	if (error instanceof PrfMissingError) return 'The passkey did not unlock the keys.';
	if (error instanceof DOMException && error.name === 'NotAllowedError') return 'The passkey prompt was cancelled or timed out.';
	return `Could not open the identity: ${error instanceof Error ? error.message : String(error)}`;
}
