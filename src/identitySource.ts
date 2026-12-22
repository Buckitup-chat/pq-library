import { bytesToHex } from '@noble/hashes/utils';
import { generateAccount, wipeSeededAccount } from './accountSeed.js';
import { forgetDeviceAccount, readDeviceAccounts, rememberDeviceAccount, vaultOwnerKey, type DeviceAccount } from './deviceAccounts.js';
import { IdentityKeysError, identityKeysFromSecrets, userHashOf, type CardKeySource, type IdentityKeys } from './identity.js';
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
	vaultStorage,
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
	/**
	 * Forget the stored keys. A source whose keys are an account other apps
	 * share (prfVaultSource) only stops using it, unless `deleteAccount`:
	 * that deletes the account from the device, BuckitUp's app included, so
	 * pass it only on the user's explicit decision.
	 */
	clear(opts?: { deleteAccount?: boolean }): Promise<void>;
	/**
	 * Whether load() would find keys, without unlocking anything (no passkey
	 * prompt). prfVaultSource without a vault id of its own reads the device's
	 * list for it, which needs libsodium (its `sodium` option or the global).
	 */
	has(): Promise<boolean>;
	/**
	 * Make and keep a new account the way BuckitUp's app does; without it,
	 * startIdentity generates keys and calls save(). `name` is the account's
	 * name where the source lists it; startIdentity passes the card's name.
	 */
	create?(opts?: { name?: string }): Promise<IdentityKeys>;
}

type KeyValueStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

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
	/** Where this source keeps which vault or listed account is its own (not secret); see prfVaultSource. */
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
	 * Which device account a source with no account of its own opens. Called
	 * with the accounts on the device's list as BuckitUp's app shows it (no
	 * failed restores) that a PRF passkey of this `rpId` locks, in list order
	 * (at least one); return one of them, or a copy. Default: the first. null:
	 * none, and startIdentity creates a new account. Called again without an
	 * account whose vault turned out gone or to hold another account.
	 */
	pick?: (accounts: DeviceAccount[]) => DeviceAccount | null;
	/**
	 * Told of a failed write of the device's list. The list is written after
	 * the vault is stored or opened, and a failure keeps the vault and the keys:
	 * the call still succeeds, and a new account is listed on a later load().
	 */
	onDeviceListError?: (error: unknown) => void;
}

/**
 * What the source keeps under `storageKey`: the id of a vault it made that is
 * not on the device's list (a plain string, as 1.7.0 kept it), or a listed
 * account (JSON `{"user_hash":…}`), whose vault the list names.
 */
type Pointer = { vaultId: string } | { userHash: string };

const parsePointer = (raw: string | null): Pointer | null => {
	if (raw === null) return null;
	if (raw.startsWith('{')) {
		try {
			const { user_hash } = JSON.parse(raw) as { user_hash?: unknown };
			if (typeof user_hash === 'string') return { userHash: user_hash };
		} catch { /* not JSON: a vault id */ }
	}
	return { vaultId: raw };
};

const listedPointer = (userHash: string) => JSON.stringify({ user_hash: userHash });

/** A vault that cannot hold the account its entry names: gone, or another account's keys. */
const unusableVault = (e: unknown) => e instanceof VaultMissingError || (e instanceof IdentityKeysError && e.reason === 'user_hash');

/**
 * Secret keys in a PRF passkey vault (./vault), as BuckitUp's own app keeps
 * them: encrypted in IndexedDB with a key that only the passkey's PRF output
 * opens. save() and create() make the passkey, load() asks for it; each needs
 * a user gesture. Browsers or authenticators without PRF fail with
 * PrfUnsupportedError and keep what was stored.
 *
 * One BuckitUp account per browser; a site's other identities are personas
 * of it. Accounts are on the device's list (deviceAccounts), the one
 * BuckitUp's app signs in from:
 * - create() makes a whole account (a seed and every key derived from it,
 *   writeAccountKeys) and lists it, named `name` or `passkeyName`.
 * - save(keys) keeps the given keys only, as an import does, and never lists
 *   them: BuckitUp's app could not back such an account up.
 * - A source with no account of its own opens one on the list (see `pick`),
 *   made by BuckitUp's app or another frontend of the origin: has() is true,
 *   load() opens it. So startIdentity opens the device's account rather than
 *   making a second one, and a guest and an owner on one site are that one
 *   account; create() called directly still makes a new one.
 * - A listed account is kept as its `user_hash` (JSON `{"user_hash":…}`
 *   under `storageKey`), and load() opens the vault the list names for it
 *   now: after BuckitUp's app changed its passkey, the new one. When the list
 *   no longer has it (the app made another account the master, or removed
 *   it), load() goes on as a source with no account; it never lists it again.
 * - A vault the source made and that is not listed is kept as its id (a plain
 *   string, as 1.7.0 kept it). load() lists it when it holds a whole account
 *   and no app claims it (no owner record), as one made by 1.7.0.
 *
 * A source never destroys a listed account unless told to: clear() forgets
 * which account is its own, and save() or create() make their vault beside
 * it. clear({ deleteAccount: true }) drops its vault and its entry: the
 * account is gone from this device, BuckitUp's app included, so only on the
 * user's explicit decision. A vault kept by id is replaced (save, create) and
 * dropped (clear) as before.
 *
 * has() and load() of a source with no vault id read the device's list, which
 * needs libsodium (the `sodium` option or the global) like every vault call.
 * A remembered vault that is gone (site data cleared) fails load() with
 * VaultMissingError rather than starting a new identity unnoticed; clear()
 * forgets it. A vault this source drops, or a passkey that turned out
 * unusable, is reported to the browser's passkey list where it supports that
 * (forgetUnusablePasskey), so dead passkeys do not pile up.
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
	const pointer = () => parsePointer(storage().getItem(storageKey));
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
	const bestEffort = async <T>(change: () => Promise<T>): Promise<T | undefined> => {
		try {
			return await change();
		} catch (e) {
			try { onDeviceListError?.(e); } catch { /* the caller's handler */ }
			return undefined;
		}
	};
	/** Lists the account; resolves whether the list now names this vault for it. */
	const listAccount = async (keys: CardKeySource, vaultId: string, options: { name: string; rename?: boolean; replaces?: string }) => {
		const listed = await bestEffort(() => rememberDeviceAccount({ keys, vaultId, vaultLock: 'prf', ...options }));
		return !!listed && listed.kind !== 'other_vault';
	};
	/** The source's pointer names the account from now on; a failure leaves the vault id, which the next load() turns into this. */
	const pointAt = (userHash: string) => {
		try { storage().setItem(storageKey, listedPointer(userHash)); } catch { /* the next load() */ }
	};
	const dropVault = async (vaultId: string, handle?: PrfVault) => {
		const lock = await prfLockOf(vaultId);
		await dropPrfVault(vaultId, handle);
		if (lock) forgetUnusablePasskey(lock.credentialId, lock.rpId);
	};
	type Candidate = { account: DeviceAccount; lock: PrfLockRecord };
	/** The listed accounts this source can open: shown by the app, not locked the old way, with a PRF lock of this rpId. */
	const candidates = async (): Promise<Candidate[]> => {
		await requireSodium();
		const accounts = (await readDeviceAccounts(await vaultStorage(), { visible: true })).filter((a) => a.vaultLock !== 'legacy');
		const locks = await Promise.all(accounts.map((a) => prfLockOf(a.vaultId)));
		return accounts.flatMap((account, i) => {
			const lock = locks[i];
			return lock && lock.rpId === rpId ? [{ account, lock }] : [];
		});
	};
	const chosen = (list: Candidate[]) => {
		const choice = list.length ? pick(list.map(({ account }) => account)) : null;
		return list.find(({ account }) => choice && account.vaultId === choice.vaultId && account.user_hash === choice.user_hash) ?? null;
	};
	const ownCandidate = (list: Candidate[], own: Pointer | null) =>
		own && 'userHash' in own ? list.find(({ account }) => account.user_hash === own.userHash) ?? null : null;
	const readKeys = async (vaultId: string, lock: PrfLockRecord, expected: { userHash?: string } = {}) => {
		const vault = await openPrfVault(vaultId, lock, { credentials });
		try {
			const keys = await readIdentityKeys(vault, expected);
			// A whole account has its seed; readIdentityKeys checked it against the keys.
			return { keys, whole: (await vault.get('account_seed')) !== undefined };
		} finally {
			vault.lock();
		}
	};
	/** Opens a device account (pick), passing over ones whose vault cannot hold it; the user's own refusals surface. */
	const adopt = async (list: Candidate[]) => {
		for (let rest = list; ;) {
			const candidate = chosen(rest);
			if (!candidate) return null;
			const { account, lock } = candidate;
			try {
				const { keys } = await readKeys(account.vaultId, lock, { userHash: account.user_hash });
				pointAt(account.user_hash);
				return keys;
			} catch (e) {
				if (!unusableVault(e)) throw e;
				rest = rest.filter((c) => c !== candidate);
			}
		}
	};
	/** A new vault, filled by `write`; it replaces a vault kept by id, and is made beside a listed account. */
	const store = async (write: (vault: PrfVault) => Promise<void>, list?: { keys: CardKeySource; name: string }) => {
		await requireSodium();
		const previous = pointer();
		const replaced = previous && 'vaultId' in previous ? previous.vaultId : undefined;
		const { vault } = await createPrfVault({ name: passkeyName, credentials, rpId }).catch((e: unknown) => {
			// The passkey exists by now; it can never open a vault.
			if (e instanceof PrfUnsupportedError) forgetUnusablePasskey(e.credentialId, rpId);
			throw e;
		});
		try {
			await write(vault);
			storage().setItem(storageKey, vault.id);
		} catch (e) {
			await dropVault(vault.id, vault);
			throw e;
		}
		vault.lock();
		if (list) {
			if (await listAccount(list.keys, vault.id, { name: list.name, replaces: replaced })) pointAt(userHashOf(list.keys.signPkey));
		} else if (replaced) {
			await bestEffort(() => forgetDeviceAccount({ vaultId: replaced }));
		}
		if (replaced) await dropVault(replaced);
	};
	return {
		load: async () => {
			const own = pointer();
			if (own && 'vaultId' in own) {
				await requireSodium();
				const lock = await prfLockOf(own.vaultId);
				if (!lock) throw new VaultMissingError(own.vaultId);
				const { keys, whole } = await readKeys(own.vaultId, lock);
				const userHash = userHashOf(keys.signPkey);
				const vaultRecords = await vaultStorage();
				const listedHere = (await readDeviceAccounts(vaultRecords)).some((a) => a.user_hash === userHash && a.vaultId === own.vaultId);
				// Listed already (a pointer write that failed), or a whole account of 1.7.0 no app claims.
				if (listedHere || (whole && (await vaultRecords.get(vaultOwnerKey(own.vaultId))) == null
					&& (await listAccount(keys, own.vaultId, { name: passkeyName, rename: false })))) pointAt(userHash);
				return keys;
			}
			const list = await candidates();
			const mine = ownCandidate(list, own);
			if (mine) return (await readKeys(mine.account.vaultId, mine.lock, { userHash: mine.account.user_hash })).keys;
			return adopt(list);
		},
		save: (keys) => store((vault) => writeIdentityKeys(vault, keys)),
		create: async ({ name }: { name?: string } = {}) => {
			const account = generateAccount();
			try {
				await store((vault) => writeAccountKeys(vault, account), { keys: account, name: name || passkeyName });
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
		clear: async ({ deleteAccount = false } = {}) => {
			const own = pointer();
			if (own && 'vaultId' in own) {
				await requireSodium();
				await dropVault(own.vaultId);
				await bestEffort(() => forgetDeviceAccount({ vaultId: own.vaultId }));
			} else if (own && deleteAccount) {
				await requireSodium();
				const vaultRecords = await vaultStorage();
				const entry = (await readDeviceAccounts(vaultRecords)).find((a) => a.user_hash === own.userHash);
				if (entry) {
					await dropVault(entry.vaultId);
					await forgetDeviceAccount({ vaultId: entry.vaultId, userHash: own.userHash }, vaultRecords);
				}
			}
			storage().removeItem(storageKey);
		},
		has: async () => {
			const own = pointer();
			if (own && 'vaultId' in own) return true;
			const list = await candidates();
			return !!ownCandidate(list, own) || !!chosen(list);
		},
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
