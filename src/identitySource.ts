import { bytesToHex } from '@noble/hashes/utils';
import { generateAccount, wipeSeededAccount } from './accountSeed.js';
import {
	DeviceAccountsBusyError,
	forgetDeviceAccount,
	readDeviceAccounts,
	rememberDeviceAccount,
	shownDeviceAccount,
	vaultOwnerKey,
	withDeviceAccountsLock,
	type DeviceAccount,
} from './deviceAccounts.js';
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
	prfVaultStored,
	readIdentityKeysWhole,
	writeAccountKeys,
	writeIdentityKeys,
	vaultStorage,
	type Credentials,
	type PrfLockRecord,
	type PrfVault,
	type RawStorage,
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
	 * prompt).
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
	 * Told why an account of this source could not be listed
	 * (DeviceAccountsBusyError when BuckitUp's app held the list's lock for the
	 * whole wait, or a storage error): one create() made, or a 1.7.0 vault
	 * load() opened. The account is kept all the same, and listed on a later
	 * load(). Such a load() waits up to 10 s for the lock.
	 */
	onDeviceListError?: (error: unknown) => void;
}

/** Why the source's account cannot be opened (or deleted) here. */
export type DeviceAccountUnavailable =
	/** The list BuckitUp's app shows has no usable entry for it (removed, or hidden as a failed restore), and the source's own vault of it is gone. */
	| 'not_listed'
	/** Its vault is locked the older way (local-data-lock's passkey), which only BuckitUp's app opens. */
	| 'legacy_lock'
	/** Its vault, or the record of its passkey, is not on this device. */
	| 'no_vault'
	/** Its passkey belongs to another site (rpId). */
	| 'other_site'
	/** Its vault holds the keys of another account, or its owner record names another (deleteAccount). */
	| 'other_account';

/**
 * The account a prfVaultSource keeps cannot be opened (or deleted) by this
 * source. Nothing was opened, made, listed or dropped in its place.
 */
export class DeviceAccountUnavailableError extends Error {
	constructor(
		readonly reason: DeviceAccountUnavailable,
		readonly userHash: string,
	) {
		super(`prfVaultSource: account ${userHash} cannot be opened here (${reason})`);
		this.name = 'DeviceAccountUnavailableError';
	}
}

/**
 * What the source keeps under `storageKey`: JSON `{"vault_id":…}` with the
 * account's `user_hash` (create(), or a listed account: the vault the list
 * last named for it) or `"keys_only":true` (save()); a bare vault id, as
 * 1.7.0 kept it, reads as `{"vault_id":…}`.
 */
type Pointer = { vaultId: string; userHash?: string; keysOnly?: boolean };

const parsePointer = (raw: string | null): Pointer | null => {
	if (raw === null) return null;
	if (raw.startsWith('{')) {
		try {
			const { user_hash, vault_id, keys_only } = JSON.parse(raw) as Record<string, unknown>;
			if (typeof vault_id === 'string' && vault_id) {
				return { vaultId: vault_id, ...(typeof user_hash === 'string' ? { userHash: user_hash } : {}), ...(keys_only === true ? { keysOnly: true } : {}) };
			}
		} catch { /* not JSON: a vault id */ }
	}
	return { vaultId: raw };
};

const pointerText = ({ vaultId, userHash, keysOnly }: Pointer): string =>
	JSON.stringify({ vault_id: vaultId, ...(userHash ? { user_hash: userHash } : {}), ...(keysOnly ? { keys_only: true } : {}) });

/**
 * Secret keys in a PRF passkey vault (./vault), as BuckitUp's own app keeps
 * them: encrypted in IndexedDB with a key that only the passkey's PRF output
 * opens. save() and create() make the passkey, load() asks for it; each needs
 * a user gesture, and load() opens one vault, one prompt. Browsers or
 * authenticators without PRF fail with PrfUnsupportedError and keep what was
 * stored.
 *
 * The source lists the account it makes on the device's list
 * (deviceAccounts), so BuckitUp's app on the same site signs in to it, and
 * opens only accounts it made: with nothing under `storageKey`, has() is
 * false and load() null, whatever the list holds. Opening an account another
 * frontend made is a later step, once BuckitUp's app writes the list from a
 * fresh read under its lock. The list is read as the app shows it, never
 * repaired.
 * - create() makes a whole account (a seed and every key derived from it,
 *   writeAccountKeys), keeps it as `{user_hash, vault_id}` and lists it,
 *   named `name` or `passkeyName`, waiting at most 10 s for the list's lock;
 *   when that fails (onDeviceListError) a later load() lists it.
 * - save(keys) keeps the given keys only, as an import does, and never lists
 *   them: BuckitUp's app could not back such an account up.
 * - load() opens the vault the list shows for the account (after BuckitUp's
 *   app changed its passkey, the new one) and remembers it; it never points
 *   to a vault it cannot open here (locked the older way, another site's
 *   passkey, gone), and keeps the vault that opened instead. When the list
 *   does not show the account, or its vault cannot be opened here, load()
 *   opens the remembered vault, if still there. Then, for a whole account
 *   the list does not have, and whose vault has no owner record (one listed
 *   before has one), it lists it. When the account cannot be opened here,
 *   load() fails with DeviceAccountUnavailableError (`reason`) and has()
 *   stays true: nothing is opened, made, listed or dropped in its place;
 *   clear() lets the source start over.
 * - Before clear() lets go of a whole account the list does not have and
 *   never had (no owner record), it lists it (one prompt to open its vault;
 *   best effort, failures to onDeviceListError), so BuckitUp's app still
 *   reaches it. save() and create() ask for no other passkey: such an
 *   account (its listing failed, and no load() since) stays unlisted.
 *
 * Only save()'s keys-only vault is ever dropped, and only while the list has
 * no entry for it: by clear(), and when save() or create() replace it. Every
 * other vault stays: clear() forgets the pointer, and save() or create()
 * make their vault beside it. clear({ deleteAccount: true }) deletes the
 * source's account from this device, BuckitUp's app included, so only on the
 * user's explicit decision: under the list's lock (at most 10 s, then
 * DeviceAccountsBusyError), a listed account loses its vault and entry only
 * when the vault's owner record names it, or there is none and the vault is
 * the source's own ('other_account' otherwise), and the call fails unless
 * the entry is gone after; the vault the pointer remembers, when another,
 * goes too (unless its owner record names another account). An unlisted
 * account loses the source's own vault of it. A vault that is gone already
 * leaves only the entry to remove. It works on the stored entry: where a
 * failed restore's mark shows the entry it replaced (the one load() opens),
 * the stored entry's vault is deleted, not the replaced one.
 *
 * has() reads only `storageKey`. load(), save(), create() and clear() need
 * libsodium (the `sodium` option or the global) like every vault call. A
 * vault kept by id that is gone (site data cleared) fails load() with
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
	onDeviceListError,
}: PrfVaultSourceOptions): IdentitySource {
	// Looked up on use: where the browser blocks site storage, touching it throws,
	// and that belongs to the call (shown to the user), not to making the source.
	const storage = () => givenStorage ?? globalThis.localStorage;
	const pointer = () => parsePointer(storage().getItem(storageKey));
	const setPointer = (to: Pointer) => storage().setItem(storageKey, pointerText(to));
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
	const report = (e: unknown) => {
		try { onDeviceListError?.(e); } catch { /* the caller's handler */ }
	};
	const records = async () => {
		await requireSodium();
		return vaultStorage();
	};
	/**
	 * The entry for an account as BuckitUp's app shows it (the restore marks of
	 * its stored entry only), from `list` when read already.
	 */
	const shown = async (store: RawStorage, userHash: string, list?: DeviceAccount[]) => {
		const entry = (list ?? (await readDeviceAccounts(store))).find((a) => a.user_hash === userHash);
		const visible = entry && (await shownDeviceAccount(entry, store));
		return visible?.user_hash === userHash ? visible : undefined;
	};
	/** Whether BuckitUp's app shows a vault, as an entry's or as one a failed restore replaced. */
	const shownVault = async (store: RawStorage, vaultId: string) =>
		(await readDeviceAccounts(store, { visible: true })).some((a) => a.vaultId === vaultId);
	/**
	 * Adds the entry of a whole account in the source's vault, under the list's
	 * lock (bounded wait), and follows the account's entry as shown (the list
	 * may have it in another vault). A failure keeps the pointer, which a later
	 * load() lists.
	 */
	const listAccount = async (keys: CardKeySource, own: Pointer, name: string) => {
		const userHash = userHashOf(keys.signPkey);
		try {
			await withDeviceAccountsLock(() => rememberDeviceAccount({ keys, vaultId: own.vaultId, vaultLock: 'prf', name, rename: false }, undefined, { locking: 'held' }));
			const entry = await shown(await records(), userHash);
			if (entry) await follow(own, entry);
		} catch (e) {
			report(e);
		}
	};
	const dropVault = async (vaultId: string, handle?: PrfVault) => {
		const lock = await prfLockOf(vaultId);
		await dropPrfVault(vaultId, handle);
		if (lock) forgetUnusablePasskey(lock.credentialId, lock.rpId);
	};
	/** save()'s vault goes, unless the list names it. */
	const dropKeysOnly = async (vaultId: string) => {
		if (!(await shownVault(await records(), vaultId))) await dropVault(vaultId);
	};
	/** The passkey record of an account's vault, when this source can open it (without asking for the passkey). */
	const lockFor = async ({ vaultId, vaultLock }: Pick<DeviceAccount, 'vaultId' | 'vaultLock'>): Promise<PrfLockRecord | DeviceAccountUnavailable> => {
		if (vaultLock === 'legacy') return 'legacy_lock';
		const [lock, stored] = await Promise.all([prfLockOf(vaultId), prfVaultStored(vaultId)]);
		if (!lock || !stored) return 'no_vault';
		return lock.rpId === rpId ? lock : 'other_site';
	};
	/**
	 * Points to a listed account's entry, when this source can open its vault
	 * (`lock`: known to); otherwise it keeps the vault that opened. A failed
	 * write keeps the pointer as it was, for the next load().
	 */
	const follow = async (own: Pointer, entry: DeviceAccount, lock?: PrfLockRecord) => {
		if (own.userHash === entry.user_hash && own.vaultId === entry.vaultId) return;
		if (!lock && typeof (await lockFor(entry)) === 'string') return;
		try { setPointer({ vaultId: entry.vaultId, userHash: entry.user_hash }); } catch { /* the next load() */ }
	};
	/** Opens a vault (one prompt); with `userHash`, its keys must be that account's. */
	const readKeys = async (vaultId: string, lock: PrfLockRecord, userHash?: string) => {
		const vault = await openPrfVault(vaultId, lock, { credentials });
		try {
			return await readIdentityKeysWhole(vault, userHash ? { userHash } : {});
		} catch (e) {
			if (userHash && e instanceof IdentityKeysError && e.reason === 'user_hash') throw new DeviceAccountUnavailableError('other_account', userHash);
			throw e;
		} finally {
			vault.lock();
		}
	};
	/** The source's own vault, opened: the remembered or listed account's, or one kept by id. */
	const openVault = async ({ vaultId, userHash }: Pointer) => {
		if (!userHash) {
			const lock = await prfLockOf(vaultId);
			if (!lock) throw new VaultMissingError(vaultId);
			return readKeys(vaultId, lock);
		}
		const lock = await lockFor({ vaultId });
		if (typeof lock === 'string') throw new DeviceAccountUnavailableError(lock === 'no_vault' ? 'not_listed' : lock, userHash);
		return readKeys(vaultId, lock, userHash);
	};
	/**
	 * Before clear() lets the pointer go: a whole account in its vault that the
	 * list does not have, and that was never listed (no owner record), is
	 * listed, so BuckitUp's app still reaches it. That opens the vault (one
	 * prompt). Best effort: a failure goes to onDeviceListError.
	 */
	const keepReachable = async (own: Pointer) => {
		if (own.keysOnly) return;
		try {
			const vaultRecords = await records();
			const [entry, owner] = await Promise.all([
				own.userHash ? shown(vaultRecords, own.userHash) : shownVault(vaultRecords, own.vaultId),
				vaultRecords.get(vaultOwnerKey(own.vaultId)),
			]);
			if (entry || owner != null) return;
			const lock = await lockFor({ vaultId: own.vaultId });
			if (typeof lock === 'string') return;
			const { keys, whole } = await readKeys(own.vaultId, lock, own.userHash);
			if (whole) await listAccount(keys, own, passkeyName);
		} catch (e) {
			report(e);
		}
	};
	/** A new vault, filled by `write`, made beside what the source kept; it replaces only save()'s unlisted keys-only vault. */
	const store = async (write: (vault: PrfVault) => Promise<void>, list?: { keys: CardKeySource; name: string }) => {
		await requireSodium();
		const previous = pointer();
		const { vault } = await createPrfVault({ name: passkeyName, credentials, rpId }).catch((e: unknown) => {
			// The passkey exists by now; it can never open a vault.
			if (e instanceof PrfUnsupportedError) forgetUnusablePasskey(e.credentialId, rpId);
			throw e;
		});
		const own: Pointer = list ? { vaultId: vault.id, userHash: userHashOf(list.keys.signPkey) } : { vaultId: vault.id, keysOnly: true };
		try {
			await write(vault);
			setPointer(own);
		} catch (e) {
			await dropVault(vault.id, vault);
			throw e;
		}
		vault.lock();
		if (list) await listAccount(list.keys, own, list.name);
		if (previous?.keysOnly) await dropKeysOnly(previous.vaultId);
	};
	/** clear({ deleteAccount: true }) of the source's account: under the list's lock. */
	const deleteAccount = async ({ vaultId: kept, userHash: own }: Pointer) => {
		const vaultRecords = await records();
		await withDeviceAccountsLock(async () => {
			// The entries as stored, not as shown: forgetDeviceAccount removes those.
			const entry = (await readDeviceAccounts(vaultRecords)).find((a) => (own ? a.user_hash === own : a.vaultId === kept));
			const vaultId = entry?.vaultId ?? kept;
			const [owner, lock, stored] = await Promise.all([vaultRecords.get(vaultOwnerKey(vaultId)), prfLockOf(vaultId), prfVaultStored(vaultId)]);
			const gone = !lock && !stored; // nothing left to drop
			if (!entry) {
				// The source's own vault of an account the list does not have.
				if (!gone && own && owner != null && owner !== own) throw new DeviceAccountUnavailableError('other_account', own);
				if (!gone) await dropVault(kept);
				await forgetDeviceAccount({ vaultId: kept, userHash: own }, vaultRecords, { locking: 'held' });
				return;
			}
			const userHash = entry.user_hash;
			// create() lists before it writes the owner record, which can then fail: its own vault may have none.
			const owned = owner === userHash || (owner == null && vaultId === kept);
			if (!gone && !owned) throw new DeviceAccountUnavailableError('other_account', userHash);
			if (!gone) await dropVault(vaultId);
			await forgetDeviceAccount({ vaultId, userHash }, vaultRecords, { locking: 'held' });
			// The vault the pointer remembers, when another (load() fell back to it): the account's keys go too.
			if (kept !== vaultId) {
				const keptOwner = await vaultRecords.get(vaultOwnerKey(kept));
				if (keptOwner == null || keptOwner === userHash) {
					await dropVault(kept);
					await forgetDeviceAccount({ vaultId: kept, userHash }, vaultRecords, { locking: 'held' });
				}
			}
			// Read back: forget's result says what it wrote, not what the storage kept.
			if ((await readDeviceAccounts(vaultRecords)).some((a) => a.vaultId === vaultId && a.user_hash === userHash)) {
				throw new Error('prfVaultSource: the account\'s entry is still on the device\'s list');
			}
		});
	};
	return {
		load: async () => {
			const own = pointer();
			if (!own) return null;
			const vaultRecords = await records();
			if (own.keysOnly) return (await openVault(own)).keys;
			const list = await readDeviceAccounts(vaultRecords);
			const listed = own.userHash ? await shown(vaultRecords, own.userHash, list) : undefined;
			if (listed) {
				const lock = await lockFor(listed);
				if (typeof lock !== 'string') {
					const { keys } = await readKeys(listed.vaultId, lock, listed.user_hash);
					await follow(own, listed, lock);
					return keys;
				}
				// Its vault cannot be opened here: the remembered one, when this source can open that.
				if (typeof (await lockFor({ vaultId: own.vaultId })) === 'string') throw new DeviceAccountUnavailableError(lock, listed.user_hash);
			}
			const { keys, whole } = await openVault(own);
			const userHash = userHashOf(keys.signPkey);
			const [entry, owner] = await Promise.all([
				listed?.user_hash === userHash ? listed : shown(vaultRecords, userHash, list),
				vaultRecords.get(vaultOwnerKey(own.vaultId)),
			]);
			if (entry) await follow(own, entry);
			else if (whole && owner == null) await listAccount(keys, own, passkeyName);
			return keys;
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
		clear: async ({ deleteAccount: deleting = false } = {}) => {
			const own = pointer();
			if (own?.keysOnly) await dropKeysOnly(own.vaultId);
			else if (own && deleting) await deleteAccount(own);
			else if (own) await keepReachable(own);
			storage().removeItem(storageKey);
		},
		has: async () => pointer() !== null,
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
	if (error instanceof DeviceAccountUnavailableError) return UNAVAILABLE[error.reason];
	if (error instanceof DeviceAccountsBusyError) return error.message;
	return `Could not open the identity: ${error instanceof Error ? error.message : String(error)}`;
}

const UNAVAILABLE: Record<DeviceAccountUnavailable, string> = {
	not_listed: 'This account is not among the accounts BuckitUp shows on this device. Open BuckitUp to check it, or sign out here to start a new account.',
	legacy_lock: 'This account is locked with an older kind of passkey that only BuckitUp itself opens. Open BuckitUp to change its passkey.',
	no_vault: 'This account\'s keys are no longer on this device.',
	other_site: 'This account\'s passkey belongs to another site.',
	other_account: 'The keys kept for this account on this device belong to another account.',
};
