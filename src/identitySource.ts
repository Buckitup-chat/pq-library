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
	/** The list BuckitUp's app shows has no entry for it (removed, or hidden as a failed restore), and the source's own vault of it is gone. */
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

/** What the source keeps under `storageKey`. */
type Pointer =
	/** A listed account: JSON `{"user_hash":…,"vault_id":…}`, the vault the list last named for it (`vault_id` may be missing). */
	| { kind: 'account'; userHash: string; vaultId?: string }
	/** A vault it made, not listed (yet): the id as is, as 1.7.0 kept it. */
	| { kind: 'vault'; vaultId: string }
	/** save()'s vault, keys only and never listed by the source: JSON `{"vault_id":…,"keys_only":true}`. */
	| { kind: 'keys'; vaultId: string };

const parsePointer = (raw: string | null): Pointer | null => {
	if (raw === null) return null;
	if (raw.startsWith('{')) {
		try {
			const { user_hash, vault_id, keys_only } = JSON.parse(raw) as Record<string, unknown>;
			const vaultId = typeof vault_id === 'string' && vault_id ? vault_id : undefined;
			if (typeof user_hash === 'string') return { kind: 'account', userHash: user_hash, ...(vaultId ? { vaultId } : {}) };
			if (vaultId && keys_only === true) return { kind: 'keys', vaultId };
		} catch { /* not JSON: a vault id */ }
	}
	return { kind: 'vault', vaultId: raw };
};

const pointerText = (pointer: Pointer): string => {
	if (pointer.kind === 'account') return JSON.stringify({ user_hash: pointer.userHash, ...(pointer.vaultId ? { vault_id: pointer.vaultId } : {}) });
	if (pointer.kind === 'keys') return JSON.stringify({ vault_id: pointer.vaultId, keys_only: true });
	return pointer.vaultId;
};

/**
 * Secret keys in a PRF passkey vault (./vault), as BuckitUp's own app keeps
 * them: encrypted in IndexedDB with a key that only the passkey's PRF output
 * opens. save() and create() make the passkey, load() asks for it; each needs
 * a user gesture, and load() opens one vault, one prompt. Browsers or
 * authenticators without PRF fail with PrfUnsupportedError and keep what was
 * stored.
 *
 * One BuckitUp account per browser; a site's other identities are personas
 * of it. The source lists the account it makes on the device's list
 * (deviceAccounts), so BuckitUp's app on the same site signs in to it. It
 * only ever opens an account it made itself: a source with nothing of its
 * own has() nothing and load()s null, whatever the list holds. It reads the
 * list as the app shows it and never repairs it.
 * - create() makes a whole account (a seed and every key derived from it,
 *   writeAccountKeys) and lists it, named `name` or `passkeyName`, waiting
 *   at most 10 s for the list's lock. When it cannot list it (onDeviceListError)
 *   the account is kept by its vault id and listed by a later load().
 * - save(keys) keeps the given keys only, as an import does, and never lists
 *   them: BuckitUp's app could not back such an account up.
 * - A listed account is kept as its `user_hash` and the vault the list named
 *   for it (JSON under `storageKey`). load() opens the vault the list shows
 *   for it now (after BuckitUp's app changed its passkey, the new one) and
 *   remembers that vault. When the list does not show it, load() opens the
 *   vault it remembers, if that is still there, without listing it again;
 *   when that is gone too, or the listed vault cannot be opened here (locked
 *   the older way, gone, another site's passkey, another account's keys),
 *   load() fails with DeviceAccountUnavailableError and has() stays true: no
 *   other account is opened or made in its place. clear() then lets the
 *   source start over.
 * - A vault kept by id (1.7.0, or a create() not listed yet) is opened. When
 *   the list has its account, in this vault or another, the source keeps the
 *   account by `user_hash` from then on. When the list does not, a whole
 *   account is listed, unless the vault has an owner record (one this library
 *   listed and the list no longer has, e.g. one BuckitUp's app removed): that
 *   is never listed again.
 * Opening an account the source did not make (one BuckitUp's app made, so a
 * guest and an owner on one site would share it) is a later step, once
 * BuckitUp's app writes the list from a fresh read under its lock.
 *
 * Only save()'s keys-only vault is ever dropped, and only while the list has
 * no entry for it: by clear(), and when save() or create() replace it. Every
 * other vault stays: clear() forgets which account is the source's own, and
 * save() or create() make their vault beside it.
 * clear({ deleteAccount: true }) deletes the source's account from this
 * device, BuckitUp's app included, so only on the user's explicit decision.
 * It waits at most 10 s for the list's lock (DeviceAccountsBusyError) and
 * works on the list as read under it. A listed account (by `user_hash`; a
 * vault kept by id: the entry of that vault) loses its vault and its entry,
 * only when the vault's owner record names that account (else
 * DeviceAccountUnavailableError 'other_account'), and the call fails unless
 * the entry is gone after. An account the list does not have loses the
 * source's own vault of it: the vault kept by id, or the one the pointer
 * remembers while it is still there (unless its owner record names another
 * account); with neither, DeviceAccountUnavailableError 'not_listed'.
 *
 * has() reads only `storageKey`. load(), save(), create() and clear() need
 * libsodium (the `sodium` option or the global) like every vault call. A
 * remembered vault that is gone (site data cleared) fails load() with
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
	/** Points to a listed account: a failed write keeps the pointer as it was, for the next load(). */
	const followList = (account: DeviceAccount) => {
		try { setPointer({ kind: 'account', userHash: account.user_hash, vaultId: account.vaultId }); } catch { /* the next load() */ }
	};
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
	const records = async () => {
		await requireSodium();
		return vaultStorage();
	};
	/**
	 * Adds the entry of a whole account in a vault this source made, under the
	 * list's lock (bounded wait); then the pointer names the account. A failure
	 * keeps the pointer, which a later load() lists.
	 */
	const listAccount = async (keys: CardKeySource, vaultId: string, name: string) => {
		let listed;
		try {
			listed = await withDeviceAccountsLock(() => rememberDeviceAccount({ keys, vaultId, vaultLock: 'prf', name, rename: false }, undefined, { locking: 'held' }));
		} catch (e) {
			try { onDeviceListError?.(e); } catch { /* the caller's handler */ }
			return;
		}
		followList(listed.account);
	};
	const dropVault = async (vaultId: string, handle?: PrfVault) => {
		const lock = await prfLockOf(vaultId);
		await dropPrfVault(vaultId, handle);
		if (lock) forgetUnusablePasskey(lock.credentialId, lock.rpId);
	};
	const listed = async (store: RawStorage, match: (account: DeviceAccount) => boolean, visible = false) => (await readDeviceAccounts(store, { visible })).find(match);
	/** save()'s vault goes, unless the list names it. */
	const dropKeysOnly = async (vaultId: string) => {
		if (!(await listed(await records(), (a) => a.vaultId === vaultId))) await dropVault(vaultId);
	};
	/** The passkey record of an account's vault, when this source can open it (without asking for the passkey). */
	const lockFor = async ({ vaultId, vaultLock }: Pick<DeviceAccount, 'vaultId' | 'vaultLock'>): Promise<PrfLockRecord | DeviceAccountUnavailable> => {
		if (vaultLock === 'legacy') return 'legacy_lock';
		const [lock, stored] = await Promise.all([prfLockOf(vaultId), prfVaultStored(vaultId)]);
		if (!lock || !stored) return 'no_vault';
		return lock.rpId === rpId ? lock : 'other_site';
	};
	const readKeys = async (vaultId: string, lock: PrfLockRecord, expected: { userHash?: string } = {}) => {
		const vault = await openPrfVault(vaultId, lock, { credentials });
		try {
			return await readIdentityKeysWhole(vault, expected);
		} finally {
			vault.lock();
		}
	};
	/** Opens an account's vault (one prompt); its keys must be the account's. */
	const openAccount = async (vaultId: string, userHash: string, lock: PrfLockRecord) => {
		try {
			return (await readKeys(vaultId, lock, { userHash })).keys;
		} catch (e) {
			if (e instanceof IdentityKeysError && e.reason === 'user_hash') throw new DeviceAccountUnavailableError('other_account', userHash);
			throw e;
		}
	};
	/** The source's listed account: the vault the list shows for it, else the vault the pointer remembers. */
	const openOwn = async (store: RawStorage, own: Extract<Pointer, { kind: 'account' }>) => {
		const { userHash } = own;
		const entry = await listed(store, (a) => a.user_hash === userHash, true);
		if (entry) {
			const lock = await lockFor(entry);
			if (typeof lock === 'string') throw new DeviceAccountUnavailableError(lock, userHash);
			const keys = await openAccount(entry.vaultId, userHash, lock);
			if (entry.vaultId !== own.vaultId) followList(entry);
			return keys;
		}
		const lock = own.vaultId ? await lockFor({ vaultId: own.vaultId }) : 'no_vault';
		if (lock === 'no_vault') throw new DeviceAccountUnavailableError('not_listed', userHash);
		if (typeof lock === 'string') throw new DeviceAccountUnavailableError(lock, userHash);
		return openAccount(own.vaultId!, userHash, lock);
	};
	/** A vault kept by id: opened; then the source follows the list's entry of its account, or lists it. */
	const openKept = async (store: RawStorage, own: { kind: 'vault' | 'keys'; vaultId: string }) => {
		const lock = await prfLockOf(own.vaultId);
		if (!lock) throw new VaultMissingError(own.vaultId);
		const { keys, whole } = await readKeys(own.vaultId, lock);
		if (own.kind !== 'vault') return keys;
		const userHash = userHashOf(keys.signPkey);
		const entry = await listed(store, (a) => a.user_hash === userHash);
		if (entry) followList(entry);
		else if (whole && (await store.get(vaultOwnerKey(own.vaultId))) == null) await listAccount(keys, own.vaultId, passkeyName);
		return keys;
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
		try {
			await write(vault);
			setPointer(list ? { kind: 'vault', vaultId: vault.id } : { kind: 'keys', vaultId: vault.id });
		} catch (e) {
			await dropVault(vault.id, vault);
			throw e;
		}
		vault.lock();
		if (list) await listAccount(list.keys, vault.id, list.name);
		if (previous?.kind === 'keys') await dropKeysOnly(previous.vaultId);
	};
	/** clear({ deleteAccount: true }) of a listed account, or of a vault kept by id: under the list's lock. */
	const deleteAccount = async (own: Exclude<Pointer, { kind: 'keys' }>) => {
		const vaultRecords = await records();
		await withDeviceAccountsLock(async () => {
			const entry = own.kind === 'account'
				? await listed(vaultRecords, (a) => a.user_hash === own.userHash)
				: await listed(vaultRecords, (a) => a.vaultId === own.vaultId);
			if (!entry) {
				// The source's own vault of an account the list does not have.
				if (own.kind === 'account' && !(own.vaultId && (await prfVaultStored(own.vaultId)))) throw new DeviceAccountUnavailableError('not_listed', own.userHash);
				const kept = own.vaultId as string;
				const owner = await vaultRecords.get(vaultOwnerKey(kept));
				if (own.kind === 'account' && owner != null && owner !== own.userHash) throw new DeviceAccountUnavailableError('other_account', own.userHash);
				await dropVault(kept);
				if (owner != null) await vaultRecords.remove(vaultOwnerKey(kept));
				return;
			}
			const { vaultId, user_hash: userHash } = entry;
			if ((await vaultRecords.get(vaultOwnerKey(vaultId))) !== userHash) throw new DeviceAccountUnavailableError('other_account', userHash);
			await dropVault(vaultId);
			await forgetDeviceAccount({ vaultId, userHash }, vaultRecords, { locking: 'held' });
			if (await listed(vaultRecords, (a) => a.vaultId === vaultId && a.user_hash === userHash)) {
				throw new Error('prfVaultSource: the account\'s entry is still on the device\'s list');
			}
		});
	};
	return {
		load: async () => {
			const own = pointer();
			if (!own) return null;
			const vaultRecords = await records();
			return own.kind === 'account' ? openOwn(vaultRecords, own) : openKept(vaultRecords, own);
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
			if (own?.kind === 'keys') await dropKeysOnly(own.vaultId);
			else if (own && deleting) await deleteAccount(own);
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
	not_listed: 'This account is not among the accounts BuckitUp shows on this device. Open BuckitUp to check it, or sign out here to choose another.',
	legacy_lock: 'This account is locked with an older kind of passkey that only BuckitUp itself opens. Open BuckitUp to change its passkey.',
	no_vault: 'This account\'s keys are no longer on this device.',
	other_site: 'This account\'s passkey belongs to another site.',
	other_account: 'The keys kept for this account on this device belong to another account.',
};
