import { bytesToHex } from '@noble/hashes/utils';
import { generateAccount, wipeSeededAccount } from './accountSeed.js';
import {
	DeviceAccountsBusyError,
	forgetDeviceAccount,
	readDeviceAccounts,
	rememberDeviceAccount,
	shownDeviceAccount,
	vaultLeftBySwitch,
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
	 * with the accounts on the device's list as BuckitUp's app shows it that
	 * this source can open (a PRF passkey of this `rpId`, the vault on this
	 * device), in list order (at least one); return one of them, or a copy.
	 * Default: the first. null: none, and startIdentity creates a new account.
	 */
	pick?: (accounts: DeviceAccount[]) => DeviceAccount | null;
	/**
	 * Told of a failed write of the device's list. The list is written after
	 * the vault is stored or opened, and a failure keeps the vault and the keys:
	 * the call still succeeds, and the account is listed on a later load(). A
	 * write skipped because BuckitUp's app holds the list's lock is not a
	 * failure and is made on a later load() the same way.
	 */
	onDeviceListError?: (error: unknown) => void;
}

/** Why the listed account a source keeps cannot be opened here. */
export type DeviceAccountUnavailable =
	/** BuckitUp's app hides it: a restore into its vault failed. */
	| 'failed_restore'
	/** Its vault is locked the older way (local-data-lock's passkey), which only BuckitUp's app opens. */
	| 'legacy_lock'
	/** Its vault, or the record of its passkey, is not on this device. */
	| 'no_vault'
	/** Its passkey belongs to another site (rpId). */
	| 'other_site'
	/** Its vault holds the keys of another account. */
	| 'other_account';

/**
 * The account a prfVaultSource keeps (or the one it chose from the device's
 * list) is there but cannot be opened by this source. Thrown rather than
 * opening or creating another account in its place.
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
	/** A vault it made, as 1.7.0 kept it (the id as is): what it holds is known once opened. Never dropped. */
	| { kind: 'vault'; vaultId: string }
	/** save()'s vault, keys only and never listed (JSON `{"vault_id":…,"keys_only":true}`): replaced and dropped. */
	| { kind: 'keys'; vaultId: string }
	/** A listed account (JSON `{"user_hash":…,"vault_id":…}`; without `vault_id` from an earlier build). */
	| { kind: 'account'; userHash: string; vaultId?: string };

const parsePointer = (raw: string | null): Pointer | null => {
	if (raw === null) return null;
	if (raw.startsWith('{')) {
		try {
			const { user_hash, vault_id, keys_only } = JSON.parse(raw) as Record<string, unknown>;
			const vaultId = typeof vault_id === 'string' && vault_id ? vault_id : undefined;
			if (typeof user_hash === 'string') return { kind: 'account', userHash: user_hash, vaultId };
			if (vaultId && keys_only === true) return { kind: 'keys', vaultId };
		} catch { /* not JSON: a vault id */ }
	}
	return { kind: 'vault', vaultId: raw };
};

const pointerText = (pointer: Pointer): string => {
	if (pointer.kind === 'vault') return pointer.vaultId;
	if (pointer.kind === 'keys') return JSON.stringify({ vault_id: pointer.vaultId, keys_only: true });
	return JSON.stringify({ user_hash: pointer.userHash, vault_id: pointer.vaultId });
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
 * - A listed account is kept as its `user_hash` and vault id (JSON under
 *   `storageKey`). load() looks it up on the list and opens the vault the
 *   list names for it now: after BuckitUp's app changed its passkey, the new
 *   one. An entry this source cannot open (hidden as a failed restore, locked
 *   the older way, its vault or passkey record gone, another site's passkey)
 *   fails with DeviceAccountUnavailableError, and has() stays true, so no
 *   second account is made in its place.
 * - An account missing from the list is not taken as deleted: BuckitUp's app
 *   writes the list from its own copy and can drop an entry it never read.
 *   While the kept vault is still on the device, its owner record names the
 *   account, and no record of the app's master change or passkey change
 *   names it as the old vault, load() opens it and lists it again. Otherwise
 *   (the app deleted it, or moved the account away) load() goes on as a
 *   source with no account.
 * - A vault the source made and kept by id (1.7.0, or a create() whose list
 *   or pointer write failed) is listed by load() when it holds a whole
 *   account that is not listed and that the app does not claim for another
 *   account or has moved away.
 *
 * A source never destroys a whole account, or a listed one, unless told to:
 * clear() forgets which account is its own, and save() or create() make their
 * vault beside it. Only save()'s keys-only vault, not listed, is replaced and
 * dropped. clear({ deleteAccount: true }) drops the vault and the entry of its
 * account: the account is gone from this device, BuckitUp's app included, so
 * only on the user's explicit decision. It waits a bounded time for the
 * list's lock (DeviceAccountsBusyError) and does all of it under the lock.
 *
 * has() and load() read the device's list, which needs libsodium (the `sodium`
 * option or the global) like every vault call. With an account of its own the
 * source reads that account's entry and records only; the list's other
 * accounts are looked at only to choose one. A remembered vault that is gone
 * (site data cleared) fails load() with VaultMissingError rather than
 * starting a new identity unnoticed; clear() forgets it. A vault this source
 * drops, or a passkey that turned out unusable, is reported to the browser's
 * passkey list where it supports that (forgetUnusablePasskey), so dead
 * passkeys do not pile up.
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
	const setPointer = (to: Pointer) => storage().setItem(storageKey, pointerText(to));
	/** Best effort: a failed write leaves the pointer as it was, which the next load() corrects. */
	const pointAt = (userHash: string, vaultId: string) => {
		try { setPointer({ kind: 'account', userHash, vaultId }); } catch { /* the next load() */ }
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
	 * Lists the account, unless BuckitUp's app holds the list's lock (then a
	 * later load() does); resolves whether the list now names this vault for it.
	 */
	const listAccount = async (keys: CardKeySource, vaultId: string, options: { name: string; rename?: boolean }) => {
		try {
			const listed = await rememberDeviceAccount({ keys, vaultId, vaultLock: 'prf', ...options }, undefined, { locking: 'if_available' });
			return listed.kind === 'added' || listed.kind === 'kept' || listed.kind === 'renamed';
		} catch (e) {
			try { onDeviceListError?.(e); } catch { /* the caller's handler */ }
			return false;
		}
	};
	const dropVault = async (vaultId: string, handle?: PrfVault) => {
		const lock = await prfLockOf(vaultId);
		await dropPrfVault(vaultId, handle);
		if (lock) forgetUnusablePasskey(lock.credentialId, lock.rpId);
	};
	const listed = async (store: RawStorage, match: (account: DeviceAccount) => boolean) => (await readDeviceAccounts(store)).find(match);
	/** The passkey record of an account's vault, when this source can open it (without asking for the passkey). */
	const lockFor = async (account: DeviceAccount): Promise<PrfLockRecord | DeviceAccountUnavailable> => {
		if (account.vaultLock === 'legacy') return 'legacy_lock';
		const [lock, stored] = await Promise.all([prfLockOf(account.vaultId), prfVaultStored(account.vaultId)]);
		if (!lock || !stored) return 'no_vault';
		return lock.rpId === rpId ? lock : 'other_site';
	};
	/** Opens the account's vault (one prompt); its keys must be the account's. */
	const openAccount = async ({ vaultId, user_hash }: DeviceAccount, lock: PrfLockRecord) => {
		try {
			return (await readKeys(vaultId, lock, { userHash: user_hash })).keys;
		} catch (e) {
			if (e instanceof IdentityKeysError && e.reason === 'user_hash') throw new DeviceAccountUnavailableError('other_account', user_hash);
			throw e;
		}
	};
	const readKeys = async (vaultId: string, lock: PrfLockRecord, expected: { userHash?: string } = {}) => {
		const vault = await openPrfVault(vaultId, lock, { credentials });
		try {
			return await readIdentityKeysWhole(vault, expected);
		} finally {
			vault.lock();
		}
	};
	/** Whether the list may name this vault for the account: the app neither claims it for another nor moved the account out of it. */
	const mayList = async (store: RawStorage, vaultId: string, userHash: string) => {
		const owner = await store.get(vaultOwnerKey(vaultId));
		return (owner == null || owner === userHash) && !(await vaultLeftBySwitch(vaultId, store));
	};
	/** The passkey record of a kept account's vault the list lost but the app did not delete or leave (see prfVaultSource). */
	const keptVault = async (store: RawStorage, own: { userHash: string; vaultId?: string }) => {
		if (!own.vaultId) return null;
		const [lock, stored, owner] = await Promise.all([prfLockOf(own.vaultId), prfVaultStored(own.vaultId), store.get(vaultOwnerKey(own.vaultId))]);
		if (!lock || lock.rpId !== rpId || !stored || owner !== own.userHash) return null;
		return (await vaultLeftBySwitch(own.vaultId, store)) ? null : lock;
	};
	type Candidate = { account: DeviceAccount; lock: PrfLockRecord };
	/** The listed accounts, as BuckitUp's app shows them, this source can open. */
	const candidates = async (): Promise<Candidate[]> => {
		const accounts = await readDeviceAccounts(await records(), { visible: true });
		const locks = await Promise.all(accounts.map(lockFor));
		return accounts.flatMap((account, i) => {
			const lock = locks[i];
			return typeof lock === 'string' ? [] : [{ account, lock }];
		});
	};
	const chosen = (list: Candidate[]) => {
		const choice = list.length ? pick(list.map(({ account }) => account)) : null;
		return list.find(({ account }) => choice && account.vaultId === choice.vaultId && account.user_hash === choice.user_hash) ?? null;
	};
	/** Opens the device account `pick` chooses, or null. */
	const adopt = async () => {
		const candidate = chosen(await candidates());
		if (!candidate) return null;
		const keys = await openAccount(candidate.account, candidate.lock);
		pointAt(candidate.account.user_hash, candidate.account.vaultId);
		return keys;
	};
	/** A vault kept by id: opened, and its pointer brought up to date with what it holds. */
	const openKept = async (store: RawStorage, own: { kind: 'vault' | 'keys'; vaultId: string }) => {
		const lock = await prfLockOf(own.vaultId);
		if (!lock) throw new VaultMissingError(own.vaultId);
		const { keys, whole } = await readKeys(own.vaultId, lock);
		if (own.kind === 'keys') return keys;
		const userHash = userHashOf(keys.signPkey);
		const entry = await listed(store, (a) => a.user_hash === userHash);
		if (entry?.vaultId === own.vaultId) {
			pointAt(userHash, own.vaultId); // listed already; the pointer write had failed
		} else if (!entry && whole) {
			if ((await mayList(store, own.vaultId, userHash)) && (await listAccount(keys, own.vaultId, { name: passkeyName, rename: false }))) pointAt(userHash, own.vaultId);
		} else if (!entry) {
			try { setPointer({ kind: 'keys', vaultId: own.vaultId }); } catch { /* stays kept, never dropped */ }
		}
		return keys;
	};
	/** A new vault, filled by `write`, made beside what the source kept; it replaces only save()'s unlisted keys-only vault. */
	const store = async (write: (vault: PrfVault) => Promise<void>, list?: { keys: CardKeySource; name: string }) => {
		const vaultRecords = await records();
		const previous = pointer();
		const replaced = previous?.kind === 'keys' && !(await listed(vaultRecords, (a) => a.vaultId === previous.vaultId)) ? previous.vaultId : undefined;
		const { vault } = await createPrfVault({ name: passkeyName, credentials, rpId }).catch((e: unknown) => {
			// The passkey exists by now; it can never open a vault.
			if (e instanceof PrfUnsupportedError) forgetUnusablePasskey(e.credentialId, rpId);
			throw e;
		});
		try {
			await write(vault);
			setPointer({ kind: list ? 'vault' : 'keys', vaultId: vault.id });
		} catch (e) {
			await dropVault(vault.id, vault);
			throw e;
		}
		vault.lock();
		if (list && (await listAccount(list.keys, vault.id, { name: list.name }))) pointAt(userHashOf(list.keys.signPkey), vault.id);
		if (replaced) await dropVault(replaced);
	};
	/** clear({ deleteAccount: true }): the vault and the entry of the source's account, under the list's lock. */
	const deleteAccount = async (own: Pointer) => {
		const vaultRecords = await records();
		await withDeviceAccountsLock(async () => {
			const entry = own.kind === 'account'
				? await listed(vaultRecords, (a) => a.user_hash === own.userHash)
				: await listed(vaultRecords, (a) => a.vaultId === own.vaultId);
			const userHash = own.kind === 'account' ? own.userHash : entry?.user_hash;
			const vaultId = entry?.vaultId ?? (own.kind !== 'account' ? own.vaultId : (await keptVault(vaultRecords, own)) ? own.vaultId : undefined);
			if (!vaultId) return;
			await dropVault(vaultId);
			await forgetDeviceAccount({ vaultId, userHash }, vaultRecords, { locking: 'held' });
			if (await listed(vaultRecords, (a) => a.vaultId === vaultId && (userHash === undefined || a.user_hash === userHash))) {
				throw new Error('prfVaultSource: the account\'s entry is still on the device\'s list');
			}
		});
	};
	return {
		load: async () => {
			const own = pointer();
			if (!own) return adopt();
			const vaultRecords = await records();
			if (own.kind !== 'account') return openKept(vaultRecords, own);
			const entry = await listed(vaultRecords, (a) => a.user_hash === own.userHash);
			if (entry) {
				const shown = await shownDeviceAccount(entry, vaultRecords);
				if (shown?.user_hash !== own.userHash) throw new DeviceAccountUnavailableError('failed_restore', own.userHash);
				const lock = await lockFor(shown);
				if (typeof lock === 'string') throw new DeviceAccountUnavailableError(lock, own.userHash);
				const keys = await openAccount(shown, lock);
				if (own.vaultId !== shown.vaultId) pointAt(own.userHash, shown.vaultId);
				return keys;
			}
			const lock = await keptVault(vaultRecords, own);
			if (!lock) return adopt();
			const keys = await openAccount({ user_hash: own.userHash, vaultId: own.vaultId! }, lock);
			await listAccount(keys, own.vaultId!, { name: passkeyName, rename: false });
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
			if (own && deleting) {
				await deleteAccount(own);
			} else if (own?.kind === 'keys') {
				if (!(await listed(await records(), (a) => a.vaultId === own.vaultId))) await dropVault(own.vaultId);
			}
			storage().removeItem(storageKey);
		},
		has: async () => {
			const own = pointer();
			if (own && own.kind !== 'account') return true;
			if (own) {
				const vaultRecords = await records();
				if (await listed(vaultRecords, (a) => a.user_hash === own.userHash)) return true;
				if (await keptVault(vaultRecords, own)) return true;
			}
			return !!chosen(await candidates());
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
	if (error instanceof DeviceAccountUnavailableError) return UNAVAILABLE[error.reason];
	if (error instanceof DeviceAccountsBusyError) return error.message;
	return `Could not open the identity: ${error instanceof Error ? error.message : String(error)}`;
}

const UNAVAILABLE: Record<DeviceAccountUnavailable, string> = {
	failed_restore: 'BuckitUp shows a failed restore for this account on this device. Open BuckitUp to finish or undo it.',
	legacy_lock: 'This account is locked with an older kind of passkey that only BuckitUp itself opens. Open BuckitUp to change its passkey.',
	no_vault: 'This account\'s keys are no longer on this device.',
	other_site: 'This account\'s passkey belongs to another site.',
	other_account: 'The keys kept for this account on this device belong to another account.',
};
