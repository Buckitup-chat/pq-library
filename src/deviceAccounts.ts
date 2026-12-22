import { cardKeyFields, userHashOf, type CardKeyFields, type CardKeySource } from './identity.js';
import { vaultStorage, type RawStorage } from './vault.js';

/**
 * The accounts on this device: the list BuckitUp's app shows on its sign-in
 * screen, kept beside the vaults (vault `vaultStorage()`, IndexedDB of the
 * origin). Every BuckitUp frontend on an origin reads and writes this one list,
 * so an account made by one is found by the others. The format is BuckitUp's
 * app's own (`pq-vaults-registry`); see README "Accounts on this device".
 */
export const DEVICE_ACCOUNTS_KEY = 'pq-vaults-registry';

/** The record holding the `user_hash` of the account a vault was made for. */
export const vaultOwnerKey = (vaultId: string): string => `pq-vault-owner-${vaultId}`;

// BuckitUp's app's marks of a restore into a vault, `{ userHash, replacedCard, failed? }`.
const restoreLeftoverKey = (vaultId: string) => `pq-restore-leftover-${vaultId}`;
const restorePendingKey = (vaultId: string) => `pq-restore-pending-${vaultId}`;

export type DeviceAccountLock = 'prf' | 'legacy';

/**
 * One account on the list. `user_hash` and `vaultId` make an entry; the other
 * fields are what BuckitUp's app writes (the card's key fields, the name it
 * shows, its `userStorage`). An app may add fields of its own: whoever
 * changes an entry keeps the fields it does not know.
 */
export interface DeviceAccount {
	user_hash: string;
	vaultId: string;
	/** How the vault is locked: a PRF passkey, or local-data-lock's passkey (older accounts). An older entry may lack it. */
	vaultLock?: DeviceAccountLock;
	name?: string;
	sign_pkey?: string;
	crypt_pkey?: string;
	crypt_cert?: string;
	contact_pkey?: string;
	contact_cert?: string;
	userStorage?: unknown;
	[field: string]: unknown;
}

/** The vault storage, or a stand-in with the same calls (tests). */
export type DeviceAccountsStorage = Pick<RawStorage, 'get' | 'set' | 'remove'>;

const isEntry = (value: unknown): value is DeviceAccount =>
	!!value && typeof value === 'object' && !Array.isArray(value)
	&& typeof (value as DeviceAccount).user_hash === 'string' && typeof (value as DeviceAccount).vaultId === 'string';

const storageOf = async (given?: DeviceAccountsStorage): Promise<DeviceAccountsStorage> => given ?? (await vaultStorage());

const rawList = async (storage: DeviceAccountsStorage): Promise<unknown[]> => {
	const value = await storage.get(DEVICE_ACCOUNTS_KEY);
	return Array.isArray(value) ? value : [];
};

/**
 * The entry as BuckitUp's app shows it (chat-frontend `#withoutFailedRestores`):
 * itself; or, when its vault has a leftover mark, or a pending mark with
 * `failed`, naming the entry's account (a failed restore), the mark's
 * `replacedCard` (the entry the restore replaced), or null when the mark has
 * none. A mark that cannot be read counts as none, as there.
 */
export const shownDeviceAccount = async (account: DeviceAccount, storage?: DeviceAccountsStorage): Promise<DeviceAccount | null> => {
	const store = await storageOf(storage);
	type Mark = { userHash?: unknown; replacedCard?: unknown; failed?: unknown } | null | undefined;
	let mark: Mark;
	try {
		const leftover = (await store.get(restoreLeftoverKey(account.vaultId))) as Mark;
		const pending = leftover ? null : ((await store.get(restorePendingKey(account.vaultId))) as Mark);
		mark = leftover || (pending?.failed ? pending : null);
	} catch {
		return account;
	}
	if (!mark || mark.userHash !== account.user_hash) return account;
	return isEntry(mark.replacedCard) ? mark.replacedCard : null;
};

/**
 * The accounts on this device, in list order: entries with a string
 * `user_hash` and `vaultId`. A missing or garbled list reads as none; reading
 * never rewrites it. Storage errors are thrown. With `visible`, the list as
 * BuckitUp's app shows it: each entry as shownDeviceAccount gives it, so a
 * failed restore shows the entry it replaced, or nothing.
 * The default storage is the vault's, which, like every vault call, needs
 * libsodium as `globalThis.sodium`.
 */
export const readDeviceAccounts = async (
	storage?: DeviceAccountsStorage,
	{ visible = false }: { visible?: boolean } = {},
): Promise<DeviceAccount[]> => {
	const store = await storageOf(storage);
	const accounts = (await rawList(store)).filter(isEntry);
	if (!visible) return accounts;
	const shown = await Promise.all(accounts.map((account) => shownDeviceAccount(account, store)));
	return shown.filter((account): account is DeviceAccount => account !== null);
};

// BuckitUp's app's records of a master change and of a passkey change
// (chat-frontend MASTER_SWITCH_PREFIX, PASSKEY_ROTATION_PREFIX), keyed by the
// new vault's id: `{ oldUserHash | userHash, oldVaultId, newVaultId }`.
const SWITCH_PREFIXES = ['pq-master-switch-', 'pq-passkey-rotation-'];

/**
 * Whether BuckitUp's app has a record of moving an account out of this vault
 * (a master change or a passkey change it has not cleaned up): such a vault is
 * the old side of the change, never one to list again.
 */
export const vaultLeftBySwitch = async (vaultId: string, storage: Pick<RawStorage, 'get' | 'keys'>): Promise<boolean> => {
	const keys = (await storage.keys()).filter((key) => SWITCH_PREFIXES.some((prefix) => key.startsWith(prefix)));
	const marks = await Promise.all(keys.map((key) => storage.get(key)));
	return marks.some((mark) => (mark as { oldVaultId?: unknown } | null)?.oldVaultId === vaultId);
};

interface LockOptions {
	ifAvailable?: boolean;
	signal?: AbortSignal;
}
interface Locks {
	request<T>(name: string, options: LockOptions, callback: (lock: unknown) => Promise<T>): Promise<T>;
}
const webLocks = () => (globalThis as { navigator?: { locks?: Locks } }).navigator?.locks;

/**
 * The Web Lock BuckitUp's app holds while it changes accounts on the device
 * (chat-frontend `withRestoreLock`: a restore and its undo, a passkey change,
 * a master change), passkey prompts and network calls included. Changes of
 * the list made here take it too. It is not reentrant: code holding it (the
 * app inside `withRestoreLock`) must not call these functions with the
 * default `locking`, or both wait forever.
 */
export const DEVICE_ACCOUNTS_LOCK = 'pq-restore';

/**
 * How a change of the list takes DEVICE_ACCOUNTS_LOCK: wait for it
 * (default); change nothing when another holds it (`if_available`: the result
 * says `busy`); or not at all, the caller holding it (`held`,
 * withDeviceAccountsLock).
 */
export type DeviceAccountsLocking = 'wait' | 'if_available' | 'held';

/** DEVICE_ACCOUNTS_LOCK was not free within the wait: nothing was changed. */
export class DeviceAccountsBusyError extends Error {
	constructor() {
		super('BuckitUp is changing the accounts on this device (another tab or window); try again in a moment.');
		this.name = 'DeviceAccountsBusyError';
	}
}

/**
 * Runs `run` holding DEVICE_ACCOUNTS_LOCK, waiting for it at most `timeoutMs`
 * (DeviceAccountsBusyError after, with `run` not called). Inside, list
 * changes pass `locking: 'held'`. Without Web Locks, `run` is called as is.
 */
export const withDeviceAccountsLock = async <T>(run: () => Promise<T>, { timeoutMs = 10_000 }: { timeoutMs?: number } = {}): Promise<T> => {
	const locks = webLocks();
	if (!locks) return run();
	let started = false;
	try {
		return await locks.request(DEVICE_ACCOUNTS_LOCK, { signal: AbortSignal.timeout(timeoutMs) }, () => {
			started = true;
			return run();
		});
	} catch (e) {
		if (!started) throw new DeviceAccountsBusyError();
		throw e;
	}
};

/**
 * A change of the list: `change` says, from the list as read, what the list
 * becomes, or null for no change. Nothing is locked or written when the list
 * needs no change. Otherwise the change is made again on the list read under
 * DEVICE_ACCOUNTS_LOCK (see `locking`; where the browser has Web Locks), so
 * tabs and workers of the origin that take it do not lose each other's
 * changes. Resolves false when `if_available` found the lock taken.
 */
const updateList = async (
	storage: DeviceAccountsStorage,
	change: (list: unknown[]) => unknown[] | null,
	locking: DeviceAccountsLocking = 'wait',
): Promise<boolean> => {
	if (!change(await rawList(storage))) return true;
	const write = async () => {
		const next = change(await rawList(storage));
		if (next) await storage.set(DEVICE_ACCOUNTS_KEY, next);
		return true;
	};
	const locks = locking === 'held' ? undefined : webLocks();
	if (!locks) return write();
	return locks.request(DEVICE_ACCOUNTS_LOCK, locking === 'if_available' ? { ifAvailable: true } : {}, (lock) => (lock ? write() : Promise.resolve(false)));
};

export type DeviceAccountToRemember = {
	vaultId: string;
	vaultLock: DeviceAccountLock;
	/** The name a new entry shows; an entry already there is renamed to it, unless `rename` is false. Empty: no name. */
	name?: string;
	/** false: an entry already there keeps its name. Default true. */
	rename?: boolean;
	/** A vault this one replaces: its entries go in the same write, and its owner record after. */
	replaces?: string;
} & (
	/** The account's card key fields (identity `cardKeyFields`). */
	| { card: CardKeyFields; keys?: never }
	/** The account's keys, read during the call: a new entry's card fields are derived from them. */
	| { keys: CardKeySource; card?: never }
);

export type RememberDeviceAccount =
	/** A new entry. */
	| { kind: 'added'; account: DeviceAccount }
	/** The entry was there with this vault; `renamed` when its name changed. */
	| { kind: 'kept' | 'renamed'; account: DeviceAccount }
	/** The list has this account in another vault; that entry is BuckitUp's record of it and is left as it is. */
	| { kind: 'other_vault'; account: DeviceAccount }
	/** `locking: 'if_available'` found the lock taken: nothing was written, the owner record either. */
	| { kind: 'busy' };

/**
 * Puts an account's vault on the device's list, as BuckitUp's app does when
 * it makes an account: an entry `{ user_hash, vaultId, vaultLock, name,
 * sign_pkey, crypt_pkey, crypt_cert, contact_pkey, contact_cert, userStorage: {} }`
 * and the vault's owner record (`pq-vault-owner-<vaultId>`, set when absent).
 * An entry for this account and vault is only renamed (see `name`); one for
 * this account in another vault is never changed. Nothing is written when
 * nothing changes. See DeviceAccountsLocking for `locking`.
 */
export const rememberDeviceAccount = async (
	account: DeviceAccountToRemember,
	storage?: DeviceAccountsStorage,
	{ locking }: { locking?: DeviceAccountsLocking } = {},
): Promise<RememberDeviceAccount> => {
	const store = await storageOf(storage);
	const { vaultId, vaultLock, name = '', rename = true, replaces } = account;
	const keys = account.keys as CardKeySource;
	const userHash = account.card?.user_hash ?? userHashOf(keys.signPkey);
	// Derived (two signatures) on the first read, outside the lock, and only for a new entry.
	let card = account.card;
	let result: RememberDeviceAccount | undefined;
	const done = await updateList(store, (list) => {
		const rest = replaces === undefined || replaces === vaultId ? list : list.filter((e) => !(isEntry(e) && e.vaultId === replaces));
		const replaced = rest.length !== list.length;
		const index = rest.findIndex((e) => isEntry(e) && e.user_hash === userHash);
		if (index === -1) {
			const { user_hash, ...fields } = (card ??= cardKeyFields(keys));
			const entry: DeviceAccount = { user_hash, vaultId, vaultLock, name, ...fields, userStorage: {} };
			result = { kind: 'added', account: entry };
			return [...rest, entry];
		}
		const entry = rest[index] as DeviceAccount;
		if (entry.vaultId !== vaultId) {
			result = { kind: 'other_vault', account: entry };
		} else if (rename && name && entry.name !== name) {
			const renamed = { ...entry, name };
			result = { kind: 'renamed', account: renamed };
			return rest.map((e, i) => (i === index ? renamed : e));
		} else {
			result = { kind: 'kept', account: entry };
		}
		return replaced ? rest : null;
	}, locking);
	if (!done) return { kind: 'busy' };
	if (result!.kind !== 'other_vault' && (await store.get(vaultOwnerKey(vaultId))) == null) await store.set(vaultOwnerKey(vaultId), userHash);
	if (replaces !== undefined && replaces !== vaultId) await store.remove(vaultOwnerKey(replaces));
	return result!;
};

/**
 * Takes a vault off the device's list: the entries that point to `vaultId`
 * (of `userHash` only, when given) and the vault's owner record (when it names
 * `userHash`, or always without one). An entry of the account in another
 * vault stays. Returns whether an entry was removed. Inside
 * withDeviceAccountsLock, pass `locking: 'held'`.
 */
export const forgetDeviceAccount = async (
	{ vaultId, userHash }: { vaultId: string; userHash?: string },
	storage?: DeviceAccountsStorage,
	{ locking }: { locking?: 'wait' | 'held' } = {},
): Promise<boolean> => {
	const store = await storageOf(storage);
	let removed = false;
	await updateList(store, (list) => {
		const kept = list.filter((e) => !(isEntry(e) && e.vaultId === vaultId && (userHash === undefined || e.user_hash === userHash)));
		removed = kept.length !== list.length;
		return removed ? kept : null;
	}, locking);
	const owner = await store.get(vaultOwnerKey(vaultId));
	if (owner != null && (userHash === undefined || owner === userHash)) await store.remove(vaultOwnerKey(vaultId));
	return removed;
};

/**
 * The name the device's list shows for an account, e.g. after its card was
 * renamed (messaging `renameCard` changes the card only). Every other field of
 * the entry is kept. Returns whether an entry was renamed; an empty name
 * renames nothing.
 */
export const renameDeviceAccount = async (userHash: string, name: string, storage?: DeviceAccountsStorage): Promise<boolean> => {
	if (!name) return false;
	const store = await storageOf(storage);
	let renamed = false;
	await updateList(store, (list) => {
		renamed = false;
		const next = list.map((e) => {
			if (!isEntry(e) || e.user_hash !== userHash || e.name === name) return e;
			renamed = true;
			return { ...e, name };
		});
		return renamed ? next : null;
	});
	return renamed;
};
