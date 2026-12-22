import { cardKeyFields, userHashOf, type CardKeyFields, type IdentityKeys } from './identity.js';
import { vaultStorage } from './vault.js';

/**
 * The accounts on this device: the list BuckitUp's app shows on its sign-in
 * screen, kept beside the vaults (vault `vaultStorage()`, IndexedDB of the
 * origin). Every BuckitUp frontend on an origin reads and writes this one list,
 * so an account made by one is found by the others. The format is BuckitUp's
 * app's own (`pq-vaults-registry`); see README "Accounts on this device".
 */
export const DEVICE_ACCOUNTS_KEY = 'pq-vaults-registry';

/** `pq-vault-owner-<vaultId>` holds the `user_hash` of the account a vault was made for. */
export const VAULT_OWNER_PREFIX = 'pq-vault-owner-';

export const vaultOwnerKey = (vaultId: string): string => `${VAULT_OWNER_PREFIX}${vaultId}`;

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
export interface DeviceAccountsStorage {
	get(key: string): Promise<unknown>;
	set(key: string, value: unknown): Promise<unknown>;
	remove(key: string): Promise<unknown>;
}

const isEntry = (value: unknown): value is DeviceAccount =>
	!!value && typeof value === 'object' && !Array.isArray(value)
	&& typeof (value as DeviceAccount).user_hash === 'string' && typeof (value as DeviceAccount).vaultId === 'string';

const storageOf = async (given?: DeviceAccountsStorage): Promise<DeviceAccountsStorage> => given ?? (await vaultStorage());

const rawList = async (storage: DeviceAccountsStorage): Promise<unknown[]> => {
	const value = await storage.get(DEVICE_ACCOUNTS_KEY);
	return Array.isArray(value) ? value : [];
};

/**
 * The accounts on this device, in list order: entries with a string
 * `user_hash` and `vaultId`. A missing or garbled list reads as none; reading
 * never rewrites it. Storage errors are thrown. The default storage is the
 * vault's, which, like every vault call, needs libsodium as `globalThis.sodium`.
 */
export const readDeviceAccounts = async (storage?: DeviceAccountsStorage): Promise<DeviceAccount[]> =>
	(await rawList(await storageOf(storage))).filter(isEntry);

/**
 * Marks BuckitUp's app keeps of a restore into a vault, each
 * `{ userHash, replacedCard, failed? }`: a leftover vault of a restore that
 * failed (`pq-restore-leftover-<vaultId>`), and a restore under way or, with
 * `failed: true`, one that failed (`pq-restore-pending-<vaultId>`).
 */
export const RESTORE_LEFTOVER_PREFIX = 'pq-restore-leftover-';
export const RESTORE_PENDING_PREFIX = 'pq-restore-pending-';

/**
 * Whether BuckitUp's app hides this entry as a failed restore: its vault has
 * a leftover mark, or a pending mark with `failed`, naming the entry's
 * account (chat-frontend `#withoutFailedRestores`). A mark that cannot be
 * read counts as none, as there.
 */
export const isFailedRestore = async (account: DeviceAccount, storage?: DeviceAccountsStorage): Promise<boolean> => {
	try {
		const store = await storageOf(storage);
		const leftover = (await store.get(`${RESTORE_LEFTOVER_PREFIX}${account.vaultId}`)) as { userHash?: unknown } | null | undefined;
		const pending = leftover ? null : ((await store.get(`${RESTORE_PENDING_PREFIX}${account.vaultId}`)) as { userHash?: unknown; failed?: unknown } | null | undefined);
		const mark = leftover || (pending?.failed ? pending : null);
		return !!mark && mark.userHash === account.user_hash;
	} catch {
		return false;
	}
};

let localQueue: Promise<unknown> = Promise.resolve();

interface Locks {
	request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

/**
 * A change of the list (read, change, write) runs alone: under the Web Lock
 * named after the list where the browser has Web Locks, so tabs and workers of
 * the origin do not lose each other's changes; else one at a time within this
 * JS realm. BuckitUp's app (chat-frontend) does not take the lock yet: a
 * change it makes at the same moment can still overwrite one made here.
 */
const changing = <T>(task: () => Promise<T>): Promise<T> => {
	const locks = (globalThis as { navigator?: { locks?: Locks } }).navigator?.locks;
	if (typeof locks?.request === 'function') return locks.request(DEVICE_ACCOUNTS_KEY, task);
	const run = localQueue.then(task);
	localQueue = run.catch(() => {});
	return run;
};

type CardSource = Pick<IdentityKeys, 'signSkey' | 'signPkey' | 'cryptPkey' | 'contactPkey'>;

export type DeviceAccountToRemember = {
	vaultId: string;
	vaultLock: DeviceAccountLock;
	/** The name a new entry shows; an entry already there is renamed to it, unless `rename` is false. Empty: no name. */
	name?: string;
	/** false: an entry already there keeps its name. Default true. */
	rename?: boolean;
} & (
	/** The account's card key fields (identity `cardKeyFields`). */
	| { card: CardKeyFields; keys?: never }
	/** The account's keys, read during the call: a new entry's card fields are derived from them. */
	| { keys: CardSource; card?: never }
);

export type RememberDeviceAccount =
	/** A new entry. */
	| { kind: 'added'; account: DeviceAccount }
	/** The entry was there with this vault; `renamed` when its name changed. */
	| { kind: 'kept' | 'renamed'; account: DeviceAccount }
	/** The list has this account in another vault; that entry is BuckitUp's record of it and is left as it is. */
	| { kind: 'other_vault'; account: DeviceAccount };

/**
 * Puts an account's vault on the device's list, as BuckitUp's app does when
 * it makes an account: an entry `{ user_hash, vaultId, vaultLock, name,
 * sign_pkey, crypt_pkey, crypt_cert, contact_pkey, contact_cert, userStorage: {} }`
 * and the vault's owner record (`pq-vault-owner-<vaultId>`, set when absent).
 * An entry for this account and vault is only renamed (see `name`); one for
 * this account in another vault is never changed. Nothing is written when
 * nothing changes.
 */
export const rememberDeviceAccount = async (
	account: DeviceAccountToRemember,
	storage?: DeviceAccountsStorage,
): Promise<RememberDeviceAccount> => {
	const store = await storageOf(storage);
	const userHash = account.card ? account.card.user_hash : userHashOf(account.keys.signPkey);
	const { vaultId, vaultLock, name = '', rename = true } = account;
	return changing(async () => {
		const list = await rawList(store);
		const index = list.findIndex((entry) => isEntry(entry) && entry.user_hash === userHash);
		let result: RememberDeviceAccount;
		if (index === -1) {
			const { user_hash, ...card } = account.card ?? cardKeyFields(account.keys);
			const entry: DeviceAccount = { user_hash, vaultId, vaultLock, name, ...card, userStorage: {} };
			await store.set(DEVICE_ACCOUNTS_KEY, [...list, entry]);
			result = { kind: 'added', account: entry };
		} else {
			const entry = list[index] as DeviceAccount;
			if (entry.vaultId !== vaultId) return { kind: 'other_vault', account: entry };
			if (rename && name && entry.name !== name) {
				const renamed = { ...entry, name };
				await store.set(DEVICE_ACCOUNTS_KEY, list.map((item, i) => (i === index ? renamed : item)));
				result = { kind: 'renamed', account: renamed };
			} else {
				result = { kind: 'kept', account: entry };
			}
		}
		if ((await store.get(vaultOwnerKey(vaultId))) == null) await store.set(vaultOwnerKey(vaultId), userHash);
		return result;
	});
};

/**
 * Takes a vault off the device's list: the entries that point to `vaultId`
 * (of `userHash` only, when given) and the vault's owner record (when it names
 * `userHash`, or always without one). An entry of the account in another
 * vault stays. Returns whether an entry was removed.
 */
export const forgetDeviceAccount = async (
	{ vaultId, userHash }: { vaultId: string; userHash?: string },
	storage?: DeviceAccountsStorage,
): Promise<boolean> => {
	const store = await storageOf(storage);
	return changing(async () => {
		const list = await rawList(store);
		const kept = list.filter((entry) => !(isEntry(entry) && entry.vaultId === vaultId && (userHash === undefined || entry.user_hash === userHash)));
		if (kept.length !== list.length) await store.set(DEVICE_ACCOUNTS_KEY, kept);
		const owner = await store.get(vaultOwnerKey(vaultId));
		if (owner != null && (userHash === undefined || owner === userHash)) await store.remove(vaultOwnerKey(vaultId));
		return kept.length !== list.length;
	});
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
	return changing(async () => {
		const list = await rawList(store);
		let renamed = false;
		const next = list.map((entry) => {
			if (!isEntry(entry) || entry.user_hash !== userHash || entry.name === name) return entry;
			renamed = true;
			return { ...entry, name };
		});
		if (renamed) await store.set(DEVICE_ACCOUNTS_KEY, next);
		return renamed;
	});
};
