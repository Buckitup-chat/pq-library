import 'fake-indexeddb/auto';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
// @ts-expect-error no types for libsodium-wrappers
import sodium from 'libsodium-wrappers';
import { accountSeedUserHash, generateAccount, seededAccount, wipeSeededAccount } from '@buckitup/pq-client/accountSeed';
import { cardKeyFields, generateIdentityKeys, openIdentity, type IdentityKeys } from '@buckitup/pq-client/identity';
import { fromBase64 } from '@buckitup/pq-client/signature';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
	devLocalSource,
	exportKeys,
	importKeys,
	memorySource,
	prfVaultSource,
	describeIdentityError,
	DeviceAccountUnavailableError,
	PrfUnsupportedError,
	VaultMissingError,
	type PrfVaultSourceOptions,
} from '@buckitup/pq-client/messaging';
import * as vault from '@buckitup/pq-client/vault';
import * as deviceAccounts from '@buckitup/pq-client/deviceAccounts';
import { mapStorage, messagingSetup } from './helpers/messaging';
import { prfAuthenticator, type PrfSupport } from './helpers/prfAuthenticator';
import { stubWebLocks } from './helpers/webLocks';

describe('identity sources', () => {
	it('round-trips keys through export/import and checks the user_hash', () => {
		const keys = generateIdentityKeys();
		const hash = openIdentity(keys).userHash;
		const back = importKeys(JSON.stringify(exportKeys(keys, hash)));
		expect(openIdentity(back).userHash).toBe(hash);
		const other = openIdentity(generateIdentityKeys()).userHash;
		expect(() => importKeys({ ...exportKeys(keys), user_hash: other })).toThrow();
	});

	it('devLocalSource stores secrets under its key and forgets them on clear', async () => {
		const storage = mapStorage();
		const source = devLocalSource('vm-test', storage);
		expect(await source.load()).toBeNull();
		const keys = generateIdentityKeys();
		await source.save(keys);
		expect(openIdentity((await source.load())!).userHash).toBe(openIdentity(keys).userHash);
		await source.clear();
		expect(storage.m.size).toBe(0);
	});
});

describe('startIdentity and the card', () => {
	it('creates, saves and publishes once; the next start opens the same identity', async () => {
		const { server, client } = messagingSetup();
		const source = memorySource();
		const first = await client().startIdentity(source, { name: 'Guest' });
		expect(first).toMatchObject({ created: true, card: { kind: 'published' } });
		const second = await client().startIdentity(source, { name: 'Guest' });
		expect(second).toMatchObject({ created: false, card: { kind: 'present' } });
		expect(second.identity.userHash).toBe(first.identity.userHash);
		expect(server.rows('user_cards')).toHaveLength(1);
	});

	it('renames the card: a fresh reader sees the new name, the same name writes nothing', async () => {
		const { server, client } = messagingSetup();
		const guest = client();
		const { identity } = await guest.startIdentity(memorySource(), { name: 'Guest' });
		// In the card's own second: the update still needs a newer timestamp.
		expect(await guest.renameCard(identity, 'Anna')).toEqual({ kind: 'renamed' });
		expect(await guest.renameCard(identity, 'Anna')).toEqual({ kind: 'unchanged' });
		expect(server.rows('user_cards')).toHaveLength(1);
		const read = await client().cards.read(identity.userHash);
		expect(read.kind === 'found' && read.name).toBe('Anna');
	});

	it('publishes the card under the new name when the server has none', async () => {
		const { server, client } = messagingSetup();
		const identity = openIdentity(generateIdentityKeys());
		expect(await client().renameCard(identity, 'Anna')).toEqual({ kind: 'renamed' });
		expect(server.rows('user_cards')).toHaveLength(1);
	});

	it('renames the card another device published meanwhile', async () => {
		const { server, client } = messagingSetup();
		const identity = openIdentity(generateIdentityKeys());
		let raced = false;
		// The first card read finds none; another device publishes before this one does.
		const racing: typeof fetch = async (input, init) => {
			const res = await server.fetch(input, init);
			if (!raced && String(input).includes('user_cards')) {
				raced = true;
				await client().publishCard(identity, 'Old');
			}
			return res;
		};
		expect(await client(racing).renameCard(identity, 'Anna')).toEqual({ kind: 'renamed' });
		const read = await client().cards.read(identity.userHash);
		expect(read.kind === 'found' && read.name).toBe('Anna');
	});

	it('reports a card the server refuses, with the identity still open', async () => {
		const { server, client } = messagingSetup();
		const keys = generateIdentityKeys();
		server.deny(openIdentity(keys).userHash);
		const started = await client().startIdentity(memorySource(keys), { name: 'Blocked' });
		expect(started.card.kind).toBe('card_rejected');
		expect(started.card.kind === 'card_rejected' && started.card.rejection.kind).toBe('gate');
	});
});

// The vault's storage (@lo-fi/local-vault) expects libsodium as a global, as in a browser page.
beforeAll(async () => {
	await sodium.ready;
	(globalThis as { sodium?: unknown }).sodium = sodium;
});

/** A guest's vault source with one authenticator and one localStorage, unless given. */
const vaultSource = (options: Partial<PrfVaultSourceOptions> = {}, support: PrfSupport = 'at-create') => {
	const storage = mapStorage();
	const authenticator = prfAuthenticator(support);
	const { credentials } = authenticator;
	return {
		storage,
		authenticator,
		credentials,
		source: prfVaultSource({ storageKey: 'vm-guest', passkeyName: 'Guest', rpId: 'partner.example', credentials, storage, ...options }),
	};
};

/** Passkeys reported to the browser as unusable (PublicKeyCredential.signalUnknownCredential). */
const forgotten: string[] = [];
const signal = { signalUnknownCredential: async ({ credentialId }: { credentialId: string }) => void forgotten.push(credentialId) };
afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	forgotten.length = 0;
});

const userHashOf = async (keys: Promise<IdentityKeys | null>) => openIdentity((await keys)!).userHash;

/** Every test starts on a device with no accounts listed; vaults of earlier tests stay in IndexedDB, unlisted. */
const resetDeviceList = async () => {
	await (await vault.vaultStorage()).remove(deviceAccounts.DEVICE_ACCOUNTS_KEY);
};

/** The vault a source's pointer names: the id as is, `vault_id`, or, for a listed account, the one the list names. */
const vaultIdOf = async (storage: { getItem(k: string): string | null }, key = 'vm-guest') => {
	const raw = storage.getItem(key);
	if (!raw?.startsWith('{')) return raw;
	const { user_hash, vault_id } = JSON.parse(raw) as { user_hash?: string; vault_id: string };
	if (!user_hash) return vault_id;
	return (await deviceAccounts.readDeviceAccounts()).find((a) => a.user_hash === user_hash)?.vaultId ?? vault_id;
};

describe('prfVaultSource', () => {
	beforeEach(resetDeviceList);

	it('saves into a passkey vault and loads the same keys back with one prompt', async () => {
		const { source, storage, authenticator } = vaultSource();
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
		expect(authenticator.calls).toEqual([]);

		const keys = generateIdentityKeys();
		const hash = openIdentity(keys).userHash;
		await source.save(keys);
		expect(await source.has()).toBe(true);
		// Only the vault id is in localStorage, no key material.
		expect([...storage.m.values()].join()).not.toContain(hash);

		const prompts = authenticator.calls.length;
		expect(await userHashOf(source.load())).toBe(hash);
		expect(authenticator.calls.length).toBe(prompts + 1);
	});

	it('opens only an account it made, never one another source of the site made', async () => {
		const { source: guest, storage, credentials, authenticator } = vaultSource();
		const owner = prfVaultSource({ storageKey: 'vm-owner', passkeyName: 'Owner', rpId: 'partner.example', credentials, storage });
		await guest.create!();
		expect(await owner.has()).toBe(false);
		expect(await owner.load()).toBeNull();
		expect(authenticator.calls.filter((c) => c === 'get')).toEqual([]);
		expect(storage.getItem('vm-owner')).toBeNull();
		expect(await deviceAccounts.readDeviceAccounts()).toHaveLength(1);
	});

	it('replaces its vault on save and drops the old one', async () => {
		const { source, storage } = vaultSource();
		await source.save(generateIdentityKeys());
		const old = (await vaultIdOf(storage))!;
		const next = generateIdentityKeys();
		await source.save(next);
		expect(await vaultIdOf(storage)).not.toBe(old);
		expect(await vault.prfLockOf(old)).toBeNull();
		expect(await userHashOf(source.load())).toBe(openIdentity(next).userHash);
	});

	it('fails without PRF and keeps what was stored', async () => {
		const storage = mapStorage();
		await vaultSource({ storage }).source.save(generateIdentityKeys());
		const noPrf = vaultSource({ storage }, 'none').source;
		await expect(noPrf.save(generateIdentityKeys())).rejects.toBeInstanceOf(PrfUnsupportedError);
		expect(await vault.prfLockOf(await vaultIdOf(storage))).not.toBeNull();
	});

	it('reports a vault that is gone, and starts over after clear', async () => {
		const { source, storage } = vaultSource();
		storage.setItem('vm-guest', 'gone');
		await expect(source.load()).rejects.toBeInstanceOf(VaultMissingError);
		await source.clear();
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
	});

	it('startIdentity creates the vault once, then reopens the same identity', async () => {
		const { client } = messagingSetup();
		const { source } = vaultSource();
		const first = await client().startIdentity(source, { name: 'Guest' });
		const second = await client().startIdentity(source, { name: 'Guest' });
		expect(first.created).toBe(true);
		expect(second).toMatchObject({ created: false, card: { kind: 'present' } });
		expect(second.identity.userHash).toBe(first.identity.userHash);
	});

	it('creates a whole account, as BuckitUp keeps one: a seed and every key derived from it', async () => {
		const { source, storage, credentials } = vaultSource();
		const keys = await source.create!();
		const hash = openIdentity(keys).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const opened = await vault.openPrfVault(vaultId, (await vault.prfLockOf(vaultId))!, { credentials });
		try {
			expect(await opened.get('evm_skey')).toMatch(/^[0-9a-f]{64}$/);
			expect(await opened.get('meta_seed')).toMatch(/^[0-9a-f]{64}$/);
			const seed = await vault.readAccountSeed(opened);
			expect(seed && accountSeedUserHash(seed)).toBe(hash);
		} finally {
			opened.lock();
		}
		expect(await userHashOf(source.load())).toBe(hash);
	});

	it('forgets the passkeys of vaults it drops', async () => {
		vi.stubGlobal('PublicKeyCredential', signal);
		const { source, storage } = vaultSource();
		await source.save(generateIdentityKeys());
		const first = (await vault.prfLockOf(await vaultIdOf(storage)))!.credentialId;
		await source.create!();
		const second = (await vault.prfLockOf(await vaultIdOf(storage)))!.credentialId;
		await source.clear({ deleteAccount: true });
		const url = (id: string) => id.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
		expect(forgotten).toEqual([url(first), url(second)]);
	});

	it('forgets a passkey without PRF', async () => {
		vi.stubGlobal('PublicKeyCredential', signal);
		const { source } = vaultSource({}, 'none');
		await expect(source.save(generateIdentityKeys())).rejects.toBeInstanceOf(PrfUnsupportedError);
		expect(forgotten).toHaveLength(1);
	});

	it('drops the new vault when writing the keys fails, and keeps the old one', async () => {
		const { source, storage } = vaultSource();
		const kept = generateIdentityKeys();
		await source.save(kept);
		const quota = new Error('quota');
		let dropped = '';
		const setItem = vi.spyOn(storage, 'setItem').mockImplementation((_, id) => {
			dropped = id;
			throw quota;
		});
		await expect(source.create!()).rejects.toBe(quota);
		setItem.mockRestore();
		expect(dropped).not.toBe('');
		expect(await vault.prfLockOf(dropped)).toBeNull();
		expect(await userHashOf(source.load())).toBe(openIdentity(kept).userHash);
	});

	it('says what is missing when libsodium is not set', async () => {
		vi.stubGlobal('sodium', undefined);
		const { source } = vaultSource();
		await expect(source.save(generateIdentityKeys())).rejects.toThrow(/globalThis\.sodium/);
	});

	it('answers has() from localStorage alone, without libsodium', async () => {
		vi.stubGlobal('sodium', undefined);
		const { source, storage } = vaultSource();
		expect(await source.has()).toBe(false);
		storage.setItem('vm-guest', JSON.stringify({ user_hash: 'someone' }));
		expect(await source.has()).toBe(true);
	});

	it('is made where the browser blocks site storage, and fails the call that needs it', async () => {
		const before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
		Object.defineProperty(globalThis, 'localStorage', {
			configurable: true,
			get: () => {
				throw new DOMException('The operation is insecure.', 'SecurityError');
			},
		});
		try {
			const source = prfVaultSource({ storageKey: 'k', passkeyName: 'p', credentials: prfAuthenticator().credentials, rpId: 'localhost' });
			await expect(source.has()).rejects.toThrow('insecure');
		} finally {
			if (before) Object.defineProperty(globalThis, 'localStorage', before);
			else delete (globalThis as { localStorage?: unknown }).localStorage;
		}
	});

	it('loads libsodium through the sodium option when the source is made, and again after a failure', async () => {
		vi.stubGlobal('sodium', undefined);
		const failing = vi.fn().mockRejectedValue(new Error('chunk failed'));
		await expect(vaultSource({ sodium: failing }).source.save(generateIdentityKeys())).rejects.toThrow('chunk failed');

		const load = vi.fn().mockRejectedValueOnce(new Error('offline')).mockResolvedValue(sodium);
		const { source } = vaultSource({ sodium: load });
		expect(load).toHaveBeenCalledTimes(1);
		await new Promise((r) => setTimeout(r)); // the prefetch fails before the click
		const keys = generateIdentityKeys();
		await source.save(keys);
		expect(await userHashOf(source.load())).toBe(openIdentity(keys).userHash);
		expect(load).toHaveBeenCalledTimes(2);
	});
});

describe('prfVaultSource and the device list of accounts', () => {
	beforeEach(resetDeviceList);

	const raw = () => vault.vaultStorage();
	const listed = async () => (await raw()).get(deviceAccounts.DEVICE_ACCOUNTS_KEY);
	/** The records beside the list, by their literal keys: the format BuckitUp's app reads. */
	const record = {
		owner: (vaultId: string) => `pq-vault-owner-${vaultId}`,
		leftover: (vaultId: string) => `pq-restore-leftover-${vaultId}`,
		pending: (vaultId: string) => `pq-restore-pending-${vaultId}`,
	};
	const owner = async (vaultId: string) => (await raw()).get(record.owner(vaultId));
	const vaultRows = async () => (await (await raw()).keys()).filter((k) => k.startsWith('local-vault-')).length;

	/** An account made the way BuckitUp's app makes one (chat-frontend createUserVault). */
	const appAccount = async (credentials: vault.Credentials, { rpId = 'partner.example', name = 'Anna' } = {}) => {
		const { vault: made } = await vault.createPrfVault({ name, credentials, rpId });
		const account = generateAccount();
		try {
			const { user_hash, ...cardKeys } = cardKeyFields(account);
			await vault.writeAccountKeys(made, account);
			const entry = { user_hash, vaultId: made.id, vaultLock: 'prf', name, ...cardKeys, userStorage: {} };
			const store = await raw();
			const registry = ((await store.get(deviceAccounts.DEVICE_ACCOUNTS_KEY)) as unknown[] | undefined) ?? [];
			await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [...registry, entry]);
			await store.set(record.owner(made.id), user_hash);
			return entry;
		} finally {
			made.lock();
			wipeSeededAccount(account);
		}
	};

	/**
	 * BuckitUp's app changing an account's passkey (chat-frontend rotateVaultPasskey): the account moves
	 * to a new vault, the old one goes (`keepOld`: stays, as a vault of the same account).
	 */
	const rotate = async (userHash: string, credentials: vault.Credentials, { keepOld = false } = {}) => {
		const list = (await listed()) as deviceAccounts.DeviceAccount[];
		const { vaultId } = list.find((e) => e.user_hash === userHash)!;
		const old = await vault.openPrfVault(vaultId, (await vault.prfLockOf(vaultId))!, { credentials });
		let seed: Uint8Array;
		try {
			seed = (await vault.readAccountSeed(old, { userHash }))!;
		} finally {
			old.lock();
		}
		const { vault: made } = await vault.createPrfVault({ name: 'Rotated', credentials, rpId: 'partner.example' });
		const account = seededAccount(seed);
		try {
			await vault.writeAccountKeys(made, account);
		} finally {
			made.lock();
			wipeSeededAccount(account);
		}
		const store = await raw();
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, list.map((e) => (e.user_hash === userHash ? { ...e, vaultId: made.id } : e)));
		await store.set(record.owner(made.id), userHash);
		if (!keepOld) {
			await store.remove(record.owner(vaultId));
			await vault.dropPrfVault(vaultId);
		}
		return { from: vaultId, to: made.id };
	};
	const pointer = (storage: { getItem(k: string): string | null }) => storage.getItem('vm-guest');
	const accountPointer = (userHash: string, vaultId: string) => ({ user_hash: userHash, vault_id: vaultId });
	const prompts = (authenticator: { calls: string[] }) => authenticator.calls.filter((c) => c === 'get').length;
	/** The source's localStorage refuses to keep a listed account's pointer (JSON with user_hash) until restored. */
	const refuseListedPointer = (storage: { setItem(k: string, v: string): void }) => {
		const setItem = storage.setItem.bind(storage);
		return vi.spyOn(storage, 'setItem').mockImplementation((key, value) => {
			if (value.includes('"user_hash"')) throw new Error('quota');
			setItem(key, value);
		});
	};
	/** BuckitUp's app deleting an account (chat-frontend deleteUserVault): its vault and owner record, then its entry. */
	const appDeletes = async (userHash: string) => {
		const store = await raw();
		const list = (await listed()) as deviceAccounts.DeviceAccount[];
		const { vaultId } = list.find((e) => e.user_hash === userHash)!;
		await vault.dropPrfVault(vaultId);
		await store.remove(record.owner(vaultId));
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, list.filter((e) => e.user_hash !== userHash));
		return vaultId;
	};
	/** Another tab of BuckitUp's app holds the list's lock; `timeOut()` ends the wait of whoever waits for it. */
	const appHoldsLock = async () => {
		const locks = stubWebLocks();
		const app = locks.hold('pq-restore');
		await app.taken;
		const timeout = new AbortController();
		const asked = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(timeout.signal);
		return { ...locks, release: app.release, asked, timeOut: () => timeout.abort(new DOMException('timed out', 'TimeoutError')) };
	};
	const aTurn = () => new Promise((r) => setTimeout(r, 20));

	it('lists the account it creates exactly as BuckitUp\'s app does, with its owner record', async () => {
		const { client } = messagingSetup();
		const { source, storage } = vaultSource();
		const { identity, created } = await client().startIdentity(source, { name: 'Anna' });
		expect(created).toBe(true);
		const vaultId = (await vaultIdOf(storage))!;
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(identity.userHash, vaultId));
		const entries = (await listed()) as Array<Record<string, unknown>>;
		expect(entries).toHaveLength(1);
		const [entry] = entries;
		// chat-frontend #writeNewAccount: { user_hash, vaultId, vaultLock, name, ...cardKeyFields minus user_hash, userStorage: {} }.
		expect(Object.keys(entry)).toEqual(['user_hash', 'vaultId', 'vaultLock', 'name', 'sign_pkey', 'crypt_pkey', 'crypt_cert', 'contact_pkey', 'contact_cert', 'userStorage']);
		expect(entry).toMatchObject({ user_hash: identity.userHash, vaultId, vaultLock: 'prf', name: 'Anna', userStorage: {} });
		const card = identity.userCard({ name: 'Anna', ownerTimestamp: 1 });
		expect(entry).toMatchObject({ sign_pkey: card.sign_pkey, crypt_pkey: card.crypt_pkey, contact_pkey: card.contact_pkey });
		const signPkey = fromBase64(card.sign_pkey!);
		expect(ml_dsa87.verify(fromBase64(entry.crypt_cert as string), fromBase64(card.crypt_pkey!), signPkey)).toBe(true);
		expect(ml_dsa87.verify(fromBase64(entry.contact_cert as string), fromBase64(card.contact_pkey!), signPkey)).toBe(true);
		expect(await owner(vaultId)).toBe(identity.userHash);
	});

	it('never opens an account BuckitUp\'s app made: it makes its own beside it', async () => {
		const { client } = messagingSetup();
		const { source, credentials, authenticator } = vaultSource();
		const entry = await appAccount(credentials);
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
		expect(prompts(authenticator)).toBe(0);
		const started = await client().startIdentity(source, { name: 'Guest' });
		expect(started.created).toBe(true);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([
			{ user_hash: entry.user_hash, vaultId: entry.vaultId, name: 'Anna' },
			{ user_hash: started.identity.userHash, name: 'Guest' },
		]);
	});

	it('follows its account to the vault BuckitUp\'s app moved it to with a new passkey', async () => {
		const { source, storage, credentials } = vaultSource();
		const mine = openIdentity(await source.create!({ name: 'Mine' })).userHash;
		const { from, to } = await rotate(mine, credentials);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(mine, from));
		const after = await listed();
		expect(await userHashOf(source.load())).toBe(mine);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(mine, to));
		expect(await vault.prfLockOf(from)).toBeNull();
		expect(await listed()).toEqual(after);
		// The list loses the entry (an app writing an old copy of it): the vault it moved to opens all the same.
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
		expect(await userHashOf(source.load())).toBe(mine);
	});

	it('opens its own vault when the list no longer shows its account, and lists nothing', async () => {
		const { source, storage, authenticator } = vaultSource();
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const kept = pointer(storage);
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const store = await raw();
		// BuckitUp's app writing the list from an old copy of it, without this entry.
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
		const asked = prompts(authenticator);
		expect(await userHashOf(source.load())).toBe(hash);
		expect(prompts(authenticator)).toBe(asked + 1);
		expect(await listed()).toEqual([]);
		expect(pointer(storage)).toBe(kept);
		// Hidden as a failed restore: the same.
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [entry]);
		await store.set(record.leftover(vaultId), { userHash: hash, replacedCard: null });
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toEqual([entry]);
		await store.remove(record.leftover(vaultId));
	});

	it('creates no account in place of one BuckitUp\'s app deleted, until clear()', async () => {
		const { client } = messagingSetup();
		const { source, authenticator } = vaultSource();
		const made = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		await appDeletes(made);
		const asked = prompts(authenticator);
		expect(await source.has()).toBe(true);
		await expect(source.load()).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason: 'not_listed', userHash: made });
		await expect(client().startIdentity(source, { name: 'Bob' })).rejects.toMatchObject({ reason: 'not_listed' });
		expect(prompts(authenticator)).toBe(asked);
		expect(await listed()).toEqual([]);
		await source.clear();
		const started = await client().startIdentity(source, { name: 'Bob' });
		expect(started.created).toBe(true);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: started.identity.userHash, name: 'Bob' }]);
	});

	it('fails, and opens, makes, lists or drops nothing, when its account cannot be opened here', async () => {
		const { client } = messagingSetup();
		const { source: made, storage, credentials, authenticator } = vaultSource();
		const other = await appAccount(credentials, { name: 'Other' });
		const hash = openIdentity(await made.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const kept = { user_hash: hash, vault_id: vaultId };
		const before = (await listed()) as deviceAccounts.DeviceAccount[];
		const store = await raw();
		const unavailable = async (reason: string, { source = made, list = before as unknown[], prompted = 0, own = kept as object } = {}) => {
			storage.setItem('vm-guest', JSON.stringify(own));
			const asked = prompts(authenticator);
			const rows = await vaultRows();
			expect(await source.has()).toBe(true);
			await expect(source.load()).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason, userHash: hash });
			expect(prompts(authenticator)).toBe(asked + prompted);
			await expect(client().startIdentity(source, { name: 'Anna' })).rejects.toBeInstanceOf(DeviceAccountUnavailableError);
			expect(await listed()).toEqual(list);
			expect(await vaultRows()).toBe(rows);
			expect(JSON.parse(pointer(storage)!)).toEqual(own);
		};
		await unavailable('other_site', { source: vaultSource({ storage, credentials, rpId: 'other.example' }).source });
		const withEntry = async (change: Partial<deviceAccounts.DeviceAccount> | null) => {
			const list = change ? before.map((e) => (e.user_hash === hash ? { ...e, ...change } : e)) : before.filter((e) => e.user_hash !== hash);
			await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, list);
			return list;
		};
		await unavailable('legacy_lock', { list: await withEntry({ vaultLock: 'legacy' }) });
		await unavailable('no_vault', { list: await withEntry({ vaultId: 'nowhere' }) });
		await unavailable('other_account', { list: await withEntry({ vaultId: other.vaultId }), prompted: 1 });
		// Not listed: its own vault is what it opens, and that must exist and hold the account.
		const unlisted = await withEntry(null);
		await unavailable('not_listed', { list: unlisted, own: { user_hash: hash } });
		await unavailable('not_listed', { list: unlisted, own: { user_hash: hash, vault_id: 'nowhere' } });
		await unavailable('other_account', { list: unlisted, own: { user_hash: hash, vault_id: other.vaultId }, prompted: 1 });
		await unavailable('other_site', { list: unlisted, source: vaultSource({ storage, credentials, rpId: 'other.example' }).source });
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, before);
		storage.setItem('vm-guest', JSON.stringify(kept));
		expect(describeIdentityError(new DeviceAccountUnavailableError('not_listed', hash))).toMatch(/BuckitUp/);
		expect(await userHashOf(made.load())).toBe(hash);
	});

	it('opens the entry a failed restore replaced, as BuckitUp\'s app shows it', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const store = await raw();
		const restored = { ...entry, vaultId: 'restored-into' };
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [restored]);
		await store.set(record.leftover('restored-into'), { userHash: hash, replacedCard: entry });
		// Without vault_id the source has only the list to go by.
		storage.setItem('vm-guest', JSON.stringify({ user_hash: hash }));
		expect(await userHashOf(source.load())).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, entry.vaultId));
		await store.remove(record.leftover('restored-into'));
	});

	it('opens its entry without vaultLock', async () => {
		const { source } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const [{ vaultLock: _, ...entry }] = (await listed()) as deviceAccounts.DeviceAccount[];
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [entry]);
		expect(await userHashOf(source.load())).toBe(hash);
	});

	it('leaves the user\'s refusal of the passkey prompt to the caller', async () => {
		const { source, storage, authenticator } = vaultSource();
		await source.create!();
		const kept = pointer(storage);
		authenticator.refuseNext();
		await expect(source.load()).rejects.toMatchObject({ name: 'NotAllowedError' });
		expect(pointer(storage)).toBe(kept);
	});

	it('keeps a listed account of its own on clear() and save()', async () => {
		const { source, storage } = vaultSource();
		const made = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const before = await listed();
		await source.clear();
		expect(pointer(storage)).toBeNull();
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await owner(vaultId)).toBe(made);
		expect(await listed()).toEqual(before);
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();

		await source.save(generateIdentityKeys()); // made beside it, and never listed
		const saved = (await vaultIdOf(storage))!;
		expect(saved).not.toBe(vaultId);
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual(before);
		await source.save(generateIdentityKeys()); // over its own keys-only vault: that one goes
		expect(await vault.prfLockOf(saved)).toBeNull();
		await source.clear();
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual(before);
	});

	it('never drops a vault kept by id', async () => {
		const { source, storage } = vaultSource();
		const refused = refuseListedPointer(storage);
		await source.create!({ name: 'Anna' }); // listed; its pointer stays the vault id
		refused.mockRestore();
		const listedVault = pointer(storage)!;
		expect(await listed()).toMatchObject([{ vaultId: listedVault }]);
		await source.clear();
		expect(await vault.prfLockOf(listedVault)).not.toBeNull();
		storage.setItem('vm-guest', listedVault);
		await source.save(generateIdentityKeys());
		expect(await vault.prfLockOf(listedVault)).not.toBeNull();

		// A vault of 1.7.0, not listed, not yet loaded: what it holds is not known without a prompt.
		const kept = vaultSource();
		await kept.source.save(generateIdentityKeys());
		const keptVault = (await vaultIdOf(kept.storage))!;
		kept.storage.setItem('vm-guest', keptVault);
		await kept.source.clear();
		expect(await vault.prfLockOf(keptVault)).not.toBeNull();
		kept.storage.setItem('vm-guest', keptVault);
		await kept.source.create!();
		expect(await vault.prfLockOf(keptVault)).not.toBeNull();
	});

	it('drops save()\'s keys-only vault on clear(), and with deleteAccount an unlisted vault it kept by id', async () => {
		const { source, storage } = vaultSource();
		await source.save(generateIdentityKeys());
		const keysOnly = (await vaultIdOf(storage))!;
		await source.clear();
		expect(await vault.prfLockOf(keysOnly)).toBeNull();
		expect(pointer(storage)).toBeNull();

		await source.save(generateIdentityKeys());
		const kept = (await vaultIdOf(storage))!;
		storage.setItem('vm-guest', kept); // as 1.7.0 kept it
		await source.clear({ deleteAccount: true });
		expect(await vault.prfLockOf(kept)).toBeNull();
		expect(pointer(storage)).toBeNull();
	});

	it('never drops a keys-only vault the list names', async () => {
		const { source, storage } = vaultSource();
		const keys = generateIdentityKeys();
		await source.save(keys);
		const vaultId = (await vaultIdOf(storage))!;
		const { user_hash, ...cardKeys } = cardKeyFields(keys);
		const entry = { user_hash, vaultId, vaultLock: 'prf', name: 'Imported', ...cardKeys, userStorage: {} };
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [entry]);
		await source.save(generateIdentityKeys());
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		storage.setItem('vm-guest', JSON.stringify({ vault_id: vaultId, keys_only: true }));
		await source.clear();
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual([entry]);
	});

	it('makes a new account beside its listed one', async () => {
		const { source, storage } = vaultSource();
		const first = openIdentity(await source.create!({ name: 'First' })).userHash;
		const firstVault = (await vaultIdOf(storage))!;
		const made = openIdentity(await source.create!({ name: 'New' })).userHash;
		expect(await vault.prfLockOf(firstVault)).not.toBeNull();
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([
			{ user_hash: first, vaultId: firstVault, name: 'First' },
			{ user_hash: made, name: 'New' },
		]);
		expect(await userHashOf(source.load())).toBe(made);
	});

	it('deletes its listed account, vault and entry, only when told to, under the list\'s lock', async () => {
		vi.stubGlobal('PublicKeyCredential', signal);
		const { source, storage, credentials } = vaultSource();
		const other = await appAccount(credentials, { name: 'Other' });
		await source.create!({ name: 'Anna' });
		const vaultId = (await vaultIdOf(storage))!;
		const { requests } = stubWebLocks();
		await source.clear({ deleteAccount: true });
		expect(requests).toEqual([{ name: 'pq-restore', options: { signal: expect.any(AbortSignal) } }]);
		expect(pointer(storage)).toBeNull();
		expect(await vault.prfLockOf(vaultId)).toBeNull();
		expect(await owner(vaultId)).toBeNull();
		expect(forgotten).toHaveLength(1);
		expect(await listed()).toEqual([other]);
		expect(await vault.prfLockOf(other.vaultId)).not.toBeNull();
	});

	it('refuses to delete a listed account whose vault\'s owner record names another account or none', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const before = await listed();
		const store = await raw();
		const refused = async (reason: string) => {
			await expect(source.clear({ deleteAccount: true })).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason });
			expect(await vault.prfLockOf(vaultId)).not.toBeNull();
			expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
			expect(await listed()).toEqual(before);
		};
		await store.set(record.owner(vaultId), 'someone-else');
		await refused('other_account');
		await store.remove(record.owner(vaultId));
		await refused('other_account');
	});

	it('deletes its own vault of an account the list no longer has, unless its owner record names another', async () => {
		vi.stubGlobal('PublicKeyCredential', signal);
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const kept = pointer(storage)!;
		const store = await raw();
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
		await store.set(record.owner(vaultId), 'someone-else');
		await expect(source.clear({ deleteAccount: true })).rejects.toMatchObject({ reason: 'other_account', userHash: hash });
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(pointer(storage)).toBe(kept);
		await store.set(record.owner(vaultId), hash);
		await source.clear({ deleteAccount: true });
		expect(await vault.prfLockOf(vaultId)).toBeNull();
		expect(await owner(vaultId)).toBeNull();
		expect(forgotten).toHaveLength(1);
		expect(pointer(storage)).toBeNull();
		// No vault of its own left: nothing to delete.
		for (const own of [{ user_hash: hash }, { user_hash: hash, vault_id: vaultId }]) {
			storage.setItem('vm-guest', JSON.stringify(own));
			await expect(source.clear({ deleteAccount: true })).rejects.toMatchObject({ reason: 'not_listed', userHash: hash });
			expect(JSON.parse(pointer(storage)!)).toEqual(own);
		}
	});

	it('deletes nothing and says so when BuckitUp\'s app holds the list\'s lock too long', async () => {
		const { source, storage } = vaultSource();
		await source.create!({ name: 'Anna' });
		const vaultId = (await vaultIdOf(storage))!;
		const before = await listed();
		const app = await appHoldsLock();
		const deleting = source.clear({ deleteAccount: true });
		await aTurn();
		expect(app.asked).toHaveBeenCalledWith(10_000);
		app.timeOut();
		const error = await deleting.catch((e: unknown) => e);
		expect(error).toBeInstanceOf(deviceAccounts.DeviceAccountsBusyError);
		expect(describeIdentityError(error)).toMatch(/try again/);
		app.release();
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual(before);
		expect(pointer(storage)).not.toBeNull();
	});

	it('fails a delete whose entry could not be removed, and keeps its pointer', async () => {
		const { source, storage } = vaultSource();
		await source.create!({ name: 'Anna' });
		const store = await raw();
		const set = store.set;
		const failure = new Error('quota');
		const listWrite = vi.spyOn(store, 'set').mockImplementation((key, value) =>
			key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.reject(failure) : set(key, value));
		await expect(source.clear({ deleteAccount: true })).rejects.toBe(failure);
		expect(pointer(storage)).not.toBeNull();
		// The vault is gone by now, its owner record not: a write that reports success but leaves the entry is no success either.
		listWrite.mockImplementation((key, value) => (key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.resolve(true) : set(key, value)));
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		await set(record.owner(entry.vaultId), entry.user_hash);
		await expect(source.clear({ deleteAccount: true })).rejects.toThrow(/still on the device's list/);
		expect(pointer(storage)).not.toBeNull();
	});

	it('waits a bounded time to list a new account, then keeps it by vault id and lists it on a later load', async () => {
		const errors: unknown[] = [];
		const { source, storage } = vaultSource({ onDeviceListError: (e) => errors.push(e) });
		const app = await appHoldsLock();
		const creating = source.create!({ name: 'Anna' });
		await expect.poll(() => app.asked.mock.calls.length).toBe(1);
		expect(app.asked).toHaveBeenCalledWith(10_000);
		app.timeOut();
		const hash = openIdentity(await creating).userHash;
		expect(errors).toEqual([expect.any(deviceAccounts.DeviceAccountsBusyError)]);
		expect(await listed()).toBeNull();
		const vaultId = pointer(storage)!;
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		app.release();
		app.asked.mockRestore();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId, name: 'Guest' }]);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('lists a new account once BuckitUp\'s app lets go of the list\'s lock within the wait', async () => {
		const { source, storage } = vaultSource();
		const app = await appHoldsLock();
		const creating = source.create!({ name: 'Anna' });
		await expect.poll(() => app.asked.mock.calls.length).toBe(1);
		await aTurn();
		expect(await listed()).toBeNull();
		app.release();
		const hash = openIdentity(await creating).userHash;
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		expect(entry).toMatchObject({ user_hash: hash, name: 'Anna' });
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, entry.vaultId));
	});

	it('takes the list\'s lock on load only to add an entry', async () => {
		const { source, storage } = vaultSource();
		const refused = refuseListedPointer(storage);
		await source.create!({ name: 'Anna' }); // listed; its pointer stays the vault id
		refused.mockRestore();
		const { requests } = stubWebLocks();
		await source.load(); // the entry is there: the pointer follows it
		expect(requests).toEqual([]);
		const vaultId = (await vaultIdOf(storage))!;
		storage.setItem('vm-guest', vaultId);
		await (await raw()).remove(deviceAccounts.DEVICE_ACCOUNTS_KEY);
		await (await raw()).remove(record.owner(vaultId));
		await source.load(); // as 1.7.0 left it: listed
		expect(requests).toEqual([{ name: 'pq-restore', options: { signal: expect.any(AbortSignal) } }]);
	});

	it('never lists the keys save() keeps', async () => {
		const { source, storage } = vaultSource();
		const keys = generateIdentityKeys();
		await source.save(keys);
		const vaultId = (await vaultIdOf(storage))!;
		expect(JSON.parse(pointer(storage)!)).toEqual({ vault_id: vaultId, keys_only: true });
		expect(await userHashOf(source.load())).toBe(openIdentity(keys).userHash);
		expect(await listed()).toBeNull();
		// Kept by id as 1.7.0 did: opened, not listed.
		storage.setItem('vm-guest', vaultId);
		expect(await userHashOf(source.load())).toBe(openIdentity(keys).userHash);
		expect(await listed()).toBeNull();
		expect(pointer(storage)).toBe(vaultId);
	});

	it('lists a whole account of pq-client 1.7.0 when it loads', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const store = await raw();
		// As 1.7.0 left it: the vault id, no entry, no owner record.
		storage.setItem('vm-guest', vaultId);
		await store.remove(deviceAccounts.DEVICE_ACCOUNTS_KEY);
		await store.remove(record.owner(vaultId));

		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId, vaultLock: 'prf', name: 'Guest', userStorage: {} }]);
		expect(await owner(vaultId)).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('never lists again a vault kept by id whose owner record says it was listed', async () => {
		const { source, storage } = vaultSource();
		const refused = refuseListedPointer(storage);
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		refused.mockRestore();
		const vaultId = pointer(storage)!;
		// BuckitUp's app took the entry off (its owner record stays).
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toEqual([]);
		expect(pointer(storage)).toBe(vaultId);
	});

	it('follows the entry of the same account in another vault, and never changes it', async () => {
		const { source, storage, credentials } = vaultSource();
		const refused = refuseListedPointer(storage);
		const hash = openIdentity(await source.create!()).userHash;
		refused.mockRestore();
		const vaultId = pointer(storage)!;
		const { to } = await rotate(hash, credentials, { keepOld: true });
		const store = await raw();
		const [appEntry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const changed = { ...appEntry, userStorage: { theme: 'dark' } };
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [changed]);
		await store.remove(record.owner(vaultId)); // as 1.7.0 left it
		const { requests } = stubWebLocks();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(requests).toEqual([]); // nothing to add: the list is not locked
		expect(await listed()).toEqual([changed]);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, to));
		// From now on the list says where the account is: the first vault is not needed.
		await vault.dropPrfVault(vaultId);
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toEqual([changed]);
	});

	it('keeps the vault id when the list cannot be written, and lists the account on the next load', async () => {
		const failure = new Error('quota');
		const store = await raw();
		const set = store.set;
		const listWrite = vi.spyOn(store, 'set').mockImplementation((key, value) =>
			key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.reject(failure) : set(key, value));
		const errors: unknown[] = [];
		const { source, storage } = vaultSource({ onDeviceListError: (e) => errors.push(e) });
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		expect(errors).toEqual([failure]);
		const vaultId = pointer(storage)!;
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(errors).toEqual([failure, failure]);
		listWrite.mockRestore();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: hash, vaultId, name: 'Guest' }]);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('names its listed account on the next load when the pointer could not be written', async () => {
		const { source, storage } = vaultSource();
		const refused = refuseListedPointer(storage);
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = pointer(storage)!;
		const before = await listed();
		expect(before).toMatchObject([{ user_hash: hash, vaultId }]);
		refused.mockRestore();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
		expect(await listed()).toEqual(before);
	});

	it('reads a pointer without vault_id, of an earlier build, and adds it', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		storage.setItem('vm-guest', JSON.stringify({ user_hash: hash }));
		expect(await userHashOf(source.load())).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('reads a garbled list as none and creates the account beside it', async () => {
		const { client } = messagingSetup();
		const { source } = vaultSource();
		const garbage = [null, 5, 'x', { user_hash: 1, vaultId: 'v' }, { vaultId: 'only' }];
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, garbage);
		expect(await source.has()).toBe(false);
		expect(await listed()).toEqual(garbage);
		const { identity } = await client().startIdentity(source, { name: 'Anna' });
		const list = (await listed()) as unknown[];
		expect(list.slice(0, garbage.length)).toEqual(garbage);
		expect(list.at(-1)).toMatchObject({ user_hash: identity.userHash, name: 'Anna' });
	});
});
