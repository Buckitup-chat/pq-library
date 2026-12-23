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

/** The vault a source's pointer names: the id as is, or `vault_id`. */
const vaultIdOf = async (storage: { getItem(k: string): string | null }, key = 'vm-guest') => {
	const raw = storage.getItem(key);
	return raw?.startsWith('{') ? (JSON.parse(raw) as { vault_id: string }).vault_id : raw;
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
		storage.setItem('vm-guest', JSON.stringify({ vault_id: 'v', user_hash: 'someone' }));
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
	/** The source's account, kept by its bare vault id (as 1.7.0 kept a vault); listed, with its owner record. */
	const keptById = async (source: ReturnType<typeof prfVaultSource>, storage: { getItem(k: string): string | null; setItem(k: string, v: string): void }) => {
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		storage.setItem('vm-guest', vaultId);
		return { hash, vaultId };
	};
	/** As pq-client 1.7.0 left a vault: kept by its bare id, no owner record and, unless `list`, no list. */
	const asIn170 = async (storage: { setItem(k: string, v: string): void }, vaultId: string, { list = false } = {}) => {
		storage.setItem('vm-guest', vaultId);
		const store = await raw();
		await store.remove(record.owner(vaultId));
		if (!list) await store.remove(deviceAccounts.DEVICE_ACCOUNTS_KEY);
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
	const lockRequest = { name: 'pq-restore', options: { signal: expect.any(AbortSignal) } };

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

	it('never opens an account it did not make, BuckitUp\'s app\'s or another source\'s: it makes its own beside them', async () => {
		const { client } = messagingSetup();
		const { source, storage, credentials, authenticator } = vaultSource();
		const app = await appAccount(credentials);
		const other = prfVaultSource({ storageKey: 'vm-owner', passkeyName: 'Owner', rpId: 'partner.example', credentials, storage });
		const otherHash = openIdentity(await other.create!({ name: 'Owner' })).userHash;
		const asked = prompts(authenticator);
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
		expect(prompts(authenticator)).toBe(asked);
		const started = await client().startIdentity(source, { name: 'Guest' });
		expect(started.created).toBe(true);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([
			{ user_hash: app.user_hash, vaultId: app.vaultId, name: 'Anna' },
			{ user_hash: otherHash, name: 'Owner' },
			{ user_hash: started.identity.userHash, name: 'Guest' },
		]);
	});

	it('follows its account to the vault BuckitUp\'s app moved it to with a new passkey', async () => {
		const { source, storage, credentials } = vaultSource();
		const mine = openIdentity(await source.create!({ name: 'Mine' })).userHash;
		const { from, to } = await rotate(mine, credentials);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(mine, from));
		const after = await listed();
		// A pointer that cannot be written keeps the old one; the next load() follows the list again.
		const refused = vi.spyOn(storage, 'setItem').mockImplementation(() => {
			throw new Error('quota');
		});
		expect(await userHashOf(source.load())).toBe(mine);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(mine, from));
		refused.mockRestore();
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
		const error = await source.load().catch((e: unknown) => e);
		expect(error).toMatchObject({ name: 'DeviceAccountUnavailableError', reason: 'not_listed', userHash: made });
		expect(describeIdentityError(error)).toMatch(/sign out here to start a new account/);
		await expect(client().startIdentity(source, { name: 'Bob' })).rejects.toMatchObject({ reason: 'not_listed' });
		expect(prompts(authenticator)).toBe(asked);
		expect(await listed()).toEqual([]);
		await source.clear();
		const started = await client().startIdentity(source, { name: 'Bob' });
		expect(started.created).toBe(true);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: started.identity.userHash, name: 'Bob' }]);
	});

	type Unavailable = {
		/** The source's entry on the list: changed, or (null) gone. */
		entry?: ((other: deviceAccounts.DeviceAccount) => Partial<deviceAccounts.DeviceAccount>) | null;
		/** The vault the pointer remembers, other than its own. */
		remembered?: (other: deviceAccounts.DeviceAccount) => string;
		/** The source is made for another site. */
		site?: string;
		prompted?: number;
	};
	it.each<[string, string, Unavailable]>([
		['the listed vault\'s passkey is another site\'s', 'other_site', { site: 'other.example' }],
		['the listed vault is locked the older way, and its own vault is gone', 'legacy_lock', { entry: () => ({ vaultLock: 'legacy' }), remembered: () => 'nowhere' }],
		['the listed vault is gone, and so is its own', 'no_vault', { entry: () => ({ vaultId: 'nowhere' }), remembered: () => 'nowhere' }],
		['the listed vault holds another account', 'other_account', { entry: (other) => ({ vaultId: other.vaultId }), prompted: 1 }],
		['it is not listed and its own vault is gone', 'not_listed', { entry: null, remembered: () => 'nowhere' }],
		['it is not listed and its own vault holds another account', 'other_account', { entry: null, remembered: (other) => other.vaultId, prompted: 1 }],
		['it is not listed and its own vault\'s passkey is another site\'s', 'other_site', { entry: null, site: 'other.example' }],
	])('fails, and opens, makes, lists or drops nothing, when %s', async (_, reason, { entry, remembered, site, prompted = 0 }) => {
		const { client } = messagingSetup();
		const { source: made, storage, credentials, authenticator } = vaultSource();
		const other = (await appAccount(credentials, { name: 'Other' })) as deviceAccounts.DeviceAccount;
		const hash = openIdentity(await made.create!({ name: 'Anna' })).userHash;
		const kept = pointer(storage)!;
		const store = await raw();
		const before = (await listed()) as deviceAccounts.DeviceAccount[];
		const list = entry === undefined ? before
			: entry === null ? before.filter((e) => e.user_hash !== hash)
			: before.map((e) => (e.user_hash === hash ? { ...e, ...entry(other) } : e));
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, list);
		const own = remembered ? accountPointer(hash, remembered(other)) : JSON.parse(kept);
		storage.setItem('vm-guest', JSON.stringify(own));
		const source = site ? vaultSource({ storage, credentials, rpId: site }).source : made;

		const asked = prompts(authenticator);
		const rows = await vaultRows();
		expect(await source.has()).toBe(true);
		await expect(source.load()).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason, userHash: hash });
		expect(prompts(authenticator)).toBe(asked + prompted);
		await expect(client().startIdentity(source, { name: 'Anna' })).rejects.toBeInstanceOf(DeviceAccountUnavailableError);
		expect(await listed()).toEqual(list);
		expect(await vaultRows()).toBe(rows);
		expect(JSON.parse(pointer(storage)!)).toEqual(own);

		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, before);
		storage.setItem('vm-guest', kept);
		expect(await userHashOf(made.load())).toBe(hash);
	});

	it('opens its remembered vault when the listed one cannot be opened here, and keeps pointing to it', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const kept = pointer(storage);
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const store = await raw();
		for (const change of [{ vaultLock: 'legacy' }, { vaultId: 'nowhere' }]) {
			const list = [{ ...entry, ...change }];
			await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, list);
			expect(await userHashOf(source.load())).toBe(hash);
			expect(pointer(storage)).toBe(kept);
			expect(await listed()).toEqual(list);
		}
	});

	it('opens the entry a failed restore replaced, as BuckitUp\'s app shows it', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const store = await raw();
		const restored = { ...entry, vaultId: 'restored-into' };
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [restored]);
		await store.set(record.leftover('restored-into'), { userHash: hash, replacedCard: entry });
		// The pointer names the vault the restore went into, which is not there: only the list leads to the account.
		storage.setItem('vm-guest', JSON.stringify(accountPointer(hash, 'restored-into')));
		expect(await userHashOf(source.load())).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, entry.vaultId));
		await store.remove(record.leftover('restored-into'));
	});

	it('reads the list once per load, and the restore marks of its own entry only', async () => {
		const { source, storage, credentials } = vaultSource();
		await appAccount(credentials, { name: 'Other' });
		const { vaultId } = await keptById(source, storage);
		await appAccount(credentials, { name: 'Another' });
		const store = await raw();
		for (const kept of [vaultId, null]) { // kept by id, then by the account it follows
			if (kept) storage.setItem('vm-guest', kept);
			const get = vi.spyOn(store, 'get');
			await source.load();
			const keys = get.mock.calls.map(([key]) => key);
			get.mockRestore();
			expect(keys.filter((k) => k === deviceAccounts.DEVICE_ACCOUNTS_KEY)).toHaveLength(1);
			expect(keys.some((k) => k.startsWith('pq-restore-'))).toBe(true);
			expect(keys.filter((k) => k.startsWith('pq-restore-')).every((k) => k.endsWith(vaultId))).toBe(true);
		}
	});

	it('reads no list for save()\'s keys, and a moved entry\'s lock record no more than an unmoved one\'s', async () => {
		const store = await raw();
		const reads = async (source: ReturnType<typeof prfVaultSource>) => {
			const get = vi.spyOn(store, 'get');
			await source.load();
			const keys = get.mock.calls.map(([key]) => key);
			get.mockRestore();
			return keys;
		};
		const keysOnly = vaultSource();
		await keysOnly.source.save(generateIdentityKeys());
		expect(await reads(keysOnly.source)).not.toContain(deviceAccounts.DEVICE_ACCOUNTS_KEY);

		const { source, storage, credentials } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const { to } = await rotate(hash, credentials);
		const lockReads = (keys: string[]) => keys.filter((k) => k === `pq-vault-lock-${to}`).length;
		const moved = lockReads(await reads(source)); // follows the entry to its new vault
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, to));
		expect(moved).toBeGreaterThan(0);
		expect(moved).toBe(lockReads(await reads(source)));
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
		const { vaultId: listedVault } = await keptById(source, storage);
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
		const list = await listed();
		await kept.source.clear();
		expect(await vault.prfLockOf(keptVault)).not.toBeNull();
		expect(await listed()).toEqual(list); // keys only: not listed before it is let go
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
		expect(await userHashOf(source.load())).toBe(user_hash);
		expect(JSON.parse(pointer(storage)!)).toEqual({ vault_id: vaultId, keys_only: true }); // still save()'s keys
		await source.save(generateIdentityKeys());
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		storage.setItem('vm-guest', JSON.stringify({ vault_id: vaultId, keys_only: true }));
		await source.clear();
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual([entry]);

		// Shown only as the entry a failed restore replaced: kept the same.
		await source.save(keys);
		const shownOnly = (await vaultIdOf(storage))!;
		const restored = { ...entry, vaultId: 'restored-into' };
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [restored]);
		await (await raw()).set(record.leftover('restored-into'), { userHash: user_hash, replacedCard: { ...entry, vaultId: shownOnly } });
		await source.clear();
		expect(await vault.prfLockOf(shownOnly)).not.toBeNull();
		await (await raw()).remove(record.leftover('restored-into'));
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
		expect(requests).toEqual([lockRequest]);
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
		// No owner record: refused for an entry whose vault is not the one the source keeps.
		await store.remove(record.owner(vaultId));
		storage.setItem('vm-guest', JSON.stringify(accountPointer(hash, 'elsewhere')));
		await expect(source.clear({ deleteAccount: true })).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason: 'other_account' });
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual(before);
	});

	it('deletes its listed account whose owner record could not be written', async () => {
		const { source, storage } = vaultSource();
		await source.create!({ name: 'Anna' });
		const vaultId = (await vaultIdOf(storage))!;
		await (await raw()).remove(record.owner(vaultId));
		await source.clear({ deleteAccount: true });
		expect(await vault.prfLockOf(vaultId)).toBeNull();
		expect(await listed()).toEqual([]);
		expect(pointer(storage)).toBeNull();
	});

	it('deletes the vault it fell back to as well as the listed one', async () => {
		const { source, storage, credentials } = vaultSource();
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const own = (await vaultIdOf(storage))!;
		const { to } = await rotate(hash, credentials, { keepOld: true });
		const store = await raw();
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...entry, vaultLock: 'legacy' }]); // not usable here
		expect(await userHashOf(source.load())).toBe(hash); // from the remembered vault
		expect(await vaultIdOf(storage)).toBe(own);
		await source.clear({ deleteAccount: true });
		expect(await vault.prfLockOf(to)).toBeNull();
		expect(await vault.prfLockOf(own)).toBeNull();
		expect(await owner(own)).toBeNull();
		expect(await listed()).toEqual([]);

		// A remembered vault whose owner record names another account stays.
		const again = vaultSource({ credentials });
		const next = openIdentity(await again.source.create!({ name: 'Bob' })).userHash;
		const nextVault = (await vaultIdOf(again.storage))!;
		await rotate(next, credentials, { keepOld: true });
		await store.set(record.owner(nextVault), 'someone-else');
		await again.source.clear({ deleteAccount: true });
		expect(await vault.prfLockOf(nextVault)).not.toBeNull();
		expect(await listed()).toEqual([]);
	});

	it('deletes an account whose vault is gone already: its entry and pointer go', async () => {
		const { source, storage, credentials } = vaultSource();
		const other = await appAccount(credentials, { name: 'Other' });
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		await vault.dropPrfVault(vaultId); // site data partly cleared; the entry stays
		await (await raw()).set(record.owner(vaultId), 'someone-else'); // nothing of that is left to protect either
		await source.clear({ deleteAccount: true });
		expect(await listed()).toEqual([other]);
		expect(pointer(storage)).toBeNull();
		// Not listed either: nothing to delete, and the pointer goes.
		storage.setItem('vm-guest', JSON.stringify(accountPointer(hash, vaultId)));
		await source.clear({ deleteAccount: true });
		expect(pointer(storage)).toBeNull();
		expect(await listed()).toEqual([other]);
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

	it('waits a bounded time to list a new account, then keeps it and lists it on a later load', async () => {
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
		const vaultId = (await vaultIdOf(storage))!;
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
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

	it('lists a whole account of pq-client 1.7.0 when it loads, taking the list\'s lock for that only', async () => {
		const { source, storage } = vaultSource();
		const { hash, vaultId } = await keptById(source, storage);
		const { requests } = stubWebLocks();
		await source.load(); // listed already: the pointer follows the entry, unlocked
		expect(requests).toEqual([]);
		await asIn170(storage, vaultId);

		expect(await userHashOf(source.load())).toBe(hash);
		expect(requests).toEqual([lockRequest]);
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId, vaultLock: 'prf', name: 'Guest', userStorage: {} }]);
		expect(await owner(vaultId)).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('never lists again a vault kept by id whose owner record says it was listed', async () => {
		const { source, storage } = vaultSource();
		const { hash, vaultId } = await keptById(source, storage);
		// BuckitUp's app took the entry off (its owner record stays).
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toEqual([]);
		expect(pointer(storage)).toBe(vaultId);
	});

	it('follows the entry of the same account in another vault, and never changes it', async () => {
		const { source, storage, credentials } = vaultSource();
		const { hash, vaultId } = await keptById(source, storage);
		const { to } = await rotate(hash, credentials, { keepOld: true });
		const [appEntry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const changed = { ...appEntry, userStorage: { theme: 'dark' } };
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [changed]);
		await asIn170(storage, vaultId, { list: true });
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

	it('keeps the vault that opened rather than follow an entry it cannot open here', async () => {
		const { source, storage, credentials } = vaultSource();
		const { hash, vaultId } = await keptById(source, storage);
		const { to } = await rotate(hash, credentials, { keepOld: true });
		const [appEntry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const store = await raw();
		const lock = (await vault.prfLockOf(to))!;
		const unusable = [
			async () => store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...appEntry, vaultLock: 'legacy' }]),
			async () => {
				await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [appEntry]);
				await store.set(`pq-vault-lock-${to}`, { ...lock, rpId: 'other.example' });
			},
		];
		for (const make of unusable) {
			await make();
			const list = await listed();
			await asIn170(storage, vaultId, { list: true });
			expect(await userHashOf(source.load())).toBe(hash);
			expect(pointer(storage)).toBe(vaultId);
			expect(await listed()).toEqual(list);
		}
	});

	it('never follows an entry BuckitUp\'s app hides, when listing finds the account in another vault', async () => {
		const { source, storage, credentials } = vaultSource();
		const { hash, vaultId } = await keptById(source, storage);
		const { to } = await rotate(hash, credentials, { keepOld: true });
		const store = await raw();
		await store.set(record.leftover(to), { userHash: hash, replacedCard: null }); // a failed restore: not shown
		const list = await listed();
		await asIn170(storage, vaultId, { list: true });
		const errors: unknown[] = [];
		const { requests } = stubWebLocks();
		const kept = vaultSource({ storage, credentials, onDeviceListError: (e) => errors.push(e) }).source;
		expect(await userHashOf(kept.load())).toBe(hash);
		expect(requests).toEqual([lockRequest]); // it tried to list it: the list has it in the hidden vault
		expect(errors).toEqual([]);
		expect(pointer(storage)).toBe(vaultId);
		expect(await listed()).toEqual(list);
		await store.remove(record.leftover(to));
	});

	it('lists an account the list does not have before clear() lets go of it', async () => {
		const failure = new Error('quota');
		const store = await raw();
		const set = store.set;
		const errors: unknown[] = [];
		const unlisted = async () => {
			const listWrite = vi.spyOn(store, 'set').mockImplementation((key, value) =>
				key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.reject(failure) : set(key, value));
			const made = vaultSource({ onDeviceListError: (e) => errors.push(e) });
			const hash = openIdentity(await made.source.create!({ name: 'Anna' })).userHash;
			listWrite.mockRestore();
			errors.length = 0;
			return { ...made, hash, vaultId: (await vaultIdOf(made.storage))! };
		};
		{
			const { source, authenticator, hash, vaultId } = await unlisted();
			expect(await listed()).toBeNull();
			const asked = prompts(authenticator);
			await source.clear();
			expect(prompts(authenticator)).toBe(asked + 1);
			expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: hash, vaultId }]);
			expect(await owner(vaultId)).toBe(hash);
		}
		// save() and create() ask for no other passkey in the same gesture: the old vault stays, unlisted (a known limit).
		const replaces = [
			(s: ReturnType<typeof prfVaultSource>) => s.save(generateIdentityKeys()),
			(s: ReturnType<typeof prfVaultSource>) => s.create!({ name: 'Next' }),
		];
		for (const replace of replaces) {
			await resetDeviceList();
			const { source, authenticator, hash, vaultId } = await unlisted();
			const asked = prompts(authenticator);
			await replace(source);
			expect(prompts(authenticator)).toBe(asked);
			expect(await vault.prfLockOf(vaultId)).not.toBeNull();
			expect(await deviceAccounts.readDeviceAccounts()).not.toContainEqual(expect.objectContaining({ user_hash: hash }));
		}
		// Listed already, or listed once (an owner record), it is left as it is, without a prompt.
		for (const change of ['no owner record', 'no entry'] as const) {
			await resetDeviceList();
			const { source, authenticator, hash, vaultId } = await unlisted();
			await deviceAccounts.rememberDeviceAccount({ card: { user_hash: hash, sign_pkey: 's', crypt_pkey: 'c', crypt_cert: 'cc', contact_pkey: 'p', contact_cert: 'pc' }, vaultId, vaultLock: 'prf' });
			if (change === 'no owner record') await store.remove(record.owner(vaultId));
			else await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
			const list = await listed();
			const asked = prompts(authenticator);
			await source.clear();
			expect(prompts(authenticator)).toBe(asked);
			expect(await listed()).toEqual(list);
		}
		// Kept by id and shown only as the entry a failed restore replaced: shown all the same.
		{
			await resetDeviceList();
			const { source, storage, authenticator, vaultId } = await unlisted();
			await asIn170(storage, vaultId);
			const card = cardKeyFields(generateIdentityKeys());
			const replaced = { ...card, vaultId, vaultLock: 'prf' };
			await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...replaced, vaultId: 'restored-into' }]);
			await store.set(record.leftover('restored-into'), { userHash: card.user_hash, replacedCard: replaced });
			const asked = prompts(authenticator);
			await source.clear();
			expect(prompts(authenticator)).toBe(asked);
			await store.remove(record.leftover('restored-into'));
		}
		// Best effort: a refused prompt is reported, and clear() goes on.
		await resetDeviceList();
		const { source, storage, authenticator } = await unlisted();
		authenticator.refuseNext();
		await source.clear();
		expect(errors).toEqual([expect.objectContaining({ name: 'NotAllowedError' })]);
		expect(pointer(storage)).toBeNull();
		expect(await listed()).toBeNull();
	});

	it('resolves create() when only reading the list back after listing fails', async () => {
		const failure = new Error('read failed');
		const store = await raw();
		const { get, set } = store;
		let written = false;
		vi.spyOn(store, 'set').mockImplementation(async (key, value) => {
			const done = await set(key, value);
			if (key === deviceAccounts.DEVICE_ACCOUNTS_KEY) written = true;
			return done;
		});
		vi.spyOn(store, 'get').mockImplementation((key) => (written && key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.reject(failure) : get(key)));
		const errors: unknown[] = [];
		const { source, storage } = vaultSource({ onDeviceListError: (e) => errors.push(e) });
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		expect(errors).toEqual([failure]);
		vi.restoreAllMocks();
		const vaultId = (await vaultIdOf(storage))!;
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId }]);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('keeps the account when the list cannot be written, and lists it on the next load', async () => {
		const failure = new Error('quota');
		const store = await raw();
		const set = store.set;
		const listWrite = vi.spyOn(store, 'set').mockImplementation((key, value) =>
			key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.reject(failure) : set(key, value));
		const errors: unknown[] = [];
		const { source, storage } = vaultSource({ onDeviceListError: (e) => errors.push(e) });
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		expect(errors).toEqual([failure]);
		const vaultId = (await vaultIdOf(storage))!;
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(errors).toEqual([failure, failure]);
		listWrite.mockRestore();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: hash, vaultId, name: 'Guest' }]);
		expect(JSON.parse(pointer(storage)!)).toEqual(accountPointer(hash, vaultId));
	});

	it('reads a garbled list as none and creates the account beside it', async () => {
		const { client } = messagingSetup();
		const { source } = vaultSource();
		const garbage = [null, 5, 'x', { user_hash: 1, vaultId: 'v' }, { vaultId: 'only' }];
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, garbage);
		const { identity } = await client().startIdentity(source, { name: 'Anna' });
		const list = (await listed()) as unknown[];
		expect(list.slice(0, garbage.length)).toEqual(garbage);
		expect(list.at(-1)).toMatchObject({ user_hash: identity.userHash, name: 'Anna' });
	});
});
