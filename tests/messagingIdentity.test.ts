import 'fake-indexeddb/auto';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
// @ts-expect-error no types for libsodium-wrappers
import sodium from 'libsodium-wrappers';
import { accountSeedUserHash, generateAccount, wipeSeededAccount } from '@buckitup/pq-client/accountSeed';
import { cardKeyFields, generateIdentityKeys, openIdentity, type IdentityKeys } from '@buckitup/pq-client/identity';
import { fromBase64 } from '@buckitup/pq-client/signature';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
	devLocalSource,
	exportKeys,
	importKeys,
	memorySource,
	prfVaultSource,
	PrfUnsupportedError,
	VaultMissingError,
	type PrfVaultSourceOptions,
} from '@buckitup/pq-client/messaging';
import * as vault from '@buckitup/pq-client/vault';
import * as deviceAccounts from '@buckitup/pq-client/deviceAccounts';
import { mapStorage, messagingSetup } from './helpers/messaging';
import { prfAuthenticator, type PrfSupport } from './helpers/prfAuthenticator';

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

	it('opens one account for a guest and an owner on one site', async () => {
		const { source: guest, storage, credentials } = vaultSource();
		const owner = prfVaultSource({ storageKey: 'vm-owner', passkeyName: 'Owner', rpId: 'partner.example', credentials, storage });
		const g = generateIdentityKeys();
		await guest.save(g);
		expect(await owner.has()).toBe(true);
		expect(await userHashOf(owner.load())).toBe(openIdentity(g).userHash);
		expect(JSON.parse(storage.getItem('vm-owner')!)).toEqual({ id: storage.getItem('vm-guest'), adopted: true });
		expect(await deviceAccounts.readDeviceAccounts()).toHaveLength(1);
	});

	it('replaces its vault on save and drops the old one', async () => {
		const { source, storage } = vaultSource();
		await source.save(generateIdentityKeys());
		const old = storage.getItem('vm-guest')!;
		const next = generateIdentityKeys();
		await source.save(next);
		expect(storage.getItem('vm-guest')).not.toBe(old);
		expect(await vault.prfLockOf(old)).toBeNull();
		expect(await userHashOf(source.load())).toBe(openIdentity(next).userHash);
	});

	it('fails without PRF and keeps what was stored', async () => {
		const storage = mapStorage();
		await vaultSource({ storage }).source.save(generateIdentityKeys());
		const noPrf = vaultSource({ storage }, 'none').source;
		await expect(noPrf.save(generateIdentityKeys())).rejects.toBeInstanceOf(PrfUnsupportedError);
		expect(await vault.prfLockOf(storage.getItem('vm-guest'))).not.toBeNull();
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
		const vaultId = storage.getItem('vm-guest')!;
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
		const first = (await vault.prfLockOf(storage.getItem('vm-guest')))!.credentialId;
		await source.create!();
		const second = (await vault.prfLockOf(storage.getItem('vm-guest')))!.credentialId;
		await source.clear();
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

	it('lists the account it creates exactly as BuckitUp\'s app does, with its owner record', async () => {
		const { client } = messagingSetup();
		const { source, storage } = vaultSource();
		const { identity, created } = await client().startIdentity(source, { name: 'Anna' });
		expect(created).toBe(true);
		const vaultId = storage.getItem('vm-guest')!;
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

	it('opens the account BuckitUp\'s app made instead of making a second one', async () => {
		const { client } = messagingSetup();
		const { source, storage, credentials, authenticator } = vaultSource();
		const entry = await appAccount(credentials);
		const before = await listed();
		const rows = await vaultRows();
		expect(await source.has()).toBe(true);
		const started = await client().startIdentity(source, { name: 'Guest' });
		expect(started.created).toBe(false);
		expect(started.identity.userHash).toBe(entry.user_hash);
		// An opened vault is kept as such, so the source never drops it.
		expect(JSON.parse(storage.getItem('vm-guest')!)).toEqual({ id: entry.vaultId, adopted: true });
		expect(authenticator.calls.filter((c) => c === 'create')).toHaveLength(1); // the app's passkey only
		expect(await vaultRows()).toBe(rows);
		expect(await listed()).toEqual(before);
		// The next visit opens it through the remembered id.
		expect(await userHashOf(source.load())).toBe(entry.user_hash);
	});

	it('opens the account has() found without looking again (startIdentity: has, then load)', async () => {
		const { source, credentials } = vaultSource();
		const entry = await appAccount(credentials);
		expect(await source.has()).toBe(true);
		await resetDeviceList();
		expect(await userHashOf(source.load())).toBe(entry.user_hash);
	});

	it('does not open an account whose passkey belongs to another site', async () => {
		const { source, credentials } = vaultSource();
		await appAccount(credentials, { rpId: 'other.example' });
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
	});

	it('does not open a listed vault that holds another account', async () => {
		const { source, storage, credentials } = vaultSource();
		const entry = await appAccount(credentials);
		const other = cardKeyFields(generateIdentityKeys()).user_hash;
		const store = await raw();
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...entry, user_hash: other }]);
		await expect(source.load()).rejects.toThrow();
		expect(storage.getItem('vm-guest')).toBeNull();
	});

	it('opens the account `pick` chooses, or none', async () => {
		const { credentials } = vaultSource();
		await appAccount(credentials, { name: 'First' });
		const second = await appAccount(credentials, { name: 'Second' });
		const picking = vaultSource({ credentials, pick: (accounts) => accounts.find((a) => a.name === 'Second') ?? null }).source;
		expect(await userHashOf(picking.load())).toBe(second.user_hash);
		const none = vaultSource({ credentials, pick: () => null }).source;
		expect(await none.has()).toBe(false);
		expect(await none.load()).toBeNull();
	});

	it('lists a vault made before the list (pq-client 1.7.0) when it loads, and keeps a listed name', async () => {
		const { source, storage } = vaultSource();
		const keys = generateIdentityKeys();
		await source.save(keys);
		const vaultId = storage.getItem('vm-guest')!;
		const store = await raw();
		await store.remove(deviceAccounts.DEVICE_ACCOUNTS_KEY);
		await store.remove(record.owner(vaultId));

		expect(await userHashOf(source.load())).toBe(openIdentity(keys).userHash);
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		expect(entry).toMatchObject({ user_hash: openIdentity(keys).userHash, vaultId, vaultLock: 'prf', name: 'Guest', userStorage: {} });
		expect(await owner(vaultId)).toBe(entry.user_hash);

		await deviceAccounts.renameDeviceAccount(entry.user_hash, 'Anna');
		await source.load();
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ name: 'Anna' }]);

		// The source made it: clear() drops it as before.
		await source.clear();
		expect(await vault.prfLockOf(vaultId)).toBeNull();
		expect(await listed()).toEqual([]);
	});

	it('swaps the entry when it replaces its vault, and removes it on clear', async () => {
		const { source, storage } = vaultSource();
		const first = await source.create!({ name: 'Anna' });
		const old = storage.getItem('vm-guest')!;
		const next = generateIdentityKeys();
		await source.save(next);
		const vaultId = storage.getItem('vm-guest')!;
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: openIdentity(next).userHash, vaultId, name: 'Guest' }]);
		expect(await owner(old)).toBeNull();
		expect(openIdentity(first).userHash).not.toBe(openIdentity(next).userHash);

		await source.clear();
		expect(await listed()).toEqual([]);
		expect(await owner(vaultId)).toBeNull();
	});

	it('never changes or removes the entry of the same account in another vault', async () => {
		const { source } = vaultSource();
		const keys = generateIdentityKeys();
		const { user_hash, ...cardKeys } = cardKeyFields(keys);
		const appEntry = { user_hash, vaultId: 'app-vault', vaultLock: 'prf', name: 'Anna', ...cardKeys, userStorage: { theme: 'dark' } };
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [appEntry]);
		await source.save(keys); // an import of the app's account into a vault of this source
		expect(await listed()).toEqual([appEntry]);
		await source.load();
		expect(await listed()).toEqual([appEntry]);
		await source.save(generateIdentityKeys()); // replaces, and drops, this source's vault
		expect((await listed() as unknown[])[0]).toEqual(appEntry);
		await source.clear();
		expect(await listed()).toEqual([appEntry]);
	});

	it('keeps the vault and the keys when the list cannot be written', async () => {
		const failure = new Error('quota');
		const store = await raw();
		const set = store.set;
		const listWrite = vi.spyOn(store, 'set').mockImplementation((key, value) =>
			key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.reject(failure) : set(key, value));
		const errors: unknown[] = [];
		const { source } = vaultSource({ onDeviceListError: (e) => errors.push(e) });
		const keys = await source.create!({ name: 'Anna' });
		expect(errors).toEqual([failure]);
		expect(await userHashOf(source.load())).toBe(openIdentity(keys).userHash);
		listWrite.mockRestore();
		await source.load();
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: openIdentity(keys).userHash, name: 'Guest' }]);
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

	it('never destroys an account it opened from the list: clear() forgets only its id', async () => {
		const { source, storage, credentials } = vaultSource();
		const entry = await appAccount(credentials);
		const before = await listed();
		expect(await userHashOf(source.load())).toBe(entry.user_hash);
		await source.clear();
		expect(await vault.prfLockOf(entry.vaultId)).not.toBeNull();
		expect(await owner(entry.vaultId)).toBe(entry.user_hash);
		expect(await listed()).toEqual(before);
		expect([...storage.m.keys()]).toEqual([]);
		// Still the device's account: the next start opens it again.
		expect(await userHashOf(source.load())).toBe(entry.user_hash);
	});

	it('makes its new vault beside an account it opened, and later replaces only its own', async () => {
		const { source, storage, credentials } = vaultSource();
		const entry = await appAccount(credentials);
		await source.load();
		const made = await source.create!({ name: 'New' });
		const mine = storage.getItem('vm-guest')!;
		expect(mine).not.toBe(entry.vaultId);
		expect(await vault.prfLockOf(entry.vaultId)).not.toBeNull();
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([
			{ user_hash: entry.user_hash, vaultId: entry.vaultId, name: 'Anna' },
			{ user_hash: openIdentity(made).userHash, vaultId: mine, name: 'New' },
		]);
		await source.save(generateIdentityKeys()); // over its own vault: that one goes
		expect(await vault.prfLockOf(mine)).toBeNull();
		await source.clear();
		expect(await vault.prfLockOf(entry.vaultId)).not.toBeNull();
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: entry.user_hash, vaultId: entry.vaultId }]);
		expect(await deviceAccounts.readDeviceAccounts()).toHaveLength(1);
	});

	it('keeps an opened vault\'s pointer across a reload, and reads a plain (1.7.0) pointer as a vault it made', async () => {
		const { source, storage, credentials } = vaultSource();
		const entry = await appAccount(credentials);
		await source.load();
		const reloaded = vaultSource({ storage, credentials }).source;
		expect(await userHashOf(reloaded.load())).toBe(entry.user_hash);
		await reloaded.clear();
		expect(await vault.prfLockOf(entry.vaultId)).not.toBeNull();

		const own = vaultSource({ credentials });
		const keys = generateIdentityKeys();
		await own.source.save(keys);
		const vaultId = own.storage.getItem('vm-guest')!;
		expect(vaultId).toMatch(/^[a-zA-Z0-9]+$/); // the vault id as is, as 1.7.0 kept it
		const again = vaultSource({ storage: own.storage, credentials }).source;
		expect(await userHashOf(again.load())).toBe(openIdentity(keys).userHash);
		await again.clear();
		expect(await vault.prfLockOf(vaultId)).toBeNull();
	});

	it('does not open an account BuckitUp\'s app hides as a failed restore', async () => {
		const { credentials } = vaultSource();
		const entry = await appAccount(credentials);
		const store = await raw();
		const opens = async () => vaultSource({ credentials }).source.has();
		await store.set(record.leftover(entry.vaultId), { userHash: entry.user_hash, replacedCard: null });
		expect(await opens()).toBe(false);
		await store.remove(record.leftover(entry.vaultId));
		await store.set(record.pending(entry.vaultId), { userHash: entry.user_hash, replacedCard: null, failed: true });
		expect(await opens()).toBe(false);
		// A restore under way, or a mark of another account, does not hide it.
		await store.set(record.pending(entry.vaultId), { userHash: entry.user_hash, replacedCard: null });
		expect(await opens()).toBe(true);
		await store.set(record.pending(entry.vaultId), { userHash: 'someone-else', replacedCard: null, failed: true });
		expect(await opens()).toBe(true);
		await store.remove(record.pending(entry.vaultId));
	});
});
