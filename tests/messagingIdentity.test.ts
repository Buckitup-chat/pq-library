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

	it('opens one account for a guest and an owner on one site', async () => {
		const { source: guest, storage, credentials } = vaultSource();
		const owner = prfVaultSource({ storageKey: 'vm-owner', passkeyName: 'Owner', rpId: 'partner.example', credentials, storage });
		const g = await guest.create!();
		expect(await owner.has()).toBe(true);
		expect(await userHashOf(owner.load())).toBe(openIdentity(g).userHash);
		expect(storage.getItem('vm-owner')).toBe(storage.getItem('vm-guest'));
		expect(JSON.parse(storage.getItem('vm-owner')!)).toEqual({ user_hash: openIdentity(g).userHash, vault_id: await vaultIdOf(storage) });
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

	/** BuckitUp's app changing an account's passkey (chat-frontend rotateVaultPasskey): the account moves to a new vault, the old one goes. */
	const rotate = async (userHash: string, credentials: vault.Credentials) => {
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
		await store.remove(record.owner(vaultId));
		await vault.dropPrfVault(vaultId);
		return { from: vaultId, to: made.id };
	};
	const pointer = (storage: { getItem(k: string): string | null }) => storage.getItem('vm-guest');
	const listedPointer = (userHash: string, vaultId: string) => ({ user_hash: userHash, vault_id: vaultId });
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

	it('lists the account it creates exactly as BuckitUp\'s app does, with its owner record', async () => {
		const { client } = messagingSetup();
		const { source, storage } = vaultSource();
		const { identity, created } = await client().startIdentity(source, { name: 'Anna' });
		expect(created).toBe(true);
		const vaultId = (await vaultIdOf(storage))!;
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(identity.userHash, vaultId));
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
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(entry.user_hash, entry.vaultId));
		expect(authenticator.calls.filter((c) => c === 'create')).toHaveLength(1); // the app's passkey only
		expect(await vaultRows()).toBe(rows);
		expect(await listed()).toEqual(before);
		expect(await userHashOf(source.load())).toBe(entry.user_hash);
	});

	it('follows its account to the vault BuckitUp\'s app moved it to with a new passkey', async () => {
		const { source, storage, credentials } = vaultSource();
		await appAccount(credentials); // the first on the list, which pick would choose
		const mine = openIdentity(await source.create!({ name: 'Mine' })).userHash;
		const { from, to } = await rotate(mine, credentials);
		const after = await listed();
		expect(await source.has()).toBe(true);
		expect(await vaultSource({ storage, credentials, pick: () => null }).source.has()).toBe(true); // its own, whatever pick says
		expect(await userHashOf(source.load())).toBe(mine);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(mine, to));
		expect(await vault.prfLockOf(from)).toBeNull();
		expect(await listed()).toEqual(after);
	});

	it('opens the account the list has after BuckitUp\'s app made another one the master', async () => {
		const { source, storage, credentials } = vaultSource();
		const first = await appAccount(credentials, { name: 'First' });
		expect(await userHashOf(source.load())).toBe(first.user_hash);
		// chat-frontend makeMaster: the new master's entry replaces the old one, whose vault goes.
		const master = await appAccount(credentials, { name: 'Master' });
		const store = await raw();
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...master }]);
		await store.remove(record.owner(first.vaultId));
		await vault.dropPrfVault(first.vaultId);
		expect(await userHashOf(source.load())).toBe(master.user_hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(master.user_hash, master.vaultId));
		expect(await listed()).toEqual([master]);
	});

	it('never lists again the vault a master change left, while the app has not cleaned it up', async () => {
		const { source, storage, credentials } = vaultSource();
		const first = await appAccount(credentials, { name: 'First' });
		await source.load();
		const master = await appAccount(credentials, { name: 'Master' });
		const store = await raw();
		// Committed, its record still there: the old vault and its owner record stay until the app clears them.
		await store.set(`pq-master-switch-${master.vaultId}`, { oldUserHash: first.user_hash, newUserHash: master.user_hash, oldVaultId: first.vaultId, newVaultId: master.vaultId });
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...master }]);
		expect(await userHashOf(source.load())).toBe(master.user_hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(master.user_hash, master.vaultId));
		expect(await listed()).toEqual([master]);
		await store.remove(`pq-master-switch-${master.vaultId}`);
	});

	it('lists its account again when BuckitUp\'s app wrote the list without it from an older copy', async () => {
		const { source, storage, authenticator } = vaultSource();
		const other = { user_hash: 'someone', vaultId: 'elsewhere' };
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const kept = pointer(storage);
		const [entry] = (await listed()) as deviceAccounts.DeviceAccount[];
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [other]); // the app's stale copy
		expect(await source.has()).toBe(true);
		const before = prompts(authenticator);
		expect(await userHashOf(source.load())).toBe(hash);
		expect(prompts(authenticator)).toBe(before + 1);
		expect(await listed()).toEqual([other, { ...entry, name: 'Guest', crypt_cert: expect.any(String), contact_cert: expect.any(String) }]);
		expect(pointer(storage)).toBe(kept);
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
	});

	it('goes on without its account when the list lost it and its vault, owner record or passkey record is not as it left them', async () => {
		const { source, storage } = vaultSource();
		const store = await raw();
		const lost = async (change: (vaultId: string, hash: string) => Promise<unknown>) => {
			const hash = openIdentity(await source.create!()).userHash;
			const vaultId = (await vaultIdOf(storage))!;
			await change(vaultId, hash);
			await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, []);
			expect(await source.has()).toBe(false);
			expect(await source.load()).toBeNull();
			expect(await listed()).toEqual([]);
		};
		await lost((vaultId) => store.remove(`local-vault-${vaultId}`));
		await lost((vaultId) => store.remove(record.owner(vaultId)));
		await lost((vaultId) => store.set(record.owner(vaultId), 'someone-else'));
		await lost(async (vaultId) => store.set(`pq-vault-lock-${vaultId}`, { ...(await vault.prfLockOf(vaultId)), rpId: 'other.example' }));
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

	it('never lists again an account BuckitUp\'s app deleted: it creates a new one', async () => {
		const { client } = messagingSetup();
		const { source } = vaultSource();
		const made = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		await appDeletes(made);
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
		expect(await listed()).toEqual([]);
		const started = await client().startIdentity(source, { name: 'Bob' });
		expect(started.created).toBe(true);
		expect(started.identity.userHash).not.toBe(made);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: started.identity.userHash, name: 'Bob' }]);
	});

	it('fails, and never opens or makes another account, when its listed account cannot be opened here', async () => {
		const { client } = messagingSetup();
		const { source: made, storage, credentials, authenticator } = vaultSource();
		await appAccount(credentials, { name: 'Other' }); // one it could open instead
		const hash = openIdentity(await made.create!({ name: 'Anna' })).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const before = await listed();
		const unavailable = async (reason: string, source = made, list = before) => {
			const asked = prompts(authenticator);
			expect(await source.has()).toBe(true);
			await expect(source.load()).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason, userHash: hash });
			await expect(client().startIdentity(source, { name: 'Anna' })).rejects.toBeInstanceOf(DeviceAccountUnavailableError);
			expect(prompts(authenticator)).toBe(asked);
			expect(await listed()).toEqual(list);
			expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(hash, vaultId));
		};
		await unavailable('other_site', vaultSource({ storage, credentials, rpId: 'other.example' }).source);
		const store = await raw();
		await store.set(record.leftover(vaultId), { userHash: hash, replacedCard: null });
		await unavailable('failed_restore');
		await store.remove(record.leftover(vaultId));
		const legacy = (before as deviceAccounts.DeviceAccount[]).map((e) => (e.user_hash === hash ? { ...e, vaultLock: 'legacy' } : e));
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, legacy);
		await unavailable('legacy_lock', made, legacy);
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, before);
		expect(describeIdentityError(new DeviceAccountUnavailableError('failed_restore', hash))).toMatch(/restore/);
		expect(await userHashOf(made.load())).toBe(hash);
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
		// Still the device's account: the next start opens it again.
		expect(await userHashOf(source.load())).toBe(made);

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

	it('never drops a vault kept by id that is listed or holds a whole account', async () => {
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
		expect(await listed()).toMatchObject([{ vaultId: listedVault }]);

		// A whole account of 1.7.0, not listed, not yet loaded: what it holds is not known without a prompt.
		const whole = vaultSource({ credentials: vaultSource().credentials });
		await whole.source.create!();
		const wholeVault = (await vaultIdOf(whole.storage))!;
		await resetDeviceList();
		whole.storage.setItem('vm-guest', wholeVault);
		await whole.source.clear();
		expect(await vault.prfLockOf(wholeVault)).not.toBeNull();
		whole.storage.setItem('vm-guest', wholeVault);
		await whole.source.save(generateIdentityKeys());
		expect(await vault.prfLockOf(wholeVault)).not.toBeNull();
	});

	it('makes a new account beside one it opened from the list', async () => {
		const { source, credentials } = vaultSource();
		const entry = await appAccount(credentials);
		await source.load();
		const made = await source.create!({ name: 'New' });
		expect(await vault.prfLockOf(entry.vaultId)).not.toBeNull();
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([
			{ user_hash: entry.user_hash, vaultId: entry.vaultId, name: 'Anna' },
			{ user_hash: openIdentity(made).userHash, name: 'New' },
		]);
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

	it('deletes nothing and says so when BuckitUp\'s app holds the list\'s lock too long', async () => {
		const { source, storage } = vaultSource();
		await source.create!({ name: 'Anna' });
		const vaultId = (await vaultIdOf(storage))!;
		const before = await listed();
		const { hold } = stubWebLocks();
		const app = hold('pq-restore');
		await app.taken;
		const timeout = new AbortController();
		const asked = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(timeout.signal);
		const deleting = source.clear({ deleteAccount: true });
		await new Promise((r) => setTimeout(r, 20));
		expect(asked).toHaveBeenCalledWith(expect.any(Number));
		timeout.abort(new DOMException('timed out', 'TimeoutError'));
		await expect(deleting).rejects.toBeInstanceOf(deviceAccounts.DeviceAccountsBusyError);
		app.release();
		expect(describeIdentityError(await deleting.catch((e: unknown) => e))).toMatch(/try again/);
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
		// A write that reports success but leaves the entry is no success either.
		listWrite.mockImplementation((key, value) => (key === deviceAccounts.DEVICE_ACCOUNTS_KEY ? Promise.resolve(true) : set(key, value)));
		await expect(source.clear({ deleteAccount: true })).rejects.toThrow(/still on the device's list/);
		expect(pointer(storage)).not.toBeNull();
	});

	it('creates without waiting while BuckitUp\'s app holds the list\'s lock, and lists the account on a later load', async () => {
		const errors: unknown[] = [];
		const { source, storage } = vaultSource({ onDeviceListError: (e) => errors.push(e) });
		const { hold } = stubWebLocks();
		const app = hold('pq-restore');
		await app.taken;
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		expect(await listed()).toBeNull();
		const vaultId = pointer(storage)!;
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await userHashOf(source.load())).toBe(hash); // still taken: not listed yet
		expect(await listed()).toBeNull();
		app.release();
		await source.load();
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId }]);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(hash, vaultId));
		expect(errors).toEqual([]);
	});

	it('never lists the keys save() keeps', async () => {
		const { source, storage } = vaultSource();
		const keys = generateIdentityKeys();
		await source.save(keys);
		const vaultId = (await vaultIdOf(storage))!;
		expect(JSON.parse(pointer(storage)!)).toEqual({ vault_id: vaultId, keys_only: true });
		expect(await userHashOf(source.load())).toBe(openIdentity(keys).userHash);
		expect(await listed()).toBeNull();
		expect(await owner(vaultId)).toBeNull();
		// Kept by id as 1.7.0 did: known as keys only once loaded.
		storage.setItem('vm-guest', vaultId);
		await source.load();
		expect(await listed()).toBeNull();
		expect(JSON.parse(pointer(storage)!)).toEqual({ vault_id: vaultId, keys_only: true });
	});

	it('lists a whole account of pq-client 1.7.0 that no app claims, when it loads', async () => {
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
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(hash, vaultId));
	});

	it('does not list a vault of its own that the app claims for another account or moved an account out of', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const store = await raw();
		const asKept = async () => {
			storage.setItem('vm-guest', vaultId);
			await store.remove(deviceAccounts.DEVICE_ACCOUNTS_KEY);
			expect(await userHashOf(source.load())).toBe(hash);
		};
		await store.set(record.owner(vaultId), 'someone-else');
		await asKept();
		expect(await listed()).toBeNull();
		expect(pointer(storage)).toBe(vaultId);
		await store.set(record.owner(vaultId), hash);
		await store.set('pq-passkey-rotation-elsewhere', { userHash: hash, oldVaultId: vaultId, newVaultId: 'elsewhere' });
		await asKept();
		expect(await listed()).toBeNull();
		expect(pointer(storage)).toBe(vaultId);
		await store.remove('pq-passkey-rotation-elsewhere');
		// Its own owner record and no such record: a list that lost it, listed again.
		await asKept();
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId }]);
	});

	it('never changes the entry of the same account in another vault', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		const vaultId = (await vaultIdOf(storage))!;
		const [listedEntry] = (await listed()) as deviceAccounts.DeviceAccount[];
		const appEntry = { ...listedEntry, vaultId: 'app-vault', userStorage: { theme: 'dark' } };
		const store = await raw();
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [appEntry]);
		storage.setItem('vm-guest', vaultId);
		await store.remove(record.owner(vaultId));
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await listed()).toEqual([appEntry]);
		expect(pointer(storage)).toBe(vaultId);
		await source.clear(); // a whole account: kept
		expect(await vault.prfLockOf(vaultId)).not.toBeNull();
		expect(await listed()).toEqual([appEntry]);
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
		listWrite.mockRestore();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(await deviceAccounts.readDeviceAccounts()).toMatchObject([{ user_hash: hash, vaultId, name: 'Guest' }]);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(hash, vaultId));
	});

	it('names its listed account on the next load when the pointer could not be written', async () => {
		const { source, storage } = vaultSource();
		const refused = refuseListedPointer(storage);
		const hash = openIdentity(await source.create!({ name: 'Anna' })).userHash;
		const vaultId = pointer(storage)!;
		expect(await listed()).toMatchObject([{ user_hash: hash, vaultId }]);
		refused.mockRestore();
		expect(await userHashOf(source.load())).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(hash, vaultId));
	});

	it('reads a pointer without vault_id, of an earlier build', async () => {
		const { source, storage } = vaultSource();
		const hash = openIdentity(await source.create!()).userHash;
		storage.setItem('vm-guest', JSON.stringify({ user_hash: hash }));
		expect(await userHashOf(source.load())).toBe(hash);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(hash, (await vaultIdOf(storage))!));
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

	it('does not open an account whose passkey belongs to another site', async () => {
		const { source, credentials } = vaultSource();
		await appAccount(credentials, { rpId: 'other.example' });
		expect(await source.has()).toBe(false);
		expect(await source.load()).toBeNull();
	});

	it('opens an entry without vaultLock, never one locked the old way', async () => {
		const { credentials } = vaultSource();
		const { vaultLock: _, ...entry } = await appAccount(credentials);
		const store = await raw();
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [entry]);
		expect(await userHashOf(vaultSource({ credentials }).source.load())).toBe(entry.user_hash);
		await store.set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...entry, vaultLock: 'legacy' }]);
		const legacy = vaultSource({ credentials }).source;
		expect(await legacy.has()).toBe(false);
		expect(await legacy.load()).toBeNull();
	});

	it('passes over a listed account whose vault is gone, without asking for its passkey', async () => {
		const { source, storage, credentials, authenticator } = vaultSource();
		const gone = await appAccount(credentials, { name: 'Gone' });
		const next = await appAccount(credentials, { name: 'Next' });
		await (await raw()).remove(`local-vault-${gone.vaultId}`);
		const before = prompts(authenticator);
		expect(await userHashOf(source.load())).toBe(next.user_hash);
		expect(prompts(authenticator)).toBe(before + 1);
		expect(JSON.parse(pointer(storage)!)).toEqual(listedPointer(next.user_hash, next.vaultId));
	});

	it('fails on a listed vault that holds another account, and tries no other', async () => {
		const { source, storage, credentials, authenticator } = vaultSource();
		const entry = await appAccount(credentials);
		const next = await appAccount(credentials, { name: 'Next' });
		const other = cardKeyFields(generateIdentityKeys()).user_hash;
		await (await raw()).set(deviceAccounts.DEVICE_ACCOUNTS_KEY, [{ ...entry, user_hash: other }, next]);
		const before = prompts(authenticator);
		await expect(source.load()).rejects.toMatchObject({ name: 'DeviceAccountUnavailableError', reason: 'other_account', userHash: other });
		expect(prompts(authenticator)).toBe(before + 1);
		expect(pointer(storage)).toBeNull();
	});

	it('leaves the user\'s refusal of the passkey prompt to the caller', async () => {
		const { source, storage, credentials, authenticator } = vaultSource();
		await appAccount(credentials);
		authenticator.refuseNext();
		await expect(source.load()).rejects.toMatchObject({ name: 'NotAllowedError' });
		expect(pointer(storage)).toBeNull();
	});

	it('opens the account `pick` chooses, or a copy of it, or none', async () => {
		const { credentials } = vaultSource();
		await appAccount(credentials, { name: 'First' });
		const second = await appAccount(credentials, { name: 'Second' });
		const picking = vaultSource({ credentials, pick: (accounts) => accounts.find((a) => a.name === 'Second') ?? null }).source;
		expect(await userHashOf(picking.load())).toBe(second.user_hash);
		const copying = vaultSource({ credentials, pick: (accounts) => ({ ...accounts[1] }) }).source;
		expect(await copying.has()).toBe(true);
		expect(await userHashOf(copying.load())).toBe(second.user_hash);
		const none = vaultSource({ credentials, pick: () => null }).source;
		expect(await none.has()).toBe(false);
		expect(await none.load()).toBeNull();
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
