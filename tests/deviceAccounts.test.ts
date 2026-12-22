import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	DEVICE_ACCOUNTS_KEY,
	forgetDeviceAccount,
	isFailedRestore,
	readDeviceAccounts,
	RESTORE_LEFTOVER_PREFIX,
	RESTORE_PENDING_PREFIX,
	rememberDeviceAccount,
	renameDeviceAccount,
	type DeviceAccountsStorage,
} from '@buckitup/pq-client/deviceAccounts';
import { cardKeyFields, generateIdentityKeys } from '@buckitup/pq-client/identity';

/** The vault storage's calls over a Map; each call settles after a turn, as IndexedDB does. */
const memoryStorage = (initial: Record<string, unknown> = {}) => {
	const m = new Map<string, unknown>(Object.entries(initial));
	const later = <T>(value: () => T) => new Promise<T>((resolve) => setTimeout(() => resolve(value())));
	const storage: DeviceAccountsStorage & { m: Map<string, unknown>; sets: number } = {
		m,
		sets: 0,
		get: (key) => later(() => structuredClone(m.get(key))),
		set: (key, value) => later(() => {
			storage.sets += 1;
			m.set(key, structuredClone(value));
		}),
		remove: (key) => later(() => m.delete(key)),
	};
	return storage;
};

const card = () => cardKeyFields(generateIdentityKeys());

afterEach(() => vi.unstubAllGlobals());

describe('device accounts', () => {
	it('adds an entry and the vault\'s owner record', async () => {
		const storage = memoryStorage();
		const keys = generateIdentityKeys();
		const result = await rememberDeviceAccount({ keys, vaultId: 'v1', vaultLock: 'prf', name: 'Anna' }, storage);
		const { user_hash, ...cardKeys } = cardKeyFields(keys);
		expect(result.kind).toBe('added');
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([
			{ user_hash, vaultId: 'v1', vaultLock: 'prf', name: 'Anna', ...cardKeys, crypt_cert: expect.any(String), contact_cert: expect.any(String), userStorage: {} },
		]);
		expect(storage.m.get('pq-vault-owner-v1')).toBe(user_hash);
	});

	it('renames the entry of the same vault, keeps its name with rename: false, and writes nothing when nothing changes', async () => {
		const c = card();
		const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [{ user_hash: c.user_hash, vaultId: 'v1', vaultLock: 'prf', name: 'Old', avatar: 'a.png' }], 'pq-vault-owner-v1': c.user_hash });
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf', name: 'New', rename: false }, storage)).kind).toBe('kept');
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf' }, storage)).kind).toBe('kept');
		expect(storage.sets).toBe(0);
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf', name: 'New' }, storage)).kind).toBe('renamed');
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([{ user_hash: c.user_hash, vaultId: 'v1', vaultLock: 'prf', name: 'New', avatar: 'a.png' }]);
	});

	it('leaves the entry of the account in another vault as it is', async () => {
		const c = card();
		const entry = { user_hash: c.user_hash, vaultId: 'app', vaultLock: 'prf', name: 'Anna' };
		const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [entry] });
		const result = await rememberDeviceAccount({ card: c, vaultId: 'mine', vaultLock: 'prf', name: 'Guest' }, storage);
		expect(result).toEqual({ kind: 'other_vault', account: entry });
		expect(storage.sets).toBe(0);
		expect(await forgetDeviceAccount({ vaultId: 'mine', userHash: c.user_hash }, storage)).toBe(false);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([entry]);
	});

	it('forgets only the entry of that vault, and an owner record that names the account', async () => {
		const [a, b] = [card(), card()];
		const storage = memoryStorage({
			[DEVICE_ACCOUNTS_KEY]: [{ user_hash: a.user_hash, vaultId: 'va' }, { user_hash: b.user_hash, vaultId: 'vb' }],
			'pq-vault-owner-va': a.user_hash,
			'pq-vault-owner-vb': b.user_hash,
		});
		expect(await forgetDeviceAccount({ vaultId: 'vb', userHash: a.user_hash }, storage)).toBe(false);
		expect(storage.m.get('pq-vault-owner-vb')).toBe(b.user_hash);
		expect(await forgetDeviceAccount({ vaultId: 'va', userHash: a.user_hash }, storage)).toBe(true);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([{ user_hash: b.user_hash, vaultId: 'vb' }]);
		expect(storage.m.has('pq-vault-owner-va')).toBe(false);
		expect(await forgetDeviceAccount({ vaultId: 'vb' }, storage)).toBe(true);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([]);
		expect(storage.m.has('pq-vault-owner-vb')).toBe(false);
	});

	it('renames an entry and keeps the fields it does not know', async () => {
		const c = card();
		const entry = { user_hash: c.user_hash, vaultId: 'v1', vaultLock: 'prf', name: 'Old', userStorage: { theme: 'dark' }, avatarId: 7, extra: { nested: [1] } };
		const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [entry, 'junk'] });
		expect(await renameDeviceAccount(c.user_hash, 'Anna', storage)).toBe(true);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([{ ...entry, name: 'Anna' }, 'junk']);
		expect(await renameDeviceAccount(c.user_hash, '', storage)).toBe(false);
		expect(await renameDeviceAccount('nobody', 'X', storage)).toBe(false);
	});

	it('reads a missing or garbled list as none, without rewriting it', async () => {
		expect(await readDeviceAccounts(memoryStorage())).toEqual([]);
		for (const garbled of ['text', { user_hash: 'h', vaultId: 'v' }, 42]) {
			const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: garbled });
			expect(await readDeviceAccounts(storage)).toEqual([]);
			expect(storage.sets).toBe(0);
			expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual(garbled);
		}
		const valid = { user_hash: 'h', vaultId: 'v', name: 'Anna' };
		expect(await readDeviceAccounts(memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [null, valid, { user_hash: 'h' }, { user_hash: 1, vaultId: 'v' }, [valid]] }))).toEqual([valid]);
	});

	it('tells a failed restore the way BuckitUp\'s app hides it', async () => {
		const account = { user_hash: 'h', vaultId: 'v' };
		const failed = (marks: Record<string, unknown>) => isFailedRestore(account, memoryStorage(marks));
		expect(await failed({})).toBe(false);
		expect(await failed({ [`${RESTORE_LEFTOVER_PREFIX}v`]: { userHash: 'h' } })).toBe(true);
		expect(await failed({ [`${RESTORE_LEFTOVER_PREFIX}v`]: { userHash: 'other' } })).toBe(false);
		expect(await failed({ [`${RESTORE_PENDING_PREFIX}v`]: { userHash: 'h', failed: true } })).toBe(true);
		expect(await failed({ [`${RESTORE_PENDING_PREFIX}v`]: { userHash: 'h' } })).toBe(false);
		// A leftover mark decides, as in the app, even beside a pending one.
		expect(await failed({ [`${RESTORE_LEFTOVER_PREFIX}v`]: { userHash: 'other' }, [`${RESTORE_PENDING_PREFIX}v`]: { userHash: 'h', failed: true } })).toBe(false);
		const broken: DeviceAccountsStorage = { get: () => Promise.reject(new Error('idb')), set: async () => {}, remove: async () => {} };
		expect(await isFailedRestore(account, broken)).toBe(false);
		expect([RESTORE_LEFTOVER_PREFIX, RESTORE_PENDING_PREFIX]).toEqual(['pq-restore-leftover-', 'pq-restore-pending-']);
	});

	it('loses no account when several are added at once', async () => {
		const storage = memoryStorage();
		const cards = [card(), card(), card()];
		await Promise.all(cards.map((c, i) => rememberDeviceAccount({ card: c, vaultId: `v${i}`, vaultLock: 'prf' }, storage)));
		expect((await readDeviceAccounts(storage)).map((a) => a.user_hash).sort()).toEqual(cards.map((c) => c.user_hash).sort());
	});

	it('changes the list under the Web Lock named after it', async () => {
		const names: string[] = [];
		vi.stubGlobal('navigator', { locks: { request: (name: string, task: () => Promise<unknown>) => (names.push(name), task()) } });
		const storage = memoryStorage();
		const c = card();
		await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf' }, storage);
		await renameDeviceAccount(c.user_hash, 'Anna', storage);
		await forgetDeviceAccount({ vaultId: 'v1' }, storage);
		expect(names).toEqual([DEVICE_ACCOUNTS_KEY, DEVICE_ACCOUNTS_KEY, DEVICE_ACCOUNTS_KEY]);
	});
});
