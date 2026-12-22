import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	DEVICE_ACCOUNTS_KEY,
	forgetDeviceAccount,
	readDeviceAccounts,
	rememberDeviceAccount,
	renameDeviceAccount,
	type DeviceAccountsStorage,
} from '@buckitup/pq-client/deviceAccounts';
import { cardKeyFields, generateIdentityKeys } from '@buckitup/pq-client/identity';

/** The records beside the list, by their literal keys: the format BuckitUp's app reads. */
const record = {
	owner: (vaultId: string) => `pq-vault-owner-${vaultId}`,
	leftover: (vaultId: string) => `pq-restore-leftover-${vaultId}`,
	pending: (vaultId: string) => `pq-restore-pending-${vaultId}`,
};

/** The vault storage's calls over a Map; each call settles after a turn, as IndexedDB does. */
const memoryStorage = (initial: Record<string, unknown> = {}) => {
	const m = new Map<string, unknown>(Object.entries(initial));
	const later = <T>(value: () => T) => new Promise<T>((resolve) => setTimeout(() => resolve(value())));
	const writes: string[] = [];
	const storage: DeviceAccountsStorage & { m: Map<string, unknown>; writes: string[] } = {
		m,
		writes,
		get: (key) => later(() => structuredClone(m.get(key))),
		set: (key, value) => later(() => {
			writes.push(key);
			m.set(key, structuredClone(value));
			return true;
		}),
		remove: (key) => later(() => m.delete(key)),
	};
	return storage;
};

/** Web Locks as a browser grants them: one holder of a name at a time. */
const serialLocks = () => {
	const names: string[] = [];
	let tail: Promise<unknown> = Promise.resolve();
	const request = <T>(name: string, task: () => Promise<T>): Promise<T> => {
		names.push(name);
		const run = tail.then(task);
		tail = run.catch(() => {});
		return run;
	};
	vi.stubGlobal('navigator', { locks: { request } });
	return names;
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
		expect(storage.m.get(record.owner('v1'))).toBe(user_hash);
	});

	it('renames the entry of the same vault, keeps its name with rename: false, and neither locks nor writes when nothing changes', async () => {
		const names = serialLocks();
		const c = card();
		const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [{ user_hash: c.user_hash, vaultId: 'v1', vaultLock: 'prf', name: 'Old', avatar: 'a.png' }], [record.owner('v1')]: c.user_hash });
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf', name: 'New', rename: false }, storage)).kind).toBe('kept');
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf' }, storage)).kind).toBe('kept');
		expect(storage.writes).toEqual([]);
		expect(names).toEqual([]); // nor locked
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v1', vaultLock: 'prf', name: 'New' }, storage)).kind).toBe('renamed');
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([{ user_hash: c.user_hash, vaultId: 'v1', vaultLock: 'prf', name: 'New', avatar: 'a.png' }]);
	});

	it('swaps the entry of a replaced vault in one write of the list', async () => {
		const [old, c] = [card(), card()];
		const other = { user_hash: 'someone', vaultId: 'v0' };
		const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [other, { user_hash: old.user_hash, vaultId: 'v1' }], [record.owner('v1')]: old.user_hash });
		expect((await rememberDeviceAccount({ card: c, vaultId: 'v2', vaultLock: 'prf', name: 'New', replaces: 'v1' }, storage)).kind).toBe('added');
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toMatchObject([other, { user_hash: c.user_hash, vaultId: 'v2', name: 'New' }]);
		expect(storage.writes.filter((k) => k === DEVICE_ACCOUNTS_KEY)).toHaveLength(1);
		expect(storage.m.has(record.owner('v1'))).toBe(false);
		expect(storage.m.get(record.owner('v2'))).toBe(c.user_hash);
	});

	it('leaves the entry of the account in another vault as it is', async () => {
		const c = card();
		const entry = { user_hash: c.user_hash, vaultId: 'app', vaultLock: 'prf', name: 'Anna' };
		const storage = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [entry] });
		const result = await rememberDeviceAccount({ card: c, vaultId: 'mine', vaultLock: 'prf', name: 'Guest' }, storage);
		expect(result).toEqual({ kind: 'other_vault', account: entry });
		expect(storage.writes).toEqual([]);
		expect(await forgetDeviceAccount({ vaultId: 'mine', userHash: c.user_hash }, storage)).toBe(false);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([entry]);
	});

	it('forgets only the entry of that vault, and an owner record that names the account', async () => {
		const [a, b] = [card(), card()];
		const storage = memoryStorage({
			[DEVICE_ACCOUNTS_KEY]: [{ user_hash: a.user_hash, vaultId: 'va' }, { user_hash: b.user_hash, vaultId: 'vb' }],
			[record.owner('va')]: a.user_hash,
			[record.owner('vb')]: b.user_hash,
		});
		expect(await forgetDeviceAccount({ vaultId: 'vb', userHash: a.user_hash }, storage)).toBe(false);
		expect(storage.m.get(record.owner('vb'))).toBe(b.user_hash);
		expect(await forgetDeviceAccount({ vaultId: 'va', userHash: a.user_hash }, storage)).toBe(true);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([{ user_hash: b.user_hash, vaultId: 'vb' }]);
		expect(storage.m.has(record.owner('va'))).toBe(false);
		expect(await forgetDeviceAccount({ vaultId: 'vb' }, storage)).toBe(true);
		expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual([]);
		expect(storage.m.has(record.owner('vb'))).toBe(false);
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
			expect(storage.writes).toEqual([]);
			expect(storage.m.get(DEVICE_ACCOUNTS_KEY)).toEqual(garbled);
		}
		const valid = { user_hash: 'h', vaultId: 'v', name: 'Anna' };
		expect(await readDeviceAccounts(memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [null, valid, { user_hash: 'h' }, { user_hash: 1, vaultId: 'v' }, [valid]] }))).toEqual([valid]);
	});

	it('reads the list as BuckitUp\'s app shows it, without failed restores', async () => {
		const account = { user_hash: 'h', vaultId: 'v' };
		const visible = async (marks: Record<string, unknown>) =>
			(await readDeviceAccounts(memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [account], ...marks }), { visible: true })).length === 1;
		expect(await visible({})).toBe(true);
		expect(await visible({ [record.leftover('v')]: { userHash: 'h' } })).toBe(false);
		expect(await visible({ [record.leftover('v')]: { userHash: 'other' } })).toBe(true);
		expect(await visible({ [record.pending('v')]: { userHash: 'h', failed: true } })).toBe(false);
		expect(await visible({ [record.pending('v')]: { userHash: 'h' } })).toBe(true);
		// A leftover mark decides, as in the app, even beside a pending one.
		expect(await visible({ [record.leftover('v')]: { userHash: 'other' }, [record.pending('v')]: { userHash: 'h', failed: true } })).toBe(true);
		// A mark that cannot be read counts as none.
		const marksFail = memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [account] });
		const get = marksFail.get;
		marksFail.get = (key) => (key === DEVICE_ACCOUNTS_KEY ? get(key) : Promise.reject(new Error('idb')));
		expect(await readDeviceAccounts(marksFail, { visible: true })).toEqual([account]);
		// Without `visible`, every entry.
		expect(await readDeviceAccounts(memoryStorage({ [DEVICE_ACCOUNTS_KEY]: [account], [record.leftover('v')]: { userHash: 'h' } }))).toEqual([account]);
	});

	it('loses no account when several are added at once, under the Web Lock named after the list', async () => {
		const names = serialLocks();
		const storage = memoryStorage();
		const cards = [card(), card(), card()];
		await Promise.all(cards.map((c, i) => rememberDeviceAccount({ card: c, vaultId: `v${i}`, vaultLock: 'prf' }, storage)));
		expect((await readDeviceAccounts(storage)).map((a) => a.user_hash).sort()).toEqual(cards.map((c) => c.user_hash).sort());
		await renameDeviceAccount(cards[0].user_hash, 'Anna', storage);
		await forgetDeviceAccount({ vaultId: 'v1' }, storage);
		expect(names).toEqual(Array(5).fill(DEVICE_ACCOUNTS_KEY));
	});
});
