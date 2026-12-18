// The account keys a device vault holds, through VaultEntries the tests
// control: a second read that differs from the first, a write that fails at a
// chosen step, and vaults that already hold an account. Every read goes
// through the SDK's own vault read path.
import { describe, expect, it } from 'vitest';
import { bytesToHex } from '@noble/hashes/utils';
import {
	accountFromSeed, accountSeedUserHash, seededAccount, wipeSeededAccount, type SeededAccount,
} from '@buckitup/pq-client/accountSeed';
import type { DerivedAccount } from '@buckitup/pq-client/derivedIdentity';
import {
	openVaultIdentity, readAccountSeed, readIdentityKeys, writeAccountKeys, writeIdentityKeys, type VaultEntries,
} from '@buckitup/pq-client/vault';

const seedOf = (first: number) => Uint8Array.from({ length: 32 }, (_, i) => first + i);
const accountA: SeededAccount = seededAccount(seedOf(0));
const accountB: SeededAccount = seededAccount(seedOf(32));
// Keys of an account created before seeds: stored without any seed.
const seedless: DerivedAccount = accountFromSeed(seedOf(64));

const ACCOUNT_ENTRIES = ['sign_skey', 'crypt_skey', 'contact_skey', 'evm_skey', 'meta_seed', 'account_seed'];

const memoryVault = (entries = new Map<string, unknown>()) => ({
	entries,
	vault: {
		get: async (name: string) => entries.get(name),
		set: async (name: string, value: unknown) => { entries.set(name, value); },
	} satisfies VaultEntries,
});

/** A vault whose `failAt`-th write (counting from 0) throws before storing anything. */
const failingVault = (entries: Map<string, unknown>, failAt: number): VaultEntries => {
	let writes = 0;
	return {
		get: async (name) => entries.get(name),
		set: async (name, value) => {
			if (writes++ === failAt) throw new Error(`injected failure writing ${name}`);
			entries.set(name, value);
		},
	};
};

const snapshot = (entries: Map<string, unknown>) =>
	[...entries].map(([k, v]) => [k, v instanceof Uint8Array ? bytesToHex(v) : v]).sort();

describe('readAccountSeed', () => {
	it('returns the seed it checked, whatever a later read of the entry would give', async () => {
		const { entries } = memoryVault();
		await writeAccountKeys(memoryVault(entries).vault, accountA);
		for (const later of [bytesToHex(accountB.accountSeed), 'zz', undefined]) {
			let seedReads = 0;
			const shifting: VaultEntries = {
				get: async (name) => (name === 'account_seed' && seedReads++ > 0 ? later : entries.get(name)),
				set: async () => { throw new Error('read only'); },
			};
			const seed = await readAccountSeed(shifting, { userHash: accountA.userHash });
			expect(seed).toEqual(accountA.accountSeed);
			expect(accountSeedUserHash(seed!)).toBe(accountA.userHash);
		}
	});
});

describe('writeAccountKeys', () => {
	it('writes, then reads back, a seeded and a seedless account', async () => {
		const seeded = memoryVault();
		await writeAccountKeys(seeded.vault, accountA);
		expect(await readAccountSeed(seeded.vault, { userHash: accountA.userHash })).toEqual(accountA.accountSeed);
		expect((await openVaultIdentity(seeded.vault)).userHash).toBe(accountA.userHash);

		const plain = memoryVault();
		await writeAccountKeys(plain.vault, seedless);
		expect(plain.entries.has('account_seed')).toBe(false);
		expect(await readAccountSeed(plain.vault, { userHash: seedless.userHash })).toBeNull();
		expect(plain.entries.get('evm_skey')).toBe(bytesToHex(seedless.evmSkey));
		expect(plain.entries.get('meta_seed')).toBe(bytesToHex(seedless.metaSeed));
	});

	it('refuses an inconsistent account before writing anything', async () => {
		const cases: DerivedAccount[] = [
			{ ...accountA, accountSeed: accountB.accountSeed } as SeededAccount,
			{ ...accountA, evmSkey: accountB.evmSkey } as SeededAccount,
			{ ...accountA, metaSeed: accountB.metaSeed } as SeededAccount,
			{ ...accountA, accountSeed: accountA.accountSeed.subarray(0, 31) } as SeededAccount,
			{ ...seedless, signPkey: accountB.signPkey },
			{ ...seedless, userHash: accountB.userHash },
			{ ...seedless, evmSkey: new Uint8Array(32) },
			{ ...seedless, metaSeed: new Uint8Array(31) },
		];
		for (const account of cases) {
			const { entries, vault } = memoryVault();
			await expect(writeAccountKeys(vault, account)).rejects.toThrow();
			expect(entries.size).toBe(0);
		}
	});

	it('never leaves a failed write readable as a seedless account, and a retry completes it', async () => {
		const { entries: probe, vault: counting } = memoryVault();
		await writeAccountKeys(counting, accountA);
		const writeCount = probe.size;
		expect(writeCount).toBe(ACCOUNT_ENTRIES.length);

		for (let failAt = 0; failAt < writeCount; failAt++) {
			const entries = new Map<string, unknown>();
			await expect(writeAccountKeys(failingVault(entries, failAt), accountA)).rejects.toThrow(/injected failure/);
			const { vault } = memoryVault(entries);
			await expect(readIdentityKeys(vault)).rejects.toMatchObject({ name: 'IdentityKeysError' });
			await expect(readAccountSeed(vault)).rejects.toMatchObject({ name: 'IdentityKeysError' });
			await expect(openVaultIdentity(vault)).rejects.toMatchObject({ name: 'IdentityKeysError' });

			await writeAccountKeys(vault, accountA);
			expect(await readAccountSeed(vault, { userHash: accountA.userHash })).toEqual(accountA.accountSeed);
			expect((await openVaultIdentity(vault, { userHash: accountA.userHash })).userHash).toBe(accountA.userHash);
		}
	});

	it('installs exactly one of two accounts written to one vault at once through two handles', async () => {
		const entries = new Map<string, unknown>();
		// Two handles of one vault, as two openPrfVault calls give: the same id, the same entries.
		// Each handle holds its first read until both writers have reached it or the test lets it go.
		let arrived = 0;
		let release!: () => void;
		const gate = new Promise<void>((resolve) => { release = resolve; });
		const handle = (): VaultEntries & { id: string } => {
			let first = true;
			return {
				id: 'shared-vault',
				get: async (name) => {
					if (first) {
						first = false;
						if (++arrived === 2) release();
						await gate;
					}
					return entries.get(name);
				},
				set: async (name, value) => { entries.set(name, value); },
			};
		};
		const writes = [writeAccountKeys(handle(), accountA), writeAccountKeys(handle(), accountB)];
		release();
		const outcomes = await Promise.allSettled(writes);
		const installed = outcomes.flatMap((o, i) => (o.status === 'fulfilled' ? [[accountA, accountB][i]] : []));
		const refused = outcomes.flatMap((o) => (o.status === 'rejected' ? [o.reason] : []));
		expect(installed).toHaveLength(1);
		expect(refused).toHaveLength(1);
		expect(refused[0]).toMatchObject({ name: 'VaultOccupiedError' });
		const { vault } = memoryVault(entries);
		const winner = installed[0];
		expect((await openVaultIdentity(vault, { userHash: winner.userHash })).userHash).toBe(winner.userHash);
		expect(await readAccountSeed(vault, { userHash: winner.userHash })).toEqual(winner.accountSeed);
	});

	it('stores the account as it was when called, even if the caller wipes it while the write waits', async () => {
		const entries = new Map<string, unknown>();
		let resume!: () => void;
		const paused = new Promise<void>((resolve) => { resume = resolve; });
		let first = true;
		const vault: VaultEntries = {
			get: async (name) => {
				if (first) {
					first = false;
					await paused;
				}
				return entries.get(name);
			},
			set: async (name, value) => { entries.set(name, value); },
		};
		const callers = seededAccount(seedOf(0));
		const written = writeAccountKeys(vault, callers);
		wipeSeededAccount(callers);
		resume();
		await written;

		expect(await readAccountSeed(memoryVault(entries).vault, { userHash: accountA.userHash })).toEqual(accountA.accountSeed);
		// what storage kept is its own copy: neither the caller's wipe nor the writer's reached it
		expect(entries.get('sign_skey')).toEqual(accountA.signSkey);
		expect(entries.get('crypt_skey')).toEqual(accountA.cryptSkey);
	});

	it('never leaves a failed seedless write openable, completes it on retry, and still opens legacy vaults', async () => {
		const { entries: probe, vault: counting } = memoryVault();
		await writeAccountKeys(counting, seedless);
		const writeCount = probe.size;
		expect(writeCount).toBe(ACCOUNT_ENTRIES.length - 1);

		for (let failAt = 0; failAt < writeCount; failAt++) {
			const entries = new Map<string, unknown>();
			await expect(writeAccountKeys(failingVault(entries, failAt), seedless)).rejects.toThrow(/injected failure/);
			const { vault } = memoryVault(entries);
			await expect(readIdentityKeys(vault)).rejects.toMatchObject({ name: 'IdentityKeysError' });
			await expect(openVaultIdentity(vault)).rejects.toMatchObject({ name: 'IdentityKeysError' });

			await writeAccountKeys(vault, seedless);
			expect(await readAccountSeed(vault, { userHash: seedless.userHash })).toBeNull();
			expect((await openVaultIdentity(vault, { userHash: seedless.userHash })).userHash).toBe(seedless.userHash);
		}

		// a vault written before writeAccountKeys existed: identity keys only, or with the EVM key and no meta seed
		const legacy = memoryVault();
		await writeIdentityKeys(legacy.vault, seedless);
		expect((await readIdentityKeys(legacy.vault, { userHash: seedless.userHash })).signPkey).toEqual(seedless.signPkey);
		legacy.entries.set('evm_skey', bytesToHex(seedless.evmSkey));
		expect(await readAccountSeed(legacy.vault, { userHash: seedless.userHash })).toBeNull();
	});

	it('refuses to add a seed in place to a seedless vault holding the very same keys', async () => {
		const { accountSeed: _seed, ...sameKeysWithoutSeed } = accountA;
		const { entries, vault } = memoryVault();
		await writeAccountKeys(vault, sameKeysWithoutSeed);
		const before = snapshot(entries);
		await expect(writeAccountKeys(vault, accountA)).rejects.toMatchObject({ name: 'VaultOccupiedError' });
		expect(snapshot(entries)).toEqual(before);
		expect(entries.has('account_seed')).toBe(false);
		expect(await readAccountSeed(vault, { userHash: accountA.userHash })).toBeNull();
	});

	it('writes the same account again, but refuses to replace another account before changing anything', async () => {
		const seededVault = memoryVault();
		await writeAccountKeys(seededVault.vault, accountA);
		await writeAccountKeys(seededVault.vault, accountA);
		expect(await readAccountSeed(seededVault.vault, { userHash: accountA.userHash })).toEqual(accountA.accountSeed);

		const { accountSeed: _dropped, ...accountAWithoutSeed } = accountA;
		const seedlessVault = memoryVault();
		await writeIdentityKeys(seedlessVault.vault, seedless);

		for (const [target, replacement] of [
			[seededVault, accountB], // another seeded account
			[seededVault, seedless], // seeded to seedless
			[seededVault, accountAWithoutSeed], // the same keys without their seed
			[seedlessVault, accountA], // seedless to seeded
		] as const) {
			const before = snapshot(target.entries);
			await expect(writeAccountKeys(target.vault, replacement)).rejects.toMatchObject({ name: 'VaultOccupiedError' });
			expect(snapshot(target.entries)).toEqual(before);
		}
		expect(await readAccountSeed(seededVault.vault, { userHash: accountA.userHash })).toEqual(accountA.accountSeed);
		expect(await readAccountSeed(seedlessVault.vault, { userHash: seedless.userHash })).toBeNull();
	});
});
