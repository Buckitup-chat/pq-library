import 'fake-indexeddb/auto';
import { describe, it, expect, beforeAll } from 'vitest';
// @ts-expect-error
import sodium from 'libsodium-wrappers';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { bytesToHex } from '@noble/hashes/utils';
import { generateAccount, seededAccount } from '@buckitup/pq-client/accountSeed';
import {
	createPrfVault,
	openPrfVault,
	dropPrfVault,
	prfLockOf,
	vaultStorage,
	writeIdentityKeys,
	writeAccountKeys,
	readIdentityKeys,
	readAccountSeed,
	openVaultIdentity,
	PrfUnsupportedError,
	PasskeyMismatchError,
	VaultLockedError,
	VaultMissingError,
} from '@buckitup/pq-client/vault';
import {
	generateIdentityKeys,
	createIdentitySession,
	userHashOf,
	IdentityKeysError,
} from '@buckitup/pq-client/identity';
import { prfAuthenticator } from './helpers/prfAuthenticator';

const RP_ID = 'partner.example';

beforeAll(async () => {
	await sodium.ready;
	(globalThis as unknown as { sodium: unknown }).sodium = sodium;
});

const message = new TextEncoder().encode('proof');

const newIdentityVault = async (name: string) => {
	const auth = prfAuthenticator('at-create');
	const keys = generateIdentityKeys();
	const { vault, lock } = await createPrfVault({ name, credentials: auth.credentials, rpId: RP_ID });
	await writeIdentityKeys(vault, keys);
	return { auth, keys, vault, lock, userHash: userHashOf(keys.signPkey) };
};

describe('PRF vault', () => {
	it('keeps an identity at rest as ciphertext and opens it again with its passkey only', async () => {
		const { auth, keys, vault, lock, userHash } = await newIdentityVault('Owner');
		expect(lock).toMatchObject({ v: 1, rpId: RP_ID });
		expect(await prfLockOf(vault.id)).toEqual(lock);
		const stored = await (await vaultStorage()).get(`local-vault-${vault.id}`);
		expect(JSON.stringify(stored)).not.toContain(Buffer.from(keys.signSkey.slice(0, 24)).toString('base64'));

		vault.lock();
		expect(vault.locked).toBe(true);
		await expect(vault.get('sign_skey')).rejects.toBeInstanceOf(VaultLockedError);

		const reopened = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		const identity = await openVaultIdentity(reopened, { userHash });
		expect(identity.userHash).toBe(userHash);
		expect(identity.cryptPkey).toEqual(keys.cryptPkey);
		expect(ml_dsa87.verify(identity.sign(message), message, keys.signPkey)).toBe(true);
		expect(auth.calls).toEqual(['create', 'get']);
	});

	it('stores keys in the format the app vault reads: bytes for ML-DSA/ML-KEM, hex for the contact key', async () => {
		const { keys, vault } = await newIdentityVault('Owner');
		expect(await vault.get('contact_skey')).toBe(Buffer.from(keys.contactSkey).toString('hex'));
		expect(new Uint8Array(Object.values((await vault.get('sign_skey')) as Record<string, number>))).toEqual(keys.signSkey);
		const restored = await readIdentityKeys(vault);
		expect(restored.signPkey).toEqual(keys.signPkey);
		keys.signSkey.fill(0);
		expect((await readIdentityKeys(vault)).signPkey).toEqual(restored.signPkey);
	});

	it('holds VO and V open at once, and locking one leaves the other usable', async () => {
		const owner = await newIdentityVault('Owner');
		const venue = await newIdentityVault('Venue');
		const session = createIdentitySession();
		const vo = session.add(await openVaultIdentity(owner.vault, { userHash: owner.userHash }));
		const v = session.add(await openVaultIdentity(venue.vault, { userHash: venue.userHash }));

		const [voSig, vSig] = await Promise.all([vo.sign(message), v.sign(message)]);
		expect(ml_dsa87.verify(voSig, message, owner.keys.signPkey)).toBe(true);
		expect(ml_dsa87.verify(vSig, message, venue.keys.signPkey)).toBe(true);

		owner.vault.lock();
		await expect(owner.vault.get('sign_skey')).rejects.toBeInstanceOf(VaultLockedError);
		expect(await venue.vault.get('contact_skey')).toBe(Buffer.from(venue.keys.contactSkey).toString('hex'));

		session.closeAll();
		expect(() => vo.sign(message)).toThrow(/closed/);
		expect(() => v.sign(message)).toThrow(/closed/);
	});

	it('refuses an identity whose keys do not belong to the expected user', async () => {
		const owner = await newIdentityVault('Owner');
		const other = userHashOf(generateIdentityKeys().signPkey);
		await expect(openVaultIdentity(owner.vault, { userHash: other })).rejects.toMatchObject({ name: 'IdentityKeysError', reason: 'user_hash' });
		await owner.vault.clear();
		await expect(readIdentityKeys(owner.vault)).rejects.toBeInstanceOf(IdentityKeysError);
	});

	it('keeps a new account with its seed and checks the seed against every stored key on read', async () => {
		const auth = prfAuthenticator('at-create');
		const account = generateAccount();
		const { vault, lock } = await createPrfVault({ name: 'Seeded', credentials: auth.credentials, rpId: RP_ID });
		await writeAccountKeys(vault, account);
		expect(await vault.get('account_seed')).toBe(bytesToHex(account.accountSeed));
		expect(await vault.get('evm_skey')).toBe(bytesToHex(account.evmSkey));
		expect(await vault.get('meta_seed')).toBe(bytesToHex(account.metaSeed));
		vault.lock();

		const reopened = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		expect(await readAccountSeed(reopened, { userHash: account.userHash })).toEqual(account.accountSeed);
		expect((await openVaultIdentity(reopened)).userHash).toBe(account.userHash);

		const other = generateAccount();
		for (const [entry, value] of [
			['account_seed', bytesToHex(other.accountSeed)],
			['account_seed', 'not a seed'],
			['evm_skey', bytesToHex(other.evmSkey)],
			['meta_seed', bytesToHex(other.metaSeed)],
			['meta_seed', 'zz'],
		] as const) {
			const saved = await reopened.get(entry);
			await reopened.set(entry, value);
			await expect(readIdentityKeys(reopened)).rejects.toMatchObject({ name: 'IdentityKeysError', reason: 'account_seed' });
			await expect(readAccountSeed(reopened)).rejects.toMatchObject({ reason: 'account_seed' });
			await reopened.set(entry, saved);
		}
		expect((await readIdentityKeys(reopened)).signPkey).toEqual(account.signPkey);
	});

	it('refuses a seeded vault missing a key the seed derives, and a seed entry that is null or empty', async () => {
		const account = generateAccount();
		const entries = new Map<string, unknown>();
		const memory = { get: async (name: string) => entries.get(name), set: async (name: string, value: unknown) => entries.set(name, value) };
		await writeAccountKeys(memory, account);
		expect((await readIdentityKeys(memory)).signPkey).toEqual(account.signPkey);
		const whole = new Map(entries);
		const cases: Array<(m: Map<string, unknown>) => void> = [
			(m) => m.delete('evm_skey'),
			(m) => m.delete('meta_seed'),
			(m) => m.set('evm_skey', ''),
			(m) => m.set('meta_seed', null),
			(m) => m.set('account_seed', null),
			(m) => m.set('account_seed', ''),
		];
		for (const change of cases) {
			entries.clear();
			for (const [k, v] of whole) entries.set(k, v);
			change(entries);
			await expect(readIdentityKeys(memory)).rejects.toMatchObject({ name: 'IdentityKeysError', reason: 'account_seed' });
			await expect(readAccountSeed(memory)).rejects.toMatchObject({ reason: 'account_seed' });
		}
	});

	it('installs one of two accounts written at once through two handles of one PRF vault', async () => {
		const auth = prfAuthenticator('at-create');
		const first = seededAccount(Uint8Array.from({ length: 32 }, (_, i) => i));
		const second = seededAccount(Uint8Array.from({ length: 32 }, (_, i) => 32 + i));
		const { vault, lock } = await createPrfVault({ name: 'Raced', credentials: auth.credentials, rpId: RP_ID });
		const other = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		const outcomes = await Promise.allSettled([writeAccountKeys(vault, first), writeAccountKeys(other, second)]);
		const winners = outcomes.flatMap((o, i) => (o.status === 'fulfilled' ? [[first, second][i]] : []));
		expect(winners).toHaveLength(1);
		expect(outcomes.find((o) => o.status === 'rejected')).toMatchObject({ reason: { name: 'VaultOccupiedError' } });
		vault.lock();
		other.lock();
		const reopened = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		expect(await readAccountSeed(reopened, { userHash: winners[0].userHash })).toEqual(winners[0].accountSeed);
	});

	it('reads what IndexedDB holds after a rejected write, in open handles and fresh ones, and a retry completes it', async () => {
		const auth = prfAuthenticator('at-create');
		const account = seededAccount(Uint8Array.from({ length: 32 }, (_, i) => 64 + i));
		const { vault, lock } = await createPrfVault({ name: 'Rejected', credentials: auth.credentials, rpId: RP_ID });
		const other = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		const vaultKey = `local-vault-${vault.id}`;
		const injected = new DOMException('injected put failure', 'UnknownError');
		// Every vault.set stores the whole record; writeAccountKeys sets six entries, sign_skey last.
		let putsUntilFailure = 0;
		const put = IDBObjectStore.prototype.put;
		IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['put']>) {
			if (putsUntilFailure > 0 && args[1] === vaultKey && --putsUntilFailure === 0) throw injected;
			return put.apply(this, args);
		};
		try {
			putsUntilFailure = 6;
			await expect(writeAccountKeys(vault, account)).rejects.toBe(injected);
		} finally {
			IDBObjectStore.prototype.put = put;
		}
		expect(putsUntilFailure).toBe(0);

		const refused = { name: 'IdentityKeysError' };
		for (const handle of [vault, other]) {
			expect(await handle.get('sign_skey')).toBeUndefined();
			await expect(openVaultIdentity(handle, { userHash: account.userHash })).rejects.toMatchObject(refused);
			await expect(readAccountSeed(handle, { userHash: account.userHash })).rejects.toMatchObject(refused);
		}
		const fresh = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		await expect(openVaultIdentity(fresh, { userHash: account.userHash })).rejects.toMatchObject(refused);
		await expect(readAccountSeed(fresh, { userHash: account.userHash })).rejects.toMatchObject(refused);

		await writeAccountKeys(other, account);
		for (const handle of [vault, other, fresh]) handle.lock();
		const reopened = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
		expect((await openVaultIdentity(reopened, { userHash: account.userHash })).userHash).toBe(account.userHash);
		expect(await readAccountSeed(reopened, { userHash: account.userHash })).toEqual(account.accountSeed);
	});

	describe('reads that start while the last account put is committing', () => {
		type Reads = [Promise<unknown>, Promise<unknown>];
		// Starts both readers on `reader` once the put carrying sign_skey (the sixth vault put of
		// writeAccountKeys) reports success, then aborts that transaction or lets it commit. The
		// abort comes from the same success handler: it never waits for the readers.
		const installRacingReads = async (abort: boolean) => {
			const auth = prfAuthenticator('at-create');
			const account = seededAccount(Uint8Array.from({ length: 32 }, (_, i) => 96 + i));
			const { vault, lock } = await createPrfVault({ name: 'Committing', credentials: auth.credentials, rpId: RP_ID });
			const reader = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
			const vaultKey = `local-vault-${vault.id}`;
			let putsUntilRace = 6;
			let reads: Reads | null = null;
			const put = IDBObjectStore.prototype.put;
			IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['put']>) {
				const request = put.apply(this, args);
				if (args[1] === vaultKey && --putsUntilRace === 0) {
					request.addEventListener('success', () => {
						reads = [
							openVaultIdentity(reader, { userHash: account.userHash }),
							readAccountSeed(reader, { userHash: account.userHash }),
						];
						for (const read of reads) read.catch(() => undefined);
						if (abort) request.transaction!.abort();
					});
				}
				return request;
			};
			let written: PromiseSettledResult<void>;
			try {
				[written] = await Promise.allSettled([writeAccountKeys(vault, account)]);
			} finally {
				IDBObjectStore.prototype.put = put;
			}
			expect(reads).not.toBeNull();
			const [identity, seed] = await Promise.allSettled(reads as unknown as Reads);
			return { auth, account, vault, lock, reader, written, identity, seed };
		};

		it('returns no identity or seed from a write whose transaction aborts, and a retry installs it', async () => {
			const { auth, account, vault, lock, reader, written, identity, seed } = await installRacingReads(true);
			expect(written.status).toBe('rejected');
			expect(identity).toMatchObject({ status: 'rejected', reason: { name: 'IdentityKeysError' } });
			expect(seed).toMatchObject({ status: 'rejected', reason: { name: 'IdentityKeysError' } });

			await writeAccountKeys(reader, account);
			vault.lock();
			reader.lock();
			const reopened = await openPrfVault(vault.id, lock, { credentials: auth.credentials });
			expect((await openVaultIdentity(reopened, { userHash: account.userHash })).userHash).toBe(account.userHash);
			expect(await readAccountSeed(reopened, { userHash: account.userHash })).toEqual(account.accountSeed);
		});

		it('returns the identity and seed once a write it raced has committed', async () => {
			const { account, written, identity, seed } = await installRacingReads(false);
			expect(written.status).toBe('fulfilled');
			expect(identity.status === 'fulfilled' && (identity.value as { userHash: string }).userHash).toBe(account.userHash);
			expect(seed).toEqual({ status: 'fulfilled', value: account.accountSeed });
		});
	});

	it('opens an account created before seeds as it did, without a seed', async () => {
		const { vault, keys } = await newIdentityVault('Seedless');
		expect(await vault.get('account_seed')).toBeUndefined();
		expect(await readAccountSeed(vault)).toBeNull();
		expect((await readIdentityKeys(vault)).signPkey).toEqual(keys.signPkey);
	});

	it('reports a missing PRF, a passkey that does not open the vault and a missing vault as distinct errors', async () => {
		await expect(createPrfVault({ name: 'x', credentials: prfAuthenticator('none').credentials, rpId: RP_ID }))
			.rejects.toBeInstanceOf(PrfUnsupportedError);
		await expect(createPrfVault({ name: 'x', credentials: prfAuthenticator('browser-none').credentials, rpId: RP_ID }))
			.rejects.toMatchObject({ name: 'PrfUnsupportedError', reason: 'browser' });

		const owner = await newIdentityVault('Owner');
		const venue = await newIdentityVault('Venue');
		owner.vault.lock();
		await expect(openPrfVault(owner.vault.id, owner.lock, { credentials: venue.auth.credentials }))
			.rejects.toMatchObject({ name: 'NotAllowedError' });
		const answeredByAnother = { ...owner.lock, credentialId: venue.lock.credentialId };
		await expect(openPrfVault(owner.vault.id, answeredByAnother, { credentials: venue.auth.credentials }))
			.rejects.toBeInstanceOf(PasskeyMismatchError);
		const reopened = await openPrfVault(owner.vault.id, owner.lock, { credentials: owner.auth.credentials });
		expect((await openVaultIdentity(reopened)).userHash).toBe(owner.userHash);

		await dropPrfVault(owner.vault.id);
		await expect(openPrfVault(owner.vault.id, owner.lock, { credentials: owner.auth.credentials }))
			.rejects.toBeInstanceOf(VaultMissingError);
		expect(await prfLockOf(owner.vault.id)).toBeNull();
	});
});
