import sodium from 'libsodium-wrappers';
import { generateIdentityKeys, openIdentity } from '@buckitup/pq-client/identity';
import {
	createPrfVault, openPrfVault, openVaultIdentity, prfLockOf, readAccountSeed, writeAccountKeys, writeIdentityKeys,
} from '@buckitup/pq-client/vault';
import { accountSeedToPhrase, seededAccount } from '@buckitup/pq-client/accountSeed';
import { buildDialogKeyRow, buildMessageRow, dialogHash, openMessageRow } from '@buckitup/pq-client/dialogs';
import { deriveStorageKey, openJson, sealJson } from '@buckitup/pq-client/storage';
import { verifyRow } from '@buckitup/pq-client/rows';

type Check = [string, boolean | string];

const run = async (): Promise<Check[]> => {
	const checks: Check[] = [];
	try {
		const ann = openIdentity(generateIdentityKeys());
		const bob = openIdentity(generateIdentityKeys());
		const keyRow = ann.signRow('dialog_keys', await buildDialogKeyRow({
			senderHash: ann.userHash, peerHash: bob.userHash, senderMsgKey: ann.senderMsgKey(bob.userHash), peerCryptPkey: bob.cryptPkey, ownerTimestamp: 2,
		}));
		const message = ann.signRow('dialog_messages', await buildMessageRow(ann.senderMsgKey(bob.userHash), {
			senderHash: ann.userHash, dialogHash: dialogHash(ann.userHash, bob.userHash), parts: [{ kind: 'text', text: 'hi' }], refs: {}, ownerTimestamp: 3,
		}));
		const opened = await openMessageRow(message, { senderSignPkey: ann.signPkey, senderMsgKey: await bob.unwrapPeerKey(keyRow) });
		checks.push(['dialogs', opened.status === 'ok' && verifyRow('dialog_keys', keyRow, ann.signPkey).status === 'ok']);

		const key = await deriveStorageKey(ann.exportKeys().cryptSkey);
		checks.push(['storage', (await openJson<{ a: number }>(key, await sealJson(key, { a: 1 }))).a === 1]);

		await sodium.ready;
		(globalThis as { sodium?: unknown }).sodium = sodium;
		const keys = generateIdentityKeys();
		const { vault } = await createPrfVault({ name: 'Consumer', credentials: navigator.credentials, rpId: location.hostname });
		await writeIdentityKeys(vault, keys);
		vault.lock();
		const lock = await prfLockOf(vault.id);
		if (!lock) throw new Error('no lock record');
		const reopened = await openPrfVault(vault.id, lock, { credentials: navigator.credentials });
		checks.push(['vault', (await openVaultIdentity(reopened)).userHash === openIdentity(keys).userHash]);

		const account = seededAccount(Uint8Array.from({ length: 32 }, (_, i) => i));
		const { vault: seededVault } = await createPrfVault({ name: 'Seeded', credentials: navigator.credentials, rpId: location.hostname });
		await writeAccountKeys(seededVault, account);
		seededVault.lock();
		const seededLock = await prfLockOf(seededVault.id);
		if (!seededLock) throw new Error('no lock record for the seeded vault');
		const seededReopened = await openPrfVault(seededVault.id, seededLock, { credentials: navigator.credentials });
		const seed = await readAccountSeed(seededReopened, { userHash: account.userHash });
		const identity = await openVaultIdentity(seededReopened, { userHash: account.userHash });
		checks.push(['seeded vault', seed !== null && accountSeedToPhrase(seed) === accountSeedToPhrase(account.accountSeed)
			&& identity.userHash === account.userHash]);
	} catch (e) {
		checks.push(['error', String((e as Error)?.stack ?? e)]);
	}
	return checks;
};

(window as unknown as { __checks: Promise<Check[]> }).__checks = run();
