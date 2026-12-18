import { describe, expect, it } from 'vitest';
import { matchPublishedCard, publishedIdentityOf } from '@buckitup/pq-client/accountBackup';
import { accountSeedToHex, generateAccount, wipeSeededAccount } from '@buckitup/pq-client/accountSeed';
import { signedUserCard } from '@buckitup/pq-client/derivedIdentity';

const cardOf = (account: ReturnType<typeof generateAccount>, name = 'Work') => signedUserCard({ ...account, cardName: name }, 1_700_000_000, name);

describe('an account\'s published card, for keys derived on a device', () => {
	it('matches the verified live card carrying exactly the account\'s keys, with its identity and the keys with the seed', () => {
		const account = generateAccount();
		try {
			const match = matchPublishedCard(account, { row: cardOf(account), verified: true });
			expect(match).toMatchObject({ ok: true, identity: { user_hash: cardOf(account).user_hash, name: 'Work' } });
			expect(match.ok && match.keys.account_seed).toBe(accountSeedToHex(account.accountSeed));
		} finally {
			wipeSeededAccount(account);
		}
	});

	it('refuses a deletion as deleted; an unverified card, another account\'s, or one without certificates as a mismatch', () => {
		const account = generateAccount();
		const other = generateAccount();
		try {
			const row = cardOf(account);
			expect(matchPublishedCard(account, { row: { ...row, deleted_flag: true }, verified: true })).toEqual({ ok: false, reason: 'deleted' });
			expect(matchPublishedCard(account, { row, verified: false })).toEqual({ ok: false, reason: 'mismatch' });
			expect(matchPublishedCard(account, { row: cardOf(other), verified: true })).toEqual({ ok: false, reason: 'mismatch' });
			expect(matchPublishedCard(account, { row: { ...row, contact_cert: '' }, verified: true })).toEqual({ ok: false, reason: 'mismatch' });
			expect(publishedIdentityOf(account, { ...row, crypt_pkey: cardOf(other).crypt_pkey })).toBeNull();
		} finally {
			wipeSeededAccount(account);
			wipeSeededAccount(other);
		}
	});
});
