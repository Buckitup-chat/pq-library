import { isUserHash } from './handshake.js';
import { verifyUserCard } from './verifyCard.js';
import { wireBool } from './rows.js';
import type { Transport } from './transport.js';
import type { UserCardRow } from './types.js';

export type FoundCard = { kind: 'found'; card: UserCardRow; name: string; deleted: boolean };

export type CardRead =
	| FoundCard
	| { kind: 'absent' }
	| { kind: 'invalid'; reason: string }
	| { kind: 'unavailable'; error: unknown };

const judge = (row: UserCardRow, userHash: string): CardRead => {
	const verdict = verifyUserCard(row);
	if (verdict.status !== 'verified') return { kind: 'invalid', reason: verdict.reason };
	if (verdict.card.userHash !== userHash) return { kind: 'invalid', reason: 'hash_mismatch' };
	return { kind: 'found', card: row, name: verdict.card.name, deleted: wireBool(row.deleted_flag) };
};

/** The card of `userHash`, verified: its signature, and that it is the card of that hash. */
export async function readVerifiedCard(transport: Pick<Transport, 'readShapeOnce'>, userHash: string): Promise<CardRead> {
	if (!isUserHash(userHash)) return { kind: 'invalid', reason: 'malformed_user_hash' };
	let res;
	try {
		res = await transport.readShapeOnce<UserCardRow>('user_cards', `user_hash = '${userHash}'`);
	} catch (error) {
		return { kind: 'unavailable', error };
	}
	if (res.kind !== 'rows') return { kind: 'unavailable', error: res };
	const row = res.rows.find((r) => r.user_hash === userHash);
	return row ? judge(row, userHash) : { kind: 'absent' };
}

/** Verified cards, cached once found; absent and failed reads are retried on the next call. */
export interface CardCache {
	read(userHash: string): Promise<CardRead>;
	/** A card already read, without a request. */
	peek(userHash: string): FoundCard | null;
	/** Put a card this client wrote itself (it verifies it first). */
	remember(row: UserCardRow): void;
}

export function createCardCache(transport: Pick<Transport, 'readShapeOnce'>): CardCache {
	const found = new Map<string, FoundCard>();
	const pending = new Map<string, Promise<CardRead>>();
	return {
		read(userHash) {
			const hit = found.get(userHash);
			if (hit) return Promise.resolve(hit);
			let inFlight = pending.get(userHash);
			if (!inFlight) {
				inFlight = readVerifiedCard(transport, userHash).then((r) => {
					pending.delete(userHash);
					if (r.kind === 'found') found.set(userHash, r);
					return r;
				});
				pending.set(userHash, inFlight);
			}
			return inFlight;
		},
		peek: (userHash) => found.get(userHash) ?? null,
		remember(row) {
			const r = judge(row, row.user_hash);
			if (r.kind === 'found') found.set(row.user_hash, r);
		},
	};
}
