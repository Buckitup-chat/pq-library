import { describe, it, expect } from 'vitest';
import { generateIdentityKeys, openIdentity, type IdentityHandle } from '@buckitup/pq-client/identity';
import { createUserStorage } from '@buckitup/pq-client/storage';
import { createOrigin, setOriginSetting, type OriginContext } from '@buckitup/pq-client/origins';
import { canonicalPayload, rowMutation, rowSignableFields, toBase64, toBase64Unpadded, verifyRow } from '@buckitup/pq-client/rows';
import { decodeContent, encodeContent, photoToWire, previewText, quoteSnapshot, type ContentPart } from '@buckitup/pq-client/content';
import type { UserCardRow } from '@buckitup/pq-client/types';
import { sendMessage } from '@buckitup/pq-client/dialogSend';
import { createCardCache, type CardCache, type CardRead } from '@buckitup/pq-client/cardCache';
import type { Transport, WriteRejection } from '@buckitup/pq-client/transport';
import {
	REVIEW_LIST_KEY_SLOT,
	ReviewContentError,
	buildContactsReview,
	buildReviewContent,
	buildReviewEdit,
	deleteReview,
	editReview,
	INVITE_REFUSALS,
	groupReviewsByPlace,
	inviteRefusalOf,
	latestReviewListKey,
	loadReviewListKey,
	newReviewListKey,
	openContactReviews,
	openReviewKey,
	parseReviewContent,
	sealReviewContent,
	publishContactsReview,
	readContactReviews,
	readReviewListKey,
	reviewListKeyContent,
	rotateReviewListKey,
	sendReviewListKey,
	writeContactsReview,
	type OpenedReview,
	type ReviewContext,
	type ReviewPhoto,
	type ContactReviewListRow,
	type ContactReviewRow,
} from '@buckitup/pq-client/reviews';
import { createFakePqServer, isIngestOf, type FakePqServer } from './helpers/fakePqServer';
import { framed } from './helpers/signedFixtures';
import fs from 'node:fs';
import path from 'node:path';
import { findChatRepo } from '../scripts/gen-pq-schema.mjs';

const PLACE = { googlePlaceId: 'ChIJ_example', appPlaceId: 'p_1', name: 'Cafe', address: 'Main St 1' };

const userOn = async (server: FakePqServer, name: string): Promise<IdentityHandle> => {
	const identity = openIdentity(generateIdentityKeys());
	expect((await server.transport.ingest([rowMutation('user_cards', identity.userCard({ name, ownerTimestamp: 1 }))], identity.sign)).kind).toBe('written');
	return identity;
};

const cardOf = (identity: IdentityHandle) => identity.userCard({ name: 'x', ownerTimestamp: 1 }) as unknown as UserCardRow;

/** A server with an origin, its author and two contacts; the clock ticks a second per call. */
const setup = async () => {
	const server = createFakePqServer();
	const owner = await userOn(server, 'Owner');
	const originCtx: OriginContext = { transport: server.transport, owner, storage: createUserStorage({ transport: server.transport, owner }) };
	const created = await createOrigin(originCtx, { name: 'Cafe' });
	if (created.kind !== 'created') throw new Error(`origin: ${JSON.stringify(created)}`);
	const author = await userOn(server, 'Author');
	const bob = await userOn(server, 'Bob');
	const carol = await userOn(server, 'Carol');
	let clock = 1_800_000_000;
	const ctxOf = (identity: IdentityHandle): ReviewContext => ({
		transport: server.transport,
		identity,
		storage: createUserStorage({ transport: server.transport, owner: identity }),
		now: () => ++clock,
	});
	return { server, originHash: created.originHash, originCtx, author, bob, carol, ctx: ctxOf(author), ctxOf };
};

const written = async (ctx: ReviewContext, input: Parameters<typeof writeContactsReview>[1], opts?: Parameters<typeof writeContactsReview>[2]) => {
	const result = await writeContactsReview(ctx, input, opts);
	if (result.kind !== 'published') throw new Error(`write: ${JSON.stringify(result)}`);
	return result;
};

const contactReads = async (ctx: ReviewContext, authorHash: string, listKey: Uint8Array, card?: UserCardRow) => {
	const read = await readContactReviews(ctx, authorHash, listKey, { card });
	if (read.kind !== 'read') throw new Error(`read: ${JSON.stringify(read)}`);
	return read;
};

describe('review content', () => {
	it('round-trips rating, text and place; a rating-only review carries 20..200 random bytes of padding', () => {
		expect(parseReviewContent(buildReviewContent({ rating: 4, text: 'Good coffee', place: PLACE }))).toEqual({ rating: 4, text: 'Good coffee', place: PLACE, photos: [] });
		expect(JSON.parse(buildReviewContent({ rating: 5, text: 'ok' }))).toEqual([5, '', 'ok']);
		for (let i = 0; i < 20; i++) {
			const [rating, padding, text] = JSON.parse(buildReviewContent({ rating: 3, text: '' }));
			expect([rating, text]).toEqual([3, '']);
			// base64url without padding of 20..200 bytes: 27..267 characters
			expect(padding).toMatch(/^[A-Za-z0-9_-]{27,267}$/);
		}
	});

	it('ignores elements past the ones it knows, and a fourth element that is not a place', () => {
		const place = ['', 'p_1', 'Cafe', 'Main St 1', 'future'];
		expect(parseReviewContent(JSON.stringify([2, '', 'meh', { place, other: 1 }, 'x', { y: 2 }]))).toEqual({
			rating: 2,
			text: 'meh',
			place: { googlePlaceId: '', appPlaceId: 'p_1', name: 'Cafe', address: 'Main St 1' },
			photos: [],
		});
		expect(parseReviewContent(JSON.stringify([2, '', 'meh', { tag: 'x' }])).place).toBeNull();
		expect(parseReviewContent(JSON.stringify([2, '', 'meh', { place: ['only', 'three', 'items'] }])).place).toBeNull();
	});

	it('refuses a rating outside 1..5 or not an integer, and what is not a review', () => {
		for (const rating of [0, 6, 2.5, '3', null]) {
			expect(() => parseReviewContent(JSON.stringify([rating, '', 'x']))).toThrow(ReviewContentError);
			expect(() => buildReviewContent({ rating: rating as number, text: 'x' })).toThrow(TypeError);
		}
		for (const json of ['{', '{"a":1}', '[5, ""]', '[5, "", 7]']) expect(() => parseReviewContent(json)).toThrow(ReviewContentError);
	});
});

const photo = (n: number, extra: Partial<ReviewPhoto> = {}): ReviewPhoto => ({
	kind: 'image',
	widthAspect: 4,
	heightAspect: 3,
	thumbHashB64: 'k0oGLQaSVsN0BVhn2oq2Z5SQUQcZ',
	name: `photo${n}.jpg`,
	size: 48_213 + n,
	mimeType: 'image/jpeg',
	createdAt: 1_800_000_000 + n,
	fileId: 'f_' + String(n % 10).repeat(32),
	encSecretB64: toBase64(new Uint8Array(32).fill(n)),
	...extra,
});

/** The photo's wire tuple with position `at` replaced. */
const imageWith = (p: ReviewPhoto, at: number, value: unknown) => {
	const tuple = [...(photoToWire(p) as { image: unknown[] }).image];
	tuple[at] = value;
	return { image: tuple };
};

describe('review photos', () => {
	it('go after the place as {"image": [...]} elements, in order, and leave the elements before them as they were; none is []', () => {
		const photos = [photo(1), photo(2)];
		const wire = JSON.parse(buildReviewContent({ rating: 4, text: 'Good coffee', place: PLACE, photos }));
		// Rating, padding, text and place keep their positions: a reader from before photos reads them as before.
		expect(wire.slice(0, 4)).toEqual(JSON.parse(buildReviewContent({ rating: 4, text: 'Good coffee', place: PLACE })));
		expect(wire.slice(4).map((element: object) => Object.keys(element))).toEqual([['image'], ['image']]);
		// Each element is the message image part as content decodes it.
		expect(wire.slice(4).flatMap((element: unknown) => decodeContent(JSON.stringify(element)))).toEqual(photos);
		expect(parseReviewContent(JSON.stringify(wire))).toEqual({ rating: 4, text: 'Good coffee', place: PLACE, photos });

		// Without a place the photos start at the fourth element, which a reader from before photos reads as no place.
		const noPlace = buildReviewContent({ rating: 3, text: '', photos });
		expect(JSON.parse(noPlace)[3]).not.toHaveProperty('place');
		expect(parseReviewContent(noPlace)).toMatchObject({ place: null, photos });

		expect(JSON.parse(buildReviewContent({ rating: 5, text: 'ok', photos: [] }))).toEqual([5, '', 'ok']);
		expect(parseReviewContent(JSON.stringify([5, '', 'ok', { place: ['', 'p_1', 'A', 'B'] }])).photos).toEqual([]);
	});

	it('a photo that is not a well-formed image part is refused on write, and skipped on read as it is on the wire', () => {
		const bad: unknown[] = [
			photo(1, { fileId: 'f_short' }),
			photo(1, { fileId: 'F_' + 'a'.repeat(32) }),
			photo(1, { encSecretB64: 'c2VjcmV0' }),
			photo(1, { size: -1 }),
			photo(1, { size: 1.5 }),
			photo(1, { widthAspect: 0 }),
			photo(1, { name: 7 as unknown as string }),
			photo(1, { createdAt: Number.NaN }),
			photo(1, { rest: 'ab' as unknown as unknown[] }),
			photo(1, { rest: 5 as unknown as unknown[] }),
			photo(1, { rest: [BigInt(1)] }),
			{ ...photo(1), kind: 'file' },
			{ kind: 'inline_image', widthAspect: 1, heightAspect: 1, thumbHashB64: '', name: 'a', size: 1, mimeType: 'image/png', createdAt: 1, dataB64: 'AA==' },
			null,
		];
		for (const b of bad) expect(() => buildReviewContent({ rating: 3, text: 'x', photos: [photo(2), b as ReviewPhoto] })).toThrow(/a photo must be/);
		// A null tail is none, as the message encoder takes it; a tail of JSON values is kept.
		expect(parseReviewContent(buildReviewContent({ rating: 3, text: 'x', photos: [photo(2, { rest: null as unknown as unknown[] })] })).photos).toEqual([photo(2)]);
		expect(parseReviewContent(buildReviewContent({ rating: 3, text: 'x', photos: [photo(2, { rest: [1, 'a', [true, null], { k: 2 }] })] })).photos).toEqual([photo(2, { rest: [1, 'a', [true, null], { k: 2 }] })]);

		const good = photo(2);
		const wire = [
			3, '', 'x', { place: ['', 'p_1', 'A', 'B'] },
			imageWith(good, 7, 'f_short'),
			imageWith(good, 8, 'c2VjcmV0'),
			imageWith(good, 4, 'big'),
			// The message decoder would read these as aspect 1 and name "7".
			imageWith(good, 0, 0),
			imageWith(good, 3, 7),
			{ image: ['truncated'] },
			{ ...(photoToWire(good) as object), extra: 1 },
			JSON.parse(encodeContent([{ ...good, kind: 'file' } as unknown as ContentPart])),
			photoToWire(good),
		];
		expect(parseReviewContent(JSON.stringify(wire))).toEqual({ rating: 3, text: 'x', place: { googlePlaceId: '', appPlaceId: 'p_1', name: 'A', address: 'B' }, photos: [good] });
	});
});

describe('review_list_key message part', () => {
	it('is {"review_list_key": [key, base64 unpadded]}, decodes back, and previews as a label, never the key', () => {
		const key = newReviewListKey();
		const parts = reviewListKeyContent(key);
		const json = encodeContent(parts);
		expect(JSON.parse(json)).toEqual({ review_list_key: [toBase64Unpadded(key)] });
		expect(decodeContent(json)).toEqual(parts);
		expect(previewText(parts)).toBe('🔑 reviews shared with you');
		expect(JSON.stringify(quoteSnapshot(parts))).not.toContain(toBase64Unpadded(key));
		expect(decodeContent(JSON.stringify({ review_list_key: ['short'] }))[0]).toMatchObject({ kind: 'unknown', type: 'review_list_key' });
		// a padded key as another client may send it is read, and extra elements are kept
		expect(decodeContent(JSON.stringify({ review_list_key: [toBase64(key), 'ext'] }))[0]).toMatchObject({ kind: 'review_list_key', keyB64: toBase64(key) });
	});

	it('the latest key a contact sent wins, by time then message id; other senders and deleted messages do not count', () => {
		const [k1, k2, k3] = [newReviewListKey(), newReviewListKey(), newReviewListKey()];
		const msg = (id: string, at: number, key: Uint8Array, extra: object = {}) =>
			({ id, senderHash: 'A', at, parts: reviewListKeyContent(key), deleted: false, status: 'ok', ...extra });
		const messages = [msg('2', 2000, k2), msg('1', 1000, k1), msg('3', 3000, k3, { senderHash: 'B' }), msg('4', 4000, k3, { deleted: true })];
		expect(latestReviewListKey(messages, 'A')).toEqual(k2);
		expect(latestReviewListKey([msg('a', 1000, k1), msg('b', 1000, k2)], 'A')).toEqual(k2);
		expect(latestReviewListKey([], 'A')).toBeNull();
	});
});

describe('contact_review and contact_review_list in the canonical payload', () => {
	// chat: Chat.Data.Schemas.ContactReview / ContactReviewList, Signable: every column but sign_b64 and sign_hash.
	const author = 'u_' + 'a'.repeat(128);
	const origin = 'u_' + 'b'.repeat(128);
	const reviewHash = 'crv_' + 'c'.repeat(128);
	const review = { review_hash: reviewHash, origin_hash: origin, author_hash: author, content_b64: 'Y3Q=', deleted_flag: false, parent_sign_hash: null, owner_timestamp: 1 };
	const list = { user_hash: author, review_hash: reviewHash, origin_hash: origin, password_b64: 'cHc=', deleted_flag: false, owner_timestamp: 1 };

	it('frames the columns of each table, sorted by name, and nothing else', () => {
		expect(Array.from(canonicalPayload(rowSignableFields('contact_review', review)))).toEqual(framed(author, 'Y3Q=', 'false', origin, '1', 'null', reviewHash));
		expect(Array.from(canonicalPayload(rowSignableFields('contact_review_list', list)))).toEqual(framed('false', origin, '1', 'cHc=', reviewHash, author));
		// The flag and the moderation proofs of the earlier design are not columns: extra keys stay out of the payload.
		const extra = { contacts_only_flag: true, review_password_sign_hash: null, post_right_sign_hash: null, revoke_right_sign_hash: null };
		expect(rowSignableFields('contact_review', { ...review, ...extra })).toEqual(rowSignableFields('contact_review', review));
		expect(rowSignableFields('contact_review_list', { ...list, ...extra })).toEqual(rowSignableFields('contact_review_list', list));
	});

	it('signs with the crvs_ and crvls_ sign hashes, and sends no column the tables lack', () => {
		const identity = openIdentity(generateIdentityKeys());
		const signedReview = identity.signRow('contact_review', { ...review, author_hash: identity.userHash });
		const signedList = identity.signRow('contact_review_list', { ...list, user_hash: identity.userHash });
		expect(signedReview.sign_hash).toMatch(/^crvs_[0-9a-f]{128}$/);
		expect(signedList.sign_hash).toMatch(/^crvls_[0-9a-f]{128}$/);
		expect(verifyRow('contact_review', signedReview, identity.signPkey).status).toBe('ok');
		expect(Object.keys((rowMutation('contact_review', signedReview) as { modified: object }).modified).sort()).toEqual([...Object.keys(review), 'sign_b64', 'sign_hash'].sort());
		expect(Object.keys((rowMutation('contact_review_list', signedList) as { modified: object }).modified).sort()).toEqual([...Object.keys(list), 'sign_b64', 'sign_hash'].sort());
	});
});

describe('contacts-only reviews over the server', () => {
	it('write → key delivery → read: the contact reads rating, text and place; the rows are contact reviews (crv_) without a flag or proofs', async () => {
		const { server, originHash, author, bob, ctx, ctxOf } = await setup();
		const first = await written(ctx, { originHash, rating: 5, text: 'Great', place: PLACE });
		expect(first.listKeyCreated).toBe(true);
		const stored = await loadReviewListKey(ctx.storage);
		if (stored.kind !== 'found') throw new Error('no key stored');
		expect((await written(ctx, { originHash, rating: 2, text: '' })).listKeyCreated).toBe(false);

		const review = server.tables.get('contact_review')!.get(first.review.review_hash)!;
		expect(review).toMatchObject({ author_hash: author.userHash, origin_hash: originHash, parent_sign_hash: null });
		expect(review).not.toHaveProperty('contacts_only_flag');
		expect(String(review.review_hash)).toMatch(/^crv_[0-9a-f]{128}$/);
		expect(String(review.sign_hash)).toMatch(/^crvs_[0-9a-f]{128}$/);
		const list = server.tables.get('contact_review_list')!.get(`${author.userHash}|${first.review.review_hash}`)!;
		expect(list).toMatchObject({ origin_hash: originHash });
		for (const proof of ['review_password_sign_hash', 'post_right_sign_hash', 'revoke_right_sign_hash']) expect(list).not.toHaveProperty(proof);
		expect(String(list.sign_hash)).toMatch(/^crvls_[0-9a-f]{128}$/);

		expect(await sendReviewListKey(ctx, stored.keys.key, [bob.userHash])).toEqual({ sent: [bob.userHash], failed: [] });
		// A newer message without a key does not hide the key.
		const chat = await sendMessage({ transport: server.transport, identity: author, peerHash: bob.userHash, peerCard: cardOf(bob), parts: [{ kind: 'text', text: 'hi' }], now: ctx.now });
		expect(chat.kind).toBe('sent');
		const bobCtx = ctxOf(bob);
		const key = await readReviewListKey(bobCtx, author.userHash);
		if (key.kind !== 'found') throw new Error(`key: ${JSON.stringify(key)}`);
		expect(key.key).toEqual(stored.keys.key);
		expect(key.card.user_hash).toBe(author.userHash);

		// The verified card the key read returned spares reading it again.
		const read = await contactReads(bobCtx, author.userHash, key.key, key.card);
		expect(read.rejected).toEqual([]);
		expect(read.reviews).toHaveLength(2);
		expect(read.reviews.find((r) => r.reviewHash === first.review.review_hash)).toEqual({
			reviewHash: first.review.review_hash,
			originHash,
			authorHash: author.userHash,
			rating: 5,
			text: 'Great',
			place: PLACE,
			photos: [],
			contactsOnly: true,
			ownerTimestamp: first.review.owner_timestamp,
			edited: false,
			signHash: first.review.sign_hash,
		});
		expect(read.reviews.map((r) => r.rating)).toEqual([2, 5]); // newest first

		// Someone without the list key (the origin included) opens nothing.
		const other = await contactReads(bobCtx, author.userHash, newReviewListKey());
		expect(other.reviews).toEqual([]);
		expect(other.rejected.map((r) => r.reason)).toEqual(['undecryptable', 'undecryptable']);
	});

	it('an edit chains on the tip: same key, parent_sign_hash = the old sign_hash, newer timestamp', async () => {
		const { server, originHash, author, ctx } = await setup();
		const first = await written(ctx, { originHash, rating: 3, text: 'Fine' });
		const loaded = await loadReviewListKey(ctx.storage);
		if (loaded.kind !== 'found') throw new Error('no key');

		const edited = await editReview(ctx, first.review.review_hash, { rating: 4, text: 'Better now', place: PLACE });
		if (edited.kind !== 'written') throw new Error(`edit: ${JSON.stringify(edited)}`);
		const tip = server.tables.get('contact_review')!.get(first.review.review_hash)!;
		expect(tip.parent_sign_hash).toBe(first.review.sign_hash);
		expect(tip.sign_hash).toBe(edited.review.sign_hash);
		expect(Number(tip.owner_timestamp)).toBeGreaterThan(first.review.owner_timestamp);

		const again = await editReview(ctx, first.review.review_hash, { rating: 1, text: 'Worse' });
		if (again.kind !== 'written') throw new Error('second edit');
		expect(again.review.parent_sign_hash).toBe(edited.review.sign_hash);

		const read = await contactReads(ctx, author.userHash, loaded.keys.key);
		expect(read.reviews).toMatchObject([{ rating: 1, text: 'Worse', place: null, edited: true, signHash: again.review.sign_hash }]);

		// A revision built on a replaced tip is refused by the server (any key: the chain is checked first),
		// and the builder refuses a timestamp that is not newer.
		const stale = await buildReviewEdit(author, edited.review, newReviewListKey(), { rating: 2, text: 'x', ownerTimestamp: 1_900_000_000 });
		const refused = await server.transport.ingest([stale.mutation], author.sign);
		expect(refused).toMatchObject({ kind: 'rejected' });
		await expect(buildReviewEdit(author, again.review, newReviewListKey(), { rating: 2, text: 'x', ownerTimestamp: again.review.owner_timestamp })).rejects.toThrow(TypeError);
	});

	it('photos: the contact reads them with the author as uploader; an edit replaces them, keeps them when left out, removes them on []', async () => {
		const { server, originHash, author, bob, ctx, ctxOf } = await setup();
		const first = await written(ctx, { originHash, rating: 5, text: 'Great', place: PLACE, photos: [photo(1), photo(2)] });
		const loaded = await loadReviewListKey(ctx.storage);
		if (loaded.kind !== 'found') throw new Error('no key');
		const reads = async () => (await contactReads(ctxOf(bob), author.userHash, loaded.keys.key)).reviews;
		const fromAuthor = (...photos: ReviewPhoto[]) => photos.map((p) => ({ ...p, uploaderHash: author.userHash }));
		const edit = async (change: Parameters<typeof editReview>[2]) => expect((await editReview(ctx, first.review.review_hash, change)).kind).toBe('written');

		expect(await reads()).toMatchObject([{ rating: 5, text: 'Great', place: PLACE, photos: fromAuthor(photo(1), photo(2)) }]);

		await edit({ rating: 4, text: 'Great', place: PLACE, photos: [photo(3)] });
		const [replaced] = await reads();
		expect(replaced).toMatchObject({ edited: true, photos: fromAuthor(photo(3)) });

		// What a reader opened goes back as it is: uploaderHash is not on the wire.
		await edit({ rating: 4, text: 'Great', photos: replaced.photos });
		expect((await reads())[0].photos).toEqual(fromAuthor(photo(3)));

		// Left out, the photos stay; the place does not (the change is the content, but for the photos).
		await edit({ rating: 3, text: 'Fine' });
		expect((await reads())[0]).toMatchObject({ rating: 3, text: 'Fine', place: null, photos: fromAuthor(photo(3)) });

		await edit({ rating: 3, text: 'Fine', photos: [] });
		expect((await reads())[0].photos).toEqual([]);

		// A bad photo is refused before anything is read or written.
		const requests = server.requests.length;
		await expect(editReview(ctx, first.review.review_hash, { rating: 3, text: 'x', photos: [photo(4, { fileId: 'f_x' })] })).rejects.toThrow(TypeError);
		expect(server.requests.length).toBe(requests);
	});

	it('a first review with a bad photo, origin or clock is refused before the list key is made', async () => {
		const { server, originHash, ctx } = await setup();
		const requests = server.requests.length;
		await expect(writeContactsReview(ctx, { originHash, rating: 5, text: 'x', photos: [photo(1, { fileId: 'f_x' })] })).rejects.toThrow(TypeError);
		// A tail JSON cannot write would fail only at the build, after the key.
		await expect(writeContactsReview(ctx, { originHash, rating: 5, text: 'x', photos: [photo(1, { rest: [BigInt(1)] })] })).rejects.toThrow(TypeError);
		await expect(writeContactsReview(ctx, { originHash: 'u_bad', rating: 5, text: 'x' })).rejects.toThrow(TypeError);
		await expect(writeContactsReview({ ...ctx, now: () => 0 }, { originHash, rating: 5, text: 'x' })).rejects.toThrow(TypeError);
		expect(server.requests.length).toBe(requests);
		expect((await loadReviewListKey(ctx.storage)).kind).toBe('absent');
	});

	it('an edit leaving photos out: a tip under another key is undecryptable unless photos are given; a tip that opens keeps the photos this build reads', async () => {
		const { server, originHash, author, ctx } = await setup();
		const first = await written(ctx, { originHash, rating: 3, text: 'Fine', photos: [photo(1)] });
		const loaded = await loadReviewListKey(ctx.storage);
		if (loaded.kind !== 'found') throw new Error('no key');
		const reviewKey = await openReviewKey(loaded.keys.key, first.list.password_b64!);
		const tip = () => server.tables.get('contact_review')!.get(first.review.review_hash)! as unknown as ContactReviewRow;

		const foreign = await buildReviewEdit(author, first.review, newReviewListKey(), { rating: 1, text: 'x', ownerTimestamp: ctx.now!() });
		expect((await server.transport.ingest([foreign.mutation], author.sign)).kind).toBe('written');
		expect(await editReview(ctx, first.review.review_hash, { rating: 2, text: 'Again' })).toMatchObject({ kind: 'undecryptable' });
		expect((await editReview(ctx, first.review.review_hash, { rating: 2, text: 'Again', photos: [photo(2)] })).kind).toBe('written');

		/** A revision of the tip whose content, sealed under the review key, is `content`, then an edit leaving photos out. */
		const editOver = async (content: unknown[] | string) => {
			const edit = (await buildReviewEdit(author, tip(), reviewKey, { rating: 1, text: 'x', ownerTimestamp: ctx.now!() })).review;
			const row = author.signRow('contact_review', { ...edit, content_b64: await sealReviewContent(reviewKey, typeof content === 'string' ? content : JSON.stringify(content)) });
			expect((await server.transport.ingest([rowMutation('contact_review', row, 'update')], author.sign)).kind).toBe('written');
			expect((await editReview(ctx, first.review.review_hash, { rating: 4, text: 'Mended' })).kind).toBe('written');
			return (await contactReads(ctx, author.userHash, loaded.keys.key)).reviews[0];
		};
		const fromAuthor = (p: ReviewPhoto) => ({ ...p, uploaderHash: author.userHash });
		// Not a review (a rating of a newer build): mended, its photo kept.
		expect(await editOver([9, '', 'not a rating', photoToWire(photo(3))])).toMatchObject({ rating: 4, text: 'Mended', photos: [fromAuthor(photo(3))] });
		// An image element this build does not admit is gone after the edit.
		expect((await editOver([3, '', 'ok', imageWith(photo(4), 0, 0), photoToWire(photo(5))])).photos).toEqual([fromAuthor(photo(5))]);
		// Not JSON, or not an array: nothing to keep.
		expect((await editOver('not json')).photos).toEqual([]);
		expect((await editOver(JSON.stringify({ image: (photoToWire(photo(6)) as { image: unknown[] }).image }))).photos).toEqual([]);
	});

	it('a deleted review is hidden from the contact; the list row is marked deleted; deleting again writes nothing', async () => {
		const { server, originHash, author, ctx } = await setup();
		const kept = await written(ctx, { originHash, rating: 4, text: 'Keep' });
		const gone = await written(ctx, { originHash, rating: 1, text: 'Remove' });
		const loaded = await loadReviewListKey(ctx.storage);
		if (loaded.kind !== 'found') throw new Error('no key');

		const deleted = await deleteReview(ctx, gone.review.review_hash);
		expect(deleted).toMatchObject({ kind: 'deleted', review: { deleted_flag: true, parent_sign_hash: gone.review.sign_hash }, list: { deleted_flag: true } });
		expect(server.tables.get('contact_review')!.get(gone.review.review_hash)!.deleted_flag).toBe(true);
		expect(server.tables.get('contact_review_list')!.get(`${author.userHash}|${gone.review.review_hash}`)!.deleted_flag).toBe(true);

		const read = await contactReads(ctx, author.userHash, loaded.keys.key);
		expect(read.reviews.map((r) => r.reviewHash)).toEqual([kept.review.review_hash]);
		// The deleted review stays hidden even when its list row is still served live.
		const liveList = { ...gone.list };
		const reviewRows = [...server.tables.get('contact_review')!.values()];
		const opened = await openContactReviews({ card: cardOf(author), listRows: [kept.list, liveList], reviewRows, listKey: loaded.keys.key });
		expect(opened.reviews.map((r) => r.reviewHash)).toEqual([kept.review.review_hash]);

		const writes = server.requests.filter((r) => r.path === '/ingest').length;
		expect(await deleteReview(ctx, gone.review.review_hash)).toEqual({ kind: 'deleted', review: null, list: null });
		expect(server.requests.filter((r) => r.path === '/ingest').length).toBe(writes);
		expect(await editReview(ctx, gone.review.review_hash, { rating: 5, text: 'back' })).toEqual({ kind: 'deleted' });
	});

	it('rotation: the old key opens no list row, the new one opens all; only the remaining contacts get it', async () => {
		const { originHash, author, bob, carol, ctx, ctxOf } = await setup();
		await written(ctx, { originHash, rating: 5, text: 'One' });
		await written(ctx, { originHash, rating: 4, text: 'Two' });
		const before = await loadReviewListKey(ctx.storage);
		if (before.kind !== 'found') throw new Error('no key');
		const oldKey = before.keys.key;
		expect((await sendReviewListKey(ctx, oldKey, [bob.userHash, carol.userHash])).sent).toHaveLength(2);

		const rotated = await rotateReviewListKey(ctx, [bob.userHash]);
		if (rotated.kind !== 'rotated') throw new Error(`rotate: ${JSON.stringify(rotated)}`);
		expect(rotated.rows).toHaveLength(2);
		expect(rotated.skipped).toEqual([]);
		expect(rotated.delivery).toEqual({ sent: [bob.userHash], failed: [] });
		expect(rotated.key).not.toEqual(oldKey);
		const after = await loadReviewListKey(ctx.storage);
		expect(after.kind === 'found' && after.keys).toMatchObject({ key: rotated.key, previous: null });

		const stale = await contactReads(ctxOf(carol), author.userHash, oldKey);
		expect(stale.reviews).toEqual([]);
		expect(stale.rejected.map((r) => r.reason)).toEqual(['undecryptable', 'undecryptable']);

		const bobKey = await readReviewListKey(ctxOf(bob), author.userHash);
		expect(bobKey.kind === 'found' && bobKey.key).toEqual(rotated.key);
		const carolKey = await readReviewListKey(ctxOf(carol), author.userHash);
		expect(carolKey.kind === 'found' && carolKey.key).toEqual(oldKey);
		const fresh = await contactReads(ctxOf(bob), author.userHash, rotated.key);
		expect(fresh.reviews.map((r) => r.text).sort()).toEqual(['One', 'Two']);

		// Edits keep working under the new key.
		expect((await editReview(ctx, fresh.reviews[0].reviewHash, { rating: 3, text: 'Edited' })).kind).toBe('written');
	});

	it('rotation leaves a list row that does not verify as it is and reports it in skipped', async () => {
		const { server, originHash, author, ctx } = await setup();
		const kept = await written(ctx, { originHash, rating: 5, text: 'One' });
		const tampered = await written(ctx, { originHash, rating: 4, text: 'Two' });
		const lists = server.tables.get('contact_review_list')!;
		const at = `${author.userHash}|${tampered.review.review_hash}`;
		lists.set(at, { ...lists.get(at)!, owner_timestamp: Number(lists.get(at)!.owner_timestamp) + 1 });

		const rotated = await rotateReviewListKey(ctx, []);
		if (rotated.kind !== 'rotated') throw new Error(`rotate: ${JSON.stringify(rotated)}`);
		expect(rotated.rows.map((r) => r.review_hash)).toEqual([kept.review.review_hash]);
		expect(rotated.skipped).toEqual([{ reviewHash: tampered.review.review_hash, reason: 'unverified' }]);
	});

	it('an unfinished rotation resumes with its stored key, re-sealing what is left', async () => {
		const { server, originHash, author, ctx } = await setup();
		await written(ctx, { originHash, rating: 5, text: 'One' });
		const failing: ReviewContext = {
			...ctx,
			transport: {
				readShapeOnce: server.transport.readShapeOnce,
				ingest: async (mutations, sign, opts) => {
					if (JSON.stringify(mutations).includes('"relation":"contact_review_list"')) throw new TypeError('Failed to fetch');
					return server.transport.ingest(mutations, sign, opts);
				},
			},
		};
		expect(await rotateReviewListKey(failing, [])).toMatchObject({ kind: 'incomplete', completed: ['key'], failed: 'rows', reason: { kind: 'unknown' } });
		const midway = await loadReviewListKey(ctx.storage);
		if (midway.kind !== 'found' || !midway.keys.previous) throw new Error('expected an unfinished rotation');
		const resumed = await rotateReviewListKey(ctx, []);
		expect(resumed).toMatchObject({ kind: 'rotated', key: midway.keys.key });
		const read = await contactReads(ctx, author.userHash, midway.keys.key);
		expect(read.reviews.map((r) => r.text)).toEqual(['One']);
	});

	it('does not replace a review list key slot it cannot read as a key', async () => {
		const { originHash, ctx } = await setup();
		expect((await ctx.storage.updateSlot(REVIEW_LIST_KEY_SLOT, () => ({ key_b64: 'not a key' }))).kind).toBe('written');
		expect(await writeContactsReview(ctx, { originHash, rating: 5, text: 'x' })).toMatchObject({ kind: 'incomplete', failed: 'key', reason: { kind: 'malformed' } });
		expect(await loadReviewListKey(ctx.storage)).toMatchObject({ kind: 'malformed' });
	});

	it('rotation leaves a deleted list row under its old key and reports it in skipped', async () => {
		const { server, originHash, author, ctx } = await setup();
		const kept = await written(ctx, { originHash, rating: 5, text: 'Keep' });
		const gone = await written(ctx, { originHash, rating: 1, text: 'Gone' });
		expect((await deleteReview(ctx, gone.review.review_hash)).kind).toBe('deleted');
		const at = `${author.userHash}|${gone.review.review_hash}`;
		const before = server.tables.get('contact_review_list')!.get(at)!;

		const rotated = await rotateReviewListKey(ctx, []);
		if (rotated.kind !== 'rotated') throw new Error(`rotate: ${JSON.stringify(rotated)}`);
		expect(rotated.rows.map((r) => r.review_hash)).toEqual([kept.review.review_hash]);
		expect(rotated.skipped).toEqual([{ reviewHash: gone.review.review_hash, reason: 'deleted' }]);
		// The deleted row is untouched: the new key's holders cannot open its review key.
		expect(server.tables.get('contact_review_list')!.get(at)).toEqual(before);
		await expect(openReviewKey(rotated.key, String(before.password_b64))).rejects.toThrow();
	});

	it('an incomplete first write still reports listKeyCreated, so the caller sends the stored key', async () => {
		const { server, originHash, ctx } = await setup();
		const failing: ReviewContext = {
			...ctx,
			transport: {
				readShapeOnce: server.transport.readShapeOnce,
				ingest: async (mutations, sign, opts) => {
					if (JSON.stringify(mutations).includes('"relation":"contact_review"')) throw new TypeError('Failed to fetch');
					return server.transport.ingest(mutations, sign, opts);
				},
			},
		};
		expect(await writeContactsReview(failing, { originHash, rating: 5, text: 'x' })).toMatchObject({
			kind: 'incomplete',
			completed: ['key'],
			failed: 'review',
			listKeyCreated: true,
		});
		expect((await written(ctx, { originHash, rating: 5, text: 'x' })).listKeyCreated).toBe(false);
	});

	it('an edit beaten by another device\'s edit at an older timestamp (parent_sign_hash refused) re-reads the tip and chains on it, keeping that tip\'s photos', async () => {
		const { server, originHash, author, ctx } = await setup();
		const first = await written(ctx, { originHash, rating: 3, text: 'Fine' });
		const loaded = await loadReviewListKey(ctx.storage);
		if (loaded.kind !== 'found') throw new Error('no key');
		const reviewKey = await openReviewKey(loaded.keys.key, first.list.password_b64!);
		ctx.now!();
		ctx.now!(); // room for the other device's timestamp between the tip's and ours
		const others: ContactReviewRow[] = [];
		const outcomes: unknown[] = [];
		const racing: ReviewContext = {
			...ctx,
			transport: {
				readShapeOnce: server.transport.readShapeOnce,
				ingest: async (mutations, sign, opts) => {
					if (!others.length) {
						const ours = (mutations[0] as { changes: Record<string, unknown> }).changes;
						const other = await buildReviewEdit(author, first.review, reviewKey, { rating: 1, text: 'Other device', photos: [photo(5)], ownerTimestamp: Number(ours.owner_timestamp) - 1 });
						expect((await server.transport.ingest([other.mutation], author.sign)).kind).toBe('written');
						others.push(other.review);
					}
					const outcome = await server.transport.ingest(mutations, sign, opts);
					outcomes.push(outcome);
					return outcome;
				},
			},
		};
		const edited = await editReview(racing, first.review.review_hash, { rating: 4, text: 'Mine' });
		// The server's answer to the stale base, as chat's check_review_update_versioning gives it.
		expect(outcomes[0]).toMatchObject({ kind: 'rejected', rejection: { kind: 'validation', details: { parent_sign_hash: ['does not match current version'] } } });
		expect(edited).toMatchObject({ kind: 'written', review: { parent_sign_hash: others[0].sign_hash } });
		expect(server.tables.get('contact_review')!.get(first.review.review_hash)!.sign_hash).toBe(edited.kind === 'written' && edited.review.sign_hash);
		// Photos left out are the ones of the tip the retry chains on, not of the one first read.
		expect((await contactReads(ctx, author.userHash, loaded.keys.key)).reviews).toMatchObject([{ text: 'Mine', photos: [{ fileId: photo(5).fileId }] }]);
	});

	it('rotation re-seals a list row another device wrote under the old key after the rotation read the rows', async () => {
		const { server, originHash, author, ctx } = await setup();
		const one = await written(ctx, { originHash, rating: 5, text: 'One' });
		const before = await loadReviewListKey(ctx.storage);
		if (before.kind !== 'found') throw new Error('no key');
		const late: ContactReviewRow[] = [];
		const racing: ReviewContext = {
			...ctx,
			transport: {
				readShapeOnce: server.transport.readShapeOnce,
				ingest: async (mutations, sign, opts) => {
					if (!late.length && JSON.stringify(mutations).includes('"relation":"contact_review_list"')) {
						// Another device loaded the key before the rotation stored a new one, and writes a review under it now.
						const built = await buildContactsReview(author, before.keys.key, { originHash, rating: 4, text: 'Late', ownerTimestamp: ctx.now!() });
						expect(await publishContactsReview(ctx, built)).toMatchObject({ kind: 'published' });
						late.push(built.review);
					}
					return server.transport.ingest(mutations, sign, opts);
				},
			},
		};
		const rotated = await rotateReviewListKey(racing, []);
		if (rotated.kind !== 'rotated') throw new Error(`rotate: ${JSON.stringify(rotated)}`);
		expect(rotated.rows.map((r) => r.review_hash).sort()).toEqual([one.review.review_hash, late[0].review_hash].sort());
		expect(await loadReviewListKey(ctx.storage)).toMatchObject({ kind: 'found', keys: { key: rotated.key, previous: null } });
		const read = await contactReads(ctx, author.userHash, rotated.key);
		expect(read.rejected).toEqual([]);
		expect(read.reviews.map((r) => r.text).sort()).toEqual(['Late', 'One']);
	});
});

describe('a review in an invite_only venue', () => {
	const inviteOnly = async () => {
		const s = await setup();
		expect(await setOriginSetting(s.originCtx, s.originHash, 'review_access', 'invite_only')).toMatchObject({ kind: 'written' });
		return s;
	};
	const nonceOf = (request: FakePqServer['requests'][number]) => (request.body?.auth as Record<string, unknown> | undefined)?.nonce;
	/** The context over the server's transport, recording what each /ingest was answered. */
	const answered = (server: FakePqServer, ctx: ReviewContext) => {
		const answers: unknown[] = [];
		const transport: ReviewContext['transport'] = {
			readShapeOnce: server.transport.readShapeOnce,
			ingest: async (mutations, sign, opts) => {
				const outcome = await server.transport.ingest(mutations, sign, opts);
				answers.push(outcome);
				return outcome;
			},
		};
		return { ctx: { ...ctx, transport }, answers };
	};
	const refusedWith = (error: string) => ({ kind: 'rejected', rejection: { kind: 'rejected', error } });

	it('admits a review with the nonce bound to the author, sent with the review insert only; without it the gate asks for it', async () => {
		const { server, originHash, author, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		const refused = await writeContactsReview(ctx, { originHash, rating: 4, text: 'x' });
		expect(refused).toMatchObject({ kind: 'incomplete', completed: ['key'], failed: 'review', reason: refusedWith('nonce required') });
		expect(inviteRefusalOf(refused.kind === 'incomplete' ? refused.reason : null)).toBe('nonce_required');

		const result = await written(ctx, { originHash, rating: 4, text: 'Good' }, { nonce });
		expect(server.reviewTokens.get(nonce)!.reviewHash).toBe(result.review.review_hash);
		expect(server.ingestsOf('contact_review').map(nonceOf)).toEqual([undefined, nonce]);
		expect(server.ingestsOf('contact_review_list').map(nonceOf)).toEqual([undefined]);
		await expect(writeContactsReview(ctx, { originHash, rating: 4, text: 'x' }, { nonce: 'not a nonce' })).rejects.toThrow(TypeError);
	});

	it('refuses an author with no invitation and a nonce bound to someone else; an invited author and an edit need no nonce', async () => {
		const { server, originHash, author, bob, ctx, ctxOf } = await inviteOnly();
		const stranger = await writeContactsReview(ctxOf(bob), { originHash, rating: 1, text: 'x' });
		expect(stranger).toMatchObject({ kind: 'incomplete', failed: 'review', reason: refusedWith('not invited') });
		expect(inviteRefusalOf(stranger.kind === 'incomplete' ? stranger.reason : null)).toBe('not_invited');

		const bobs = server.bindReviewToken(originHash, bob.userHash);
		const mismatch = await writeContactsReview(ctx, { originHash, rating: 1, text: 'x' }, { nonce: bobs });
		expect(mismatch).toMatchObject({ kind: 'incomplete', failed: 'review', reason: refusedWith('token mismatch') });
		expect(inviteRefusalOf(mismatch.kind === 'incomplete' ? mismatch.reason : null)).toBe('nonce_rejected');

		server.invite(originHash, author.userHash);
		const first = await written(ctx, { originHash, rating: 3, text: 'Fine' });
		// Updates pass the gate (OriginGate.check on :update is :ok).
		expect(await editReview(ctx, first.review.review_hash, { rating: 4, text: 'Better' })).toMatchObject({ kind: 'written' });
	});

	it('resends a review insert whose answer was lost with its spent nonce: `token already used`, and the stored row counts as written', async () => {
		const { server, originHash, author, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		server.fault(isIngestOf('contact_review'), 'after-commit');
		const lost = await writeContactsReview(ctx, { originHash, rating: 5, text: 'Lost answer' }, { nonce });
		if (lost.kind !== 'incomplete' || !lost.built) throw new Error(`expected an incomplete write, got ${JSON.stringify(lost)}`);
		expect(lost).toMatchObject({ failed: 'review', reason: { kind: 'unknown' } });
		expect(server.reviewTokens.get(nonce)!.reviewHash).toBe(lost.built.review.review_hash);

		const resend = answered(server, ctx);
		expect(await publishContactsReview(resend.ctx, lost.built, { nonce })).toMatchObject({ kind: 'published' });
		expect(resend.answers[0]).toMatchObject(refusedWith('token already used'));
		expect(server.rows('contact_review')).toHaveLength(1);
		expect(server.rows('contact_review_list')).toHaveLength(1);
	});

	it('resends after the list step failed: the review passes as stored, with the nonce (`token already used`) or without it (`nonce required`)', async () => {
		const { server, originHash, author, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		server.fault(isIngestOf('contact_review_list'), 'before-commit');
		const first = await writeContactsReview(ctx, { originHash, rating: 5, text: 'List failed' }, { nonce });
		if (first.kind !== 'incomplete' || !first.built) throw new Error(`expected an incomplete write, got ${JSON.stringify(first)}`);
		expect(first).toMatchObject({ completed: ['key', 'review'], failed: 'list' });

		server.fault(isIngestOf('contact_review_list'), 'before-commit');
		const withNonce = answered(server, ctx);
		expect(await publishContactsReview(withNonce.ctx, first.built, { nonce })).toMatchObject({ kind: 'incomplete', completed: ['review'], failed: 'list' });
		expect(withNonce.answers[0]).toMatchObject(refusedWith('token already used'));

		const without = answered(server, ctx);
		expect(await publishContactsReview(without.ctx, first.built)).toMatchObject({ kind: 'published' });
		expect(without.answers[0]).toMatchObject(refusedWith('nonce required'));
		expect(server.rows('contact_review')).toHaveLength(1);
		expect(server.rows('contact_review_list')).toHaveLength(1);
	});

	it('keeps a gate refusal of a review that is not stored: a nonce already spent on another review', async () => {
		const { server, originHash, author, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		await written(ctx, { originHash, rating: 5, text: 'One' }, { nonce });
		const second = await writeContactsReview(ctx, { originHash, rating: 4, text: 'Two' }, { nonce });
		expect(second).toMatchObject({ kind: 'incomplete', failed: 'review', reason: refusedWith('token already used') });
		expect(inviteRefusalOf(second.kind === 'incomplete' ? second.reason : null)).toBe('nonce_rejected');
		expect(server.rows('contact_review')).toHaveLength(1);
	});

	/** The context whose review inserts are answered with `error`, after committing them first when `commit`. */
	const refusingInserts = (server: FakePqServer, ctx: ReviewContext, error: string, commit: boolean): ReviewContext => ({
		...ctx,
		transport: {
			readShapeOnce: server.transport.readShapeOnce,
			ingest: async (mutations, sign, opts) => {
				const m = mutations[0] as { type: string; syncMetadata: { relation: string } };
				if (m.syncMetadata.relation !== 'contact_review' || m.type !== 'insert') return server.transport.ingest(mutations, sign, opts);
				if (commit) expect((await server.transport.ingest(mutations, sign, opts)).kind).toBe('written');
				return { kind: 'rejected', status: 400, rejection: { kind: 'rejected', error } };
			},
		},
	});

	it('counts a review insert refused in words it does not know as written when the stored review is ours', async () => {
		const { server, originHash, author, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		const result = await writeContactsReview(refusingInserts(server, ctx, 'some future refusal', true), { originHash, rating: 5, text: 'Committed' }, { nonce });
		expect(result).toMatchObject({ kind: 'published' });
		expect(server.rows('contact_review')).toHaveLength(1);
		expect(server.rows('contact_review_list')).toHaveLength(1);
	});

	it('counts a resent review insert as written when the stored review is ours in a later revision, edited on another device', async () => {
		const { server, originHash, author, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		server.fault(isIngestOf('contact_review'), 'after-commit');
		const lost = await writeContactsReview(ctx, { originHash, rating: 5, text: 'Lost answer' }, { nonce });
		if (lost.kind !== 'incomplete' || !lost.built) throw new Error(`expected an incomplete write, got ${JSON.stringify(lost)}`);
		const edit = await buildReviewEdit(author, lost.built.review, newReviewListKey(), { rating: 2, text: 'Edited elsewhere', ownerTimestamp: ctx.now!() });
		expect((await server.transport.ingest([edit.mutation], author.sign)).kind).toBe('written');
		expect(server.tables.get('contact_review')!.get(lost.built.review.review_hash)!.sign_hash).not.toBe(lost.built.review.sign_hash);

		const resend = answered(server, ctx);
		expect(await publishContactsReview(resend.ctx, lost.built, { nonce })).toMatchObject({ kind: 'published' });
		expect(resend.answers[0]).toMatchObject(refusedWith('token already used'));
		expect(server.tables.get('contact_review')!.get(lost.built.review.review_hash)!.sign_hash).toBe(edit.review.sign_hash);
	});

	it('keeps a refusal of a review insert when no review is stored under its hash, or one by another author', async () => {
		const { server, originHash, author, bob, ctx } = await inviteOnly();
		const nonce = server.bindReviewToken(originHash, author.userHash);
		const absent = await writeContactsReview(refusingInserts(server, ctx, 'some future refusal', false), { originHash, rating: 5, text: 'x' }, { nonce });
		expect(absent).toMatchObject({ kind: 'incomplete', failed: 'review', reason: refusedWith('some future refusal') });
		if (absent.kind !== 'incomplete' || !absent.built) throw new Error('expected the built rows');
		expect(server.rows('contact_review')).toHaveLength(0);

		// Bob's review stored under the same review_hash: not ours.
		const bobs = await buildContactsReview(bob, newReviewListKey(), { originHash, rating: 1, text: 'Bob', ownerTimestamp: ctx.now!() });
		server.tables.get('contact_review')!.set(absent.built.review.review_hash, { ...bobs.review, review_hash: absent.built.review.review_hash });
		const other = await publishContactsReview(refusingInserts(server, ctx, 'some future refusal', false), absent.built, { nonce });
		expect(other).toMatchObject({ kind: 'incomplete', failed: 'review', reason: refusedWith('some future refusal') });
	});
});

describe('inviteRefusalOf', () => {
	const rejected = (rejection: WriteRejection) => ({ kind: 'rejected' as const, rejection });
	const refused = (error: string) => rejected({ kind: 'rejected', error });

	it.each([
		['nonce required', 'nonce_required'],
		['not invited', 'not_invited'],
		['token already used', 'nonce_rejected'],
		['token expired', 'nonce_rejected'],
		['token not found', 'nonce_rejected'],
		['token mismatch', 'nonce_rejected'],
		['no bind vouch', 'nonce_rejected'],
	])('%s → %s', (error, expected) => {
		expect(INVITE_REFUSALS[error]).toBe(expected);
		expect(inviteRefusalOf(refused(error))).toBe(expected);
	});

	it('is null for every other failure', () => {
		const others: Array<Parameters<typeof inviteRefusalOf>[0]> = [
			null,
			undefined,
			{ kind: 'unknown' },
			{ kind: 'unavailable' },
			refused('Invalid operation'),
			refused('Nonce required'),
			refused('toString'),
			rejected({ kind: 'bad_request', error: 'nonce required' }),
			rejected({ kind: 'gate', error: 'not_in_trust_chain', maxDepth: 7 }),
			rejected({ kind: 'exists', conflicted: false }),
		];
		for (const failure of others) expect(inviteRefusalOf(failure)).toBeNull();
	});

	const chatRepo = findChatRepo();
	it.skipIf(!chatRepo)('names exactly the refusals of chat\'s Review.OriginGate', () => {
		const gate = fs.readFileSync(path.join(chatRepo!, 'lib/chat/data/review/origin_gate.ex'), 'utf8');
		const errors = [...gate.matchAll(/\{:error, "([^"]+)"\}/g)].map((m) => m[1]);
		expect([...new Set(errors)].sort()).toEqual(Object.keys(INVITE_REFUSALS).sort());
	});
});

/** The server's transport, recording the tables read, the most reads in flight at once, and failing the reads of `failing`. */
const recording = (server: FakePqServer, failing: readonly string[] = []) => {
	const reads: string[] = [];
	const inFlight: string[] = [];
	let together: string[] = [];
	const transport: ReviewContext['transport'] = {
		ingest: server.transport.ingest,
		readShapeOnce: async <T,>(table: string, where: string, opts?: Parameters<Transport['readShapeOnce']>[2]) => {
			reads.push(table);
			inFlight.push(table);
			if (inFlight.length > together.length) together = [...inFlight].sort();
			try {
				if (failing.includes(table)) throw new TypeError(`${table} failed`);
				return await server.transport.readShapeOnce<T>(table, where, opts);
			} finally {
				inFlight.splice(inFlight.indexOf(table), 1);
			}
		},
	};
	return { transport, reads, together: () => together };
};

describe('a contact\'s reads', () => {
	/** The author has a review and has sent Bob the list key. */
	const delivered = async () => {
		const env = await setup();
		await written(env.ctx, { originHash: env.originHash, rating: 5, text: 'Great' });
		const stored = await loadReviewListKey(env.ctx.storage);
		if (stored.kind !== 'found') throw new Error('no key stored');
		expect((await sendReviewListKey(env.ctx, stored.keys.key, [env.bob.userHash])).sent).toEqual([env.bob.userHash]);
		return { ...env, listKey: stored.keys.key };
	};

	it('go out together: the card and dialog_keys for the key, then dialog_messages; the card and contact_review_list for the reviews', async () => {
		const { server, author, bob, ctxOf, listKey } = await delivered();
		const keyReads = recording(server);
		expect(await readReviewListKey({ ...ctxOf(bob), transport: keyReads.transport }, author.userHash)).toMatchObject({ kind: 'found', key: listKey });
		expect(keyReads.together()).toEqual(['dialog_keys', 'user_cards']);
		expect(keyReads.reads.at(-1)).toBe('dialog_messages');

		const listReads = recording(server);
		const read = await readContactReviews({ ...ctxOf(bob), transport: listReads.transport }, author.userHash, listKey);
		expect(read).toMatchObject({ kind: 'read', reviews: [{ text: 'Great' }] });
		expect(listReads.together()).toEqual(['contact_review_list', 'user_cards']);
		// Only the contact tables: public reviews (review, review_list) are never read.
		expect([...new Set(listReads.reads)].sort()).toEqual(['contact_review', 'contact_review_list', 'user_cards']);
	});

	it('report the first failure in the order card, dialog_keys, dialog_messages (card, contact_review_list for the reviews)', async () => {
		const { server, author, bob, ctxOf, listKey } = await delivered();
		const failedWith = async (read: Promise<unknown>) => {
			const result = (await read) as { kind: string; error?: unknown };
			expect(result.kind).toBe('unavailable');
			return (result.error as Error).message;
		};
		const keyWith = (failing: string[]) => failedWith(readReviewListKey({ ...ctxOf(bob), transport: recording(server, failing).transport }, author.userHash));
		expect(await keyWith(['user_cards', 'dialog_keys', 'dialog_messages'])).toBe('user_cards failed');
		expect(await keyWith(['dialog_keys', 'dialog_messages'])).toBe('dialog_keys failed');
		expect(await keyWith(['dialog_messages'])).toBe('dialog_messages failed');
		const listWith = (failing: string[]) => failedWith(readContactReviews({ ...ctxOf(bob), transport: recording(server, failing).transport }, author.userHash, listKey));
		expect(await listWith(['user_cards', 'contact_review_list'])).toBe('user_cards failed');
		expect(await listWith(['contact_review_list'])).toBe('contact_review_list failed');
	});

	it('skip the dialog history when there is no dialog_keys row or no card', async () => {
		const { server, author, bob, carol, ctxOf } = await delivered();
		const noRow = recording(server);
		expect(await readReviewListKey({ ...ctxOf(carol), transport: noRow.transport }, author.userHash)).toEqual({ kind: 'absent' });
		expect(noRow.reads).toContain('dialog_keys');
		expect(noRow.reads).not.toContain('dialog_messages');
		const noCard = recording(server);
		const unknown = openIdentity(generateIdentityKeys()).userHash;
		expect(await readReviewListKey({ ...ctxOf(bob), transport: noCard.transport }, unknown)).toMatchObject({ kind: 'no_card' });
		expect(noCard.reads).toContain('user_cards');
		expect(noCard.reads).not.toContain('dialog_messages');
	});

	it('read a card once with a card cache in the context, and on every call without one', async () => {
		const { server, author, bob, ctx, ctxOf, listKey } = await delivered();
		const cardReads = async (cached: boolean) => {
			const rec = recording(server);
			const cards = cached ? createCardCache(rec.transport) : undefined;
			const bobCtx: ReviewContext = { ...ctxOf(bob), transport: rec.transport, cards };
			const key = await readReviewListKey(bobCtx, author.userHash);
			if (key.kind !== 'found') throw new Error(`key: ${JSON.stringify(key)}`);
			expect(await readContactReviews(bobCtx, author.userHash, key.key)).toMatchObject({ kind: 'read', reviews: [{ text: 'Great' }] });
			const authorCtx: ReviewContext = { ...ctx, transport: rec.transport, cards };
			for (let i = 0; i < 2; i++) expect((await sendReviewListKey(authorCtx, listKey, [bob.userHash])).sent).toEqual([bob.userHash]);
			return rec.reads.filter((t) => t === 'user_cards').length;
		};
		// Author's card for the key and for the reviews; Bob's card for each of
		// two sends, which read fresh past the cache.
		expect(await cardReads(false)).toBe(4);
		expect(await cardReads(true)).toBe(3);
	});

	it('hold any card cache to the answers of a fresh read', async () => {
		const { author, bob, ctxOf } = await delivered();
		const contactsOf = (cards: CardCache) => ({ ...ctxOf(bob), cards });
		const failing: CardCache = { read: () => Promise.reject(new Error('down')), peek: () => null, remember: () => {} };
		expect(await readReviewListKey(contactsOf(failing), author.userHash)).toMatchObject({ kind: 'unavailable' });
		const misbound: CardCache = { read: async (): Promise<CardRead> => ({ kind: 'found', card: cardOf(bob), name: '', deleted: false }), peek: () => null, remember: () => {} };
		expect(await readReviewListKey(contactsOf(misbound), author.userHash)).toMatchObject({ kind: 'no_card', card: { kind: 'invalid' } });
	});
});

describe('forged and misbound rows', () => {
	const fixture = async () => {
		const author = openIdentity(generateIdentityKeys());
		const mallory = openIdentity(generateIdentityKeys());
		const listKey = newReviewListKey();
		const originHash = openIdentity(generateIdentityKeys()).userHash;
		const built = await buildContactsReview(author, listKey, { originHash, rating: 5, text: 'Real', ownerTimestamp: 100 });
		return { author, mallory, listKey, originHash, built };
	};
	const open = (author: IdentityHandle, listKey: Uint8Array, listRows: Record<string, unknown>[], reviewRows: Record<string, unknown>[]) =>
		openContactReviews({ card: cardOf(author), listRows, reviewRows, listKey });

	it('reads the honest pair', async () => {
		const { author, listKey, built } = await fixture();
		const opened = await open(author, listKey, [built.list], [built.review]);
		expect(opened).toMatchObject({ reviews: [{ text: 'Real', authorHash: author.userHash }], rejected: [] });
	});

	it('takes no public review rows: a row with a review or review_list sign hash does not verify as a contact review', async () => {
		const { author, listKey, built } = await fixture();
		const publicHash = (prefix: string, signHash: string) => prefix + signHash.slice(signHash.indexOf('_') + 1);
		const asPublicList = { ...built.list, sign_hash: publicHash('rvls_', built.list.sign_hash!) };
		const asPublicReview = { ...built.review, sign_hash: publicHash('rvs_', built.review.sign_hash!) };
		expect(await open(author, listKey, [asPublicList], [built.review])).toEqual({
			reviews: [],
			rejected: [{ relation: 'contact_review_list', reviewHash: built.review.review_hash, reason: 'sign_hash_mismatch' }],
		});
		expect(await open(author, listKey, [built.list], [asPublicReview])).toEqual({
			reviews: [],
			rejected: [{ relation: 'contact_review', reviewHash: built.review.review_hash, reason: 'sign_hash_mismatch' }],
		});
	});

	it('rejects rows not signed by the author, tampered rows, and rows of another user', async () => {
		const { author, mallory, listKey, built } = await fixture();
		const forgedList = mallory.signRow('contact_review_list', { ...built.list });
		const forgedReview = await buildReviewEdit(author, built.review, built.reviewKey, { rating: 1, text: 'x', ownerTimestamp: 200 });
		const signedByMallory = mallory.signRow('contact_review', { ...forgedReview.review });
		expect((await open(author, listKey, [forgedList], [built.review])).rejected).toEqual([
			{ relation: 'contact_review_list', reviewHash: built.review.review_hash, reason: 'bad_signature' },
		]);
		const tampered = await open(author, listKey, [built.list], [{ ...built.review, owner_timestamp: 999 }]);
		expect(tampered).toEqual({ reviews: [], rejected: [{ relation: 'contact_review', reviewHash: built.review.review_hash, reason: 'bad_signature' }] });
		const malloryTip = await open(author, listKey, [built.list], [built.review, signedByMallory]);
		expect(malloryTip.reviews).toMatchObject([{ text: 'Real' }]);
		expect(malloryTip.rejected.map((r) => r.reason)).toEqual(['bad_signature']);

		const mallorysOwn = await buildContactsReview(mallory, listKey, { originHash: built.review.origin_hash, rating: 1, text: 'Fake', ownerTimestamp: 100 });
		const misattributed = await open(author, listKey, [built.list, mallorysOwn.list], [built.review, mallorysOwn.review]);
		expect(misattributed.reviews.map((r) => r.text)).toEqual(['Real']);
		expect(misattributed.rejected).toEqual([{ relation: 'contact_review_list', reviewHash: mallorysOwn.review.review_hash, reason: 'wrong_author' }]);
	});

	it('rejects a review of another author under the author\'s list row, and one at another origin than the list row names', async () => {
		const { author, mallory, listKey, originHash, built } = await fixture();
		const swapped = mallory.signRow('contact_review', { ...built.review, author_hash: mallory.userHash }) as unknown as ContactReviewRow;
		expect((await open(author, listKey, [built.list], [swapped])).rejected).toEqual([
			{ relation: 'contact_review', reviewHash: built.review.review_hash, reason: 'wrong_author' },
		]);
		const elsewhere = openIdentity(generateIdentityKeys()).userHash;
		expect(elsewhere).not.toBe(originHash);
		const movedList = author.signRow('contact_review_list', { ...built.list, origin_hash: elsewhere }) as unknown as ContactReviewListRow;
		expect(await open(author, listKey, [movedList], [built.review])).toEqual({
			reviews: [],
			rejected: [{ relation: 'contact_review', reviewHash: built.review.review_hash, reason: 'wrong_origin' }],
		});
	});

	it('refuses a card that does not verify', async () => {
		const { author, listKey, built } = await fixture();
		await expect(openContactReviews({ card: { ...cardOf(author), name: 'Changed' }, listRows: [built.list], reviewRows: [built.review], listKey })).rejects.toThrow(TypeError);
	});
});

describe('groupReviewsByPlace', () => {
	it('groups by Google place id, else the app place id, else the origin', () => {
		const review = (reviewHash: string, originHash: string, place: OpenedReview['place']): OpenedReview => ({
			reviewHash, originHash, authorHash: 'u_a', rating: 5, text: '', place, photos: [], contactsOnly: true, ownerTimestamp: 1, edited: false, signHash: 's',
		});
		const groups = groupReviewsByPlace([
			review('r1', 'o1', { googlePlaceId: 'G1', appPlaceId: 'p_1', name: 'A', address: '' }),
			review('r2', 'o2', { googlePlaceId: 'G1', appPlaceId: 'p_9', name: 'A', address: '' }),
			review('r3', 'o1', { googlePlaceId: '', appPlaceId: 'p_1', name: 'A', address: '' }),
			review('r4', 'o1', null),
			review('r5', 'o3', null),
		]);
		expect([...groups].map(([key, rs]) => [key, rs.map((r) => r.reviewHash)])).toEqual([
			['G1', ['r1', 'r2']],
			['p_1', ['r3']],
			['o1', ['r4']],
			['o3', ['r5']],
		]);
	});
});
