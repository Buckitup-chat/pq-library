// Contacts-only reviews (chat repo: docs/pq/reqs/reviews/
// pq_review_contacts_only.in_progress.md, pq_review_contacts.done.md).
//
// A review is a `contact_review` row (`crv_` hash) whose content is sealed
// under a key of its own. The author's `contact_review_list` row carries that
// key sealed under the author's review list key, and the list key reaches
// each contact as a `review_list_key` dialog message. A contact review never
// enters the origin's moderation: the tables that publish or moderate a
// review refer to `review` only, and nobody without the list key reads it,
// the origin included.
//
// Pure builders and openers first, then thin helpers over a transport in the
// style of origins.ts. Keys are returned only where the caller asked for one;
// nothing here logs them.
import { bytesToHex, randomBytes } from '@noble/hashes/utils';
import { openAesGcm, sealAesGcm } from './aesGcm.js';
import { readVerifiedCard, type CardCache, type CardRead } from './cardCache.js';
import { imagePartFromWire, isImageFileRef, isKey32B64, photoToWire, type ContentPart, type ImagePart, type ReviewListKeyPart } from './content.js';
import { createDialogReader } from './dialogReader.js';
import { nowSeconds, sendMessage, type SendResult } from './dialogSend.js';
import { dialogHash } from './dialogs.js';
import { isUserHash } from './handshake.js';
import type { IdentityHandle } from './identity.js';
import type { ReadSessions } from './readSessions.js';
import { rowMutation, toBase64, toBase64Unpadded, toBase64Url, toBytes, verifyRow, wireBool, type RowMutation, type RowVerdict } from './rows.js';
import type { JsonRecord, StorageRead, StorageWrite, UserStorage } from './storage.js';
import { assertWriteNonce, type IngestOptions, type Transport, type WriteRejection } from './transport.js';
import type { DialogKeyRow, DialogMessageRow, ContactReviewListRow, ContactReviewRow, UserCardRow, UserStorageRow } from './types.js';
import { verifyUserCard } from './verifyCard.js';

export type { ContactReviewListRow, ContactReviewRow };

export const RATING_MIN = 1;
export const RATING_MAX = 5;
/** Random bytes of a rating-only review's padding, as the service's reference client draws them. */
export const PADDING_BYTES_MIN = 20;
export const PADDING_BYTES_MAX = 200;

const KEY_BYTES = 32;
const REVIEW_HASH = /^crv_[0-9a-f]{128}$/;
const REVIEW_SIGN_HASH = /^crvs_[0-9a-f]{128}$/;

// --- Content ---

/** The place a review is about: the fourth element of the content array, `{"place": [...]}`. */
export interface ReviewPlace {
	/** Google's place id, or '' for a place it does not know. */
	googlePlaceId: string;
	/** The application's own id of the place. */
	appPlaceId: string;
	name: string;
	address: string;
}

/**
 * A photo of a review: the message `image` part (07 § image) as it is, an
 * out-of-band file reference with its layout. The caller uploads the bytes
 * with fileUpload's uploadFileChunks, as for a message photo, and passes the
 * part; a reader downloads it the same way, with the review's author as the
 * uploader.
 */
export type ReviewPhoto = ImagePart;

export interface ReviewContentInput {
	rating: number;
	/** '' for a rating-only review. */
	text: string;
	place?: ReviewPlace | null;
	/**
	 * In order. Left out: none for writeContactsReview, buildContactsReview and
	 * buildReviewEdit; the tip's photos for editReview, where [] removes them.
	 */
	photos?: readonly ReviewPhoto[];
}

export interface ReviewContent {
	rating: number;
	text: string;
	place: ReviewPlace | null;
	/** [] when the review has none. */
	photos: ReviewPhoto[];
}

export class ReviewContentError extends Error {}

const isRating = (rating: unknown): rating is number =>
	Number.isInteger(rating) && (rating as number) >= RATING_MIN && (rating as number) <= RATING_MAX;

const isPlaceTuple = (wire: unknown): wire is [string, string, string, string, ...unknown[]] =>
	Array.isArray(wire) && wire.length >= 4 && wire.slice(0, 4).every((v) => typeof v === 'string');

const randomBelow = (n: number): number => new DataView(randomBytes(4).buffer).getUint32(0) % n;

/**
 * Padding of a rating-only review, so that its ciphertext is not visibly
 * shorter than a review with text (pq_review_moderation.done.md, "Content
 * model"): random bytes of a random length, base64url without padding.
 */
const randomPadding = (): string => toBase64Url(randomBytes(PADDING_BYTES_MIN + randomBelow(PADDING_BYTES_MAX - PADDING_BYTES_MIN + 1)));

const placeTuple = (place: ReviewPlace): unknown[] => [place.googlePlaceId, place.appPlaceId, place.name, place.address];

/** What buildReviewContent refuses, without building anything. Throws TypeError. */
const assertReviewContentInput = ({ rating, text, place, photos = [] }: ReviewContentInput): void => {
	if (!isRating(rating)) throw new TypeError(`review: the rating must be an integer in ${RATING_MIN}..${RATING_MAX}`);
	if (typeof text !== 'string') throw new TypeError('review: the text must be a string');
	if (place && !isPlaceTuple(placeTuple(place))) throw new TypeError('review: every field of the place must be a string');
	if (!photos.every(isImageFileRef)) throw new TypeError('review: a photo must be an image part with a file id, its key, a size and its layout');
};

/**
 * The content JSON: `[rating, padding, text]`, the place as a fourth element
 * when there is one, then each photo as an `{"image": [...]}` element. The
 * padding is random when the text is empty and empty otherwise.
 */
export const buildReviewContent = (input: ReviewContentInput): string => {
	assertReviewContentInput(input);
	const { rating, text, place, photos = [] } = input;
	const content: unknown[] = [rating, text ? '' : randomPadding(), text];
	if (place) content.push({ place: placeTuple(place) });
	for (const photo of photos) content.push(photoToWire(photo));
	return JSON.stringify(content);
};

/**
 * Reads the content JSON. The place is the fourth element; the photos are the
 * `image` elements from the fourth on that imagePartFromWire admits as they
 * are on the wire, with nothing coerced. Anything else there is
 * ignored (07 § decoders): a fourth element that is not a place, and a photo
 * that is not well formed, which leaves the rest of the review readable.
 * Throws ReviewContentError for anything that is not a review.
 */
export const parseReviewContent = (json: string): ReviewContent => {
	const value = contentArray(json);
	if (!value || value.length < 3) throw new ReviewContentError('review content is not a [rating, padding, text] array');
	const [rating, , text, extension] = value;
	if (!isRating(rating)) throw new ReviewContentError(`review rating must be an integer in ${RATING_MIN}..${RATING_MAX}`);
	if (typeof text !== 'string') throw new ReviewContentError('review text must be a string');
	const wire = extension && typeof extension === 'object' && !Array.isArray(extension) ? (extension as { place?: unknown }).place : null;
	const place = isPlaceTuple(wire) ? { googlePlaceId: wire[0], appPlaceId: wire[1], name: wire[2], address: wire[3] } : null;
	return { rating, text, place, photos: photosOf(value) };
};

/** The photos of a content array: the image elements from the fourth on that imagePartFromWire admits. */
const photosOf = (value: unknown[]): ReviewPhoto[] => value.slice(3).map(imagePartFromWire).filter((photo) => photo !== null);

/** The content JSON as an array; null when it is not JSON or not an array. */
const contentArray = (json: string): unknown[] | null => {
	let value: unknown;
	try {
		value = JSON.parse(json);
	} catch {
		return null;
	}
	return Array.isArray(value) ? value : null;
};

// --- Keys and sealing ---

const assertKey = (key: Uint8Array, what: string) => {
	if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) throw new TypeError(`reviews: ${what} must be ${KEY_BYTES} bytes`);
};

const assertTimestamp = (ownerTimestamp: number) => {
	if (!Number.isSafeInteger(ownerTimestamp) || ownerTimestamp <= 0) throw new TypeError('reviews: owner_timestamp must be a positive integer');
};

const keyList = (keys: Uint8Array | readonly Uint8Array[]): Uint8Array[] => (keys instanceof Uint8Array ? [keys] : [...keys]);

type Relation = 'contact_review' | 'contact_review_list';

/** The user a row belongs to: a review's author, a list row's user. */
const ownerOf = (relation: Relation, row: Record<string, unknown>) => (relation === 'contact_review' ? row.author_hash : row.user_hash);

/** A revision of `current` at `ownerTimestamp` is the author's to write: their own row, at a newer timestamp. */
const assertRevisable = (author: IdentityHandle, relation: Relation, current: Record<string, unknown>, ownerTimestamp: number) => {
	assertTimestamp(ownerTimestamp);
	if (ownerOf(relation, current) !== author.userHash) throw new TypeError(`${relation}: the row belongs to another author`);
	if (ownerTimestamp <= Number(current.owner_timestamp)) {
		throw new TypeError(`${relation}: owner_timestamp ${ownerTimestamp} is not newer than the row's ${current.owner_timestamp}`);
	}
};

/** `crv_` + 128 hex: 64 random bytes. The prefix keeps a contact review's signature from passing for a public `review`. */
export const newReviewHash = (): string => 'crv_' + bytesToHex(randomBytes(64));

/** A fresh review list key: 32 random bytes. */
export const newReviewListKey = (): Uint8Array => randomBytes(KEY_BYTES);

/** content_b64: the content JSON sealed under the review's key (nonce || ciphertext || tag, padded base64). */
export const sealReviewContent = async (reviewKey: Uint8Array, json: string): Promise<string> => {
	assertKey(reviewKey, 'the review key');
	return toBase64(await sealAesGcm(reviewKey, new TextEncoder().encode(json)));
};

/** The content of a review; throws when the key does not open it or it is not a review. */
/** The content JSON sealed under a review key. Throws when it does not open. */
const openReviewJson = async (reviewKey: Uint8Array, contentB64: string | Uint8Array): Promise<string> =>
	new TextDecoder().decode(await openAesGcm(reviewKey, toBytes(contentB64)));

export const openReviewContent = async (reviewKey: Uint8Array, contentB64: string | Uint8Array): Promise<ReviewContent> =>
	parseReviewContent(await openReviewJson(reviewKey, contentB64));

/** password_b64: the review's key sealed under the review list key. */
export const sealReviewKey = async (listKey: Uint8Array, reviewKey: Uint8Array): Promise<string> => {
	assertKey(listKey, 'the review list key');
	assertKey(reviewKey, 'the review key');
	return toBase64(await sealAesGcm(listKey, reviewKey));
};

/** The review's key out of a list row's password_b64; throws when the list key does not open it. */
export const openReviewKey = async (listKey: Uint8Array, passwordB64: string | Uint8Array): Promise<Uint8Array> => {
	const key = await openAesGcm(listKey, toBytes(passwordB64));
	if (key.length !== KEY_BYTES) throw new Error('the review list row holds no review key');
	return key;
};

/** The first of `keys` that opens the row's review key, or null. */
const openWithAny = async (keys: readonly Uint8Array[], passwordB64: unknown): Promise<{ reviewKey: Uint8Array; by: Uint8Array } | null> => {
	if (typeof passwordB64 !== 'string' && !(passwordB64 instanceof Uint8Array)) return null;
	for (const key of keys) {
		try {
			return { reviewKey: await openReviewKey(key, passwordB64), by: key };
		} catch {
			// not this key
		}
	}
	return null;
};

// --- Key delivery content ---

/** The dialog message that gives a contact the review list key: `{"review_list_key": ["<key, base64 without padding>"]}`. */
export const reviewListKeyContent = (listKey: Uint8Array): ContentPart[] => {
	assertKey(listKey, 'the review list key');
	return [{ kind: 'review_list_key', keyB64: toBase64Unpadded(listKey) }];
};

/** What latestReviewListKey reads of a message; a dialogReader ChatMessage has it. */
export interface KeyMessage {
	id: string;
	senderHash: string;
	/** Milliseconds since the epoch. */
	at: number;
	parts: ContentPart[];
	deleted: boolean;
	status: string;
}

/** The key a message's parts carry; the content decoder lets through only a well-formed one. */
const listKeyOf = (parts: readonly ContentPart[]): Uint8Array | null => {
	const part = parts.find((p): p is ReviewListKeyPart => p.kind === 'review_list_key');
	return part ? toBytes(part.keyB64) : null;
};

/** Newer first, the order in which a key replaces another: owner_timestamp, then message_id (UUIDv7, time-ordered). */
const newerFirst = (a: { at: number; id: string }, b: { at: number; id: string }) => b.at - a.at || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0);

/**
 * The review list key `senderHash` sent last, or null. A rotation sends a new
 * one, so the newest message wins: by owner_timestamp, then by message_id.
 */
export const latestReviewListKey = (messages: readonly KeyMessage[], senderHash: string): Uint8Array | null => {
	let latest: { at: number; id: string; key: Uint8Array } | null = null;
	for (const m of messages) {
		if (m.senderHash !== senderHash || m.status !== 'ok' || m.deleted) continue;
		const key = listKeyOf(m.parts);
		if (key && (!latest || newerFirst(m, latest) < 0)) latest = { at: m.at, id: m.id, key };
	}
	return latest?.key ?? null;
};

// --- Row builders ---

const signed = <T>(identity: IdentityHandle, relation: string, row: Record<string, unknown>): T => {
	const s = identity.signRow(relation, row);
	return { ...s, sign_hash: s.sign_hash ?? null } as T;
};

export interface ContactsReviewInput extends ReviewContentInput {
	originHash: string;
	ownerTimestamp: number;
}

export interface BuiltReview {
	review: ContactReviewRow;
	list: ContactReviewListRow;
	/** [review, list]: the review is ingested first, its list row refers to it. */
	mutations: [RowMutation, RowMutation];
	/** The review's own key. The list row holds it sealed; keep it only as long as you need it. */
	reviewKey: Uint8Array;
}

/** The origin and timestamp of a new review; the content is assertReviewContentInput's. Throws TypeError. */
const assertContactsReviewInput = ({ originHash, ownerTimestamp }: Pick<ContactsReviewInput, 'originHash' | 'ownerTimestamp'>): void => {
	assertTimestamp(ownerTimestamp);
	if (!isUserHash(originHash)) throw new TypeError('review: origin_hash must be u_ + 128 hex');
};

/**
 * A new contacts-only review and the author's list row for it, both signed by
 * the author: a fresh review key and review_hash, the content sealed under
 * the key, the key sealed under the review list key, no moderation proofs.
 */
export const buildContactsReview = async (author: IdentityHandle, listKey: Uint8Array, input: ContactsReviewInput): Promise<BuiltReview> => {
	assertKey(listKey, 'the review list key');
	assertContactsReviewInput(input);
	const json = buildReviewContent(input);
	const reviewKey = randomBytes(KEY_BYTES);
	const reviewHash = newReviewHash();
	const review = signed<ContactReviewRow>(author, 'contact_review', {
		review_hash: reviewHash,
		origin_hash: input.originHash,
		author_hash: author.userHash,
		content_b64: await sealReviewContent(reviewKey, json),
		deleted_flag: false,
		parent_sign_hash: null,
		owner_timestamp: input.ownerTimestamp,
	});
	const list = signed<ContactReviewListRow>(author, 'contact_review_list', {
		user_hash: author.userHash,
		review_hash: reviewHash,
		origin_hash: input.originHash,
		password_b64: await sealReviewKey(listKey, reviewKey),
		deleted_flag: false,
		owner_timestamp: input.ownerTimestamp,
	});
	return { review, list, mutations: [rowMutation('contact_review', review), rowMutation('contact_review_list', list)], reviewKey };
};

/** The fields every revision keeps from the review it replaces. */
const revisionBase = (author: IdentityHandle, current: ContactReviewRow, ownerTimestamp: number) => {
	assertRevisable(author, 'contact_review', current, ownerTimestamp);
	if (typeof current.sign_hash !== 'string' || !REVIEW_SIGN_HASH.test(current.sign_hash)) throw new TypeError('review: a revision needs the signed tip it replaces');
	return {
		review_hash: current.review_hash,
		origin_hash: current.origin_hash,
		author_hash: current.author_hash,
		parent_sign_hash: current.sign_hash,
		owner_timestamp: ownerTimestamp,
	};
};

export interface ReviewEditInput extends ReviewContentInput {
	ownerTimestamp: number;
}

/**
 * A new revision of the author's review: new content under the same review
 * key, parent_sign_hash = the tip's sign_hash, a newer owner_timestamp. The
 * signature covers the whole merged row, the unchanged fields included. The
 * content is the input as given: photos and place left out are none.
 */
export const buildReviewEdit = async (
	author: IdentityHandle,
	current: ContactReviewRow,
	reviewKey: Uint8Array,
	input: ReviewEditInput,
): Promise<{ review: ContactReviewRow; mutation: RowMutation }> => {
	const base = revisionBase(author, current, input.ownerTimestamp);
	if (wireBool(current.deleted_flag)) throw new TypeError('review: a deleted review cannot be edited');
	const review = signed<ContactReviewRow>(author, 'contact_review', {
		...base,
		content_b64: await sealReviewContent(reviewKey, buildReviewContent(input)),
		deleted_flag: false,
	});
	return { review, mutation: rowMutation('contact_review', review, 'update') };
};

/**
 * Deletes a review: a revision of the review with deleted_flag set, and the
 * author's list row marked deleted too. The service requires content_b64 and
 * password_b64 on every revision, so both keep their ciphertext; whoever held
 * the keys has read the review already. Either row may be absent or deleted
 * already (a resumed deletion): only what remains is built.
 */
export const buildReviewDeletion = (
	author: IdentityHandle,
	{ review, list }: { review: ContactReviewRow | null; list: ContactReviewListRow | null },
	ownerTimestamp: number,
): { review: ContactReviewRow | null; list: ContactReviewListRow | null; mutations: RowMutation[] } => {
	const mutations: RowMutation[] = [];
	let deletedReview: ContactReviewRow | null = null;
	let deletedList: ContactReviewListRow | null = null;
	if (review && !wireBool(review.deleted_flag)) {
		deletedReview = signed<ContactReviewRow>(author, 'contact_review', {
			...revisionBase(author, review, ownerTimestamp),
			content_b64: review.content_b64,
			deleted_flag: true,
		});
		mutations.push(rowMutation('contact_review', deletedReview, 'update'));
	}
	if (list && !wireBool(list.deleted_flag)) {
		assertRevisable(author, 'contact_review_list', list, ownerTimestamp);
		deletedList = signed<ContactReviewListRow>(author, 'contact_review_list', { ...listFields(list), deleted_flag: true, owner_timestamp: ownerTimestamp });
		mutations.push(rowMutation('contact_review_list', deletedList, 'update'));
	}
	return { review: deletedReview, list: deletedList, mutations };
};

const listFields = (row: ContactReviewListRow) => ({
	user_hash: row.user_hash,
	review_hash: row.review_hash,
	origin_hash: row.origin_hash,
	password_b64: row.password_b64,
	deleted_flag: wireBool(row.deleted_flag),
	owner_timestamp: Number(row.owner_timestamp),
});

export interface ListKeyRotation {
	/** The rows re-sealed under the new key and signed, with their update mutations. */
	rows: ContactReviewListRow[];
	mutations: RowMutation[];
	/** Review hashes of rows already under the new key: nothing to write. */
	current: string[];
	/**
	 * Rows left as they are: not the author's own verified rows, deleted (a
	 * deleted row keeps its password_b64; re-sealed, it would hand the deleted
	 * review to whoever gets the new key), or not opened by the old keys.
	 */
	skipped: Array<{ reviewHash: string; reason: 'not_own' | 'unverified' | 'deleted' | 'undecryptable' }>;
}

/**
 * The author's list rows re-sealed under a new review list key: each review
 * key opened with the old key (or any of `oldKeys`), sealed under `newKey`,
 * at a newer owner_timestamp. Deleted rows stay under the key they had and
 * are reported in `skipped`.
 */
export const buildListKeyRotation = async (
	author: IdentityHandle,
	rows: readonly ContactReviewListRow[],
	oldKeys: Uint8Array | readonly Uint8Array[],
	newKey: Uint8Array,
	ownerTimestamp: number,
): Promise<ListKeyRotation> => {
	assertTimestamp(ownerTimestamp);
	assertKey(newKey, 'the new review list key');
	const old = keyList(oldKeys);
	old.forEach((key) => assertKey(key, 'an old review list key'));
	const out: ListKeyRotation = { rows: [], mutations: [], current: [], skipped: [] };
	for (const row of rows) {
		const reviewHash = String(row.review_hash);
		if (row.user_hash !== author.userHash) {
			out.skipped.push({ reviewHash, reason: 'not_own' });
			continue;
		}
		if (verifyRow('contact_review_list', row, author.signPkey).status !== 'ok') {
			out.skipped.push({ reviewHash, reason: 'unverified' });
			continue;
		}
		if (wireBool(row.deleted_flag)) {
			out.skipped.push({ reviewHash, reason: 'deleted' });
			continue;
		}
		if (await openWithAny([newKey], row.password_b64)) {
			out.current.push(reviewHash);
			continue;
		}
		const opened = await openWithAny(old, row.password_b64);
		if (!opened) {
			out.skipped.push({ reviewHash, reason: 'undecryptable' });
			continue;
		}
		const next = signed<ContactReviewListRow>(author, 'contact_review_list', {
			...listFields(row),
			password_b64: await sealReviewKey(newKey, opened.reviewKey),
			owner_timestamp: Math.max(ownerTimestamp, Number(row.owner_timestamp) + 1),
		});
		out.rows.push(next);
		out.mutations.push(rowMutation('contact_review_list', next, 'update'));
	}
	return out;
};

// --- Reading ---

export interface OpenedReview {
	reviewHash: string;
	originHash: string;
	authorHash: string;
	rating: number;
	text: string;
	place: ReviewPlace | null;
	/** [] when the review has none. Each carries the author as its `uploaderHash`, the one whose manifest a reader accepts. */
	photos: ReviewPhoto[];
	/** Always true: only contact reviews (`contact_review`) are read. */
	contactsOnly: boolean;
	/** The tip's owner_timestamp, seconds: the last edit, or the creation. */
	ownerTimestamp: number;
	/** The tip replaces an earlier revision. */
	edited: boolean;
	signHash: string;
}

export type ReviewRowInvalid =
	| 'wrong_author'
	| 'wrong_origin'
	| 'undecryptable'
	| 'malformed_content'
	| Extract<RowVerdict, { status: 'invalid' }>['reason'];

export interface RejectedReviewRow {
	relation: Relation;
	reviewHash: string;
	reason: ReviewRowInvalid;
}

export interface OpenedContactReviews {
	/** Newest first. */
	reviews: OpenedReview[];
	rejected: RejectedReviewRow[];
}

/**
 * A contact's reviews out of their list rows and the review rows, with their
 * list key. Every row must be signed by the card's sign_pkey; a list row of
 * another user, a review of another author or at another origin than its list
 * row names is rejected. Deleted reviews and deleted list rows are left out,
 * and so are review rows no list row names (an origin's other reviews). The
 * card must be the contact's verified card; one that does not verify throws.
 */
export const openContactReviews = async ({
	card,
	listRows,
	reviewRows,
	listKey,
}: {
	card: UserCardRow;
	listRows: readonly Record<string, unknown>[];
	reviewRows: readonly Record<string, unknown>[];
	listKey: Uint8Array | readonly Uint8Array[];
}): Promise<OpenedContactReviews> => {
	if (verifyUserCard(card).status !== 'verified') throw new TypeError('reviews: the author card does not verify');
	const listKeys = keyList(listKey);
	const author = card.user_hash;
	const signPkey = card.sign_pkey!;
	const rejected: RejectedReviewRow[] = [];
	const reject = (relation: RejectedReviewRow['relation'], row: Record<string, unknown>, reason: ReviewRowInvalid) =>
		rejected.push({ relation, reviewHash: String(row.review_hash), reason });

	const keys = new Map<string, { reviewKey: Uint8Array; originHash: string }>();
	for (const row of listRows) {
		if (row.user_hash !== author) {
			reject('contact_review_list', row, 'wrong_author');
			continue;
		}
		const verdict = verifyRow('contact_review_list', row, signPkey);
		if (verdict.status !== 'ok') {
			reject('contact_review_list', row, verdict.reason);
			continue;
		}
		if (wireBool(row.deleted_flag)) continue;
		const opened = await openWithAny(listKeys, row.password_b64);
		if (!opened) {
			reject('contact_review_list', row, 'undecryptable');
			continue;
		}
		keys.set(String(row.review_hash), { reviewKey: opened.reviewKey, originHash: String(row.origin_hash) });
	}

	const tips = new Map<string, Record<string, unknown>>();
	for (const row of reviewRows) {
		const listed = keys.get(String(row.review_hash));
		if (!listed) continue;
		if (row.author_hash !== author) {
			reject('contact_review', row, 'wrong_author');
			continue;
		}
		if (row.origin_hash !== listed.originHash) {
			reject('contact_review', row, 'wrong_origin');
			continue;
		}
		const verdict = verifyRow('contact_review', row, signPkey);
		if (verdict.status !== 'ok') {
			reject('contact_review', row, verdict.reason);
			continue;
		}
		const tip = tips.get(String(row.review_hash));
		if (!tip || Number(row.owner_timestamp) > Number(tip.owner_timestamp)) tips.set(String(row.review_hash), row);
	}

	// Decrypted together; rejections are recorded afterwards, in the order of the rows.
	const live = [...tips].filter(([, row]) => !wireBool(row.deleted_flag));
	const contents = await Promise.all(
		live.map(([reviewHash, row]) =>
			openReviewContent(keys.get(reviewHash)!.reviewKey, row.content_b64 as string).catch(
				(error: unknown): ReviewRowInvalid => (error instanceof ReviewContentError ? 'malformed_content' : 'undecryptable'),
			),
		),
	);
	const reviews: OpenedReview[] = [];
	live.forEach(([reviewHash, row], i) => {
		const content = contents[i];
		if (typeof content === 'string') {
			reject('contact_review', row, content);
			return;
		}
		reviews.push({
			reviewHash,
			originHash: String(row.origin_hash),
			authorHash: author,
			...content,
			photos: content.photos.map((photo) => ({ ...photo, uploaderHash: author })),
			contactsOnly: true,
			ownerTimestamp: Number(row.owner_timestamp),
			edited: row.parent_sign_hash !== null && row.parent_sign_hash !== undefined,
			signHash: String(row.sign_hash),
		});
	});
	reviews.sort((a, b) => b.ownerTimestamp - a.ownerTimestamp || (a.reviewHash < b.reviewHash ? -1 : 1));
	return { reviews, rejected };
};

/** Reviews by place: Google's place id when the review names one, else the application's place id, else the origin. */
export const groupReviewsByPlace = (reviews: readonly OpenedReview[]): Map<string, OpenedReview[]> => {
	const groups = new Map<string, OpenedReview[]>();
	for (const review of reviews) {
		const key = review.place?.googlePlaceId || review.place?.appPlaceId || review.originHash;
		const group = groups.get(key);
		if (group) group.push(review);
		else groups.set(key, [review]);
	}
	return groups;
};

// --- Failures ---

export type ReviewFailure =
	| { kind: 'rejected'; rejection: WriteRejection }
	| { kind: 'unknown'; detail?: unknown }
	| { kind: 'unavailable' | 'unverified' | 'undecryptable' | 'absent' | 'malformed' | 'mismatch'; detail?: unknown };

type Ingested = Awaited<ReturnType<Transport['ingest']>> | { kind: 'unknown'; error: unknown };

type Failed = Exclude<Ingested | StorageWrite<unknown> | StorageRead<unknown>, { kind: 'written' | 'found' | 'absent' }>;

/** A failed write (/ingest, a User Storage update) or User Storage read, as a ReviewFailure. */
const failureOf = (outcome: Failed): ReviewFailure => {
	if (outcome.kind === 'rejected') return { kind: 'rejected', rejection: outcome.rejection };
	if (outcome.kind === 'unknown') return { kind: 'unknown', detail: outcome.error };
	return { kind: outcome.kind, detail: outcome };
};

export type InviteRefusal = 'nonce_required' | 'not_invited' | 'nonce_rejected';

/**
 * The origin gate's refusals of a new review (chat Review.OriginGate), as the
 * server words them (HTTP 400, the text as the body): `nonce required` (the
 * author holds only token vouches: send the bound nonce), `not invited` (no
 * vouch chain, or an access mode the server does not know), and the refusals
 * of a nonce (`nonce_rejected`: used, expired, unknown, bound to another
 * author or origin, or its bind vouch gone).
 */
export const INVITE_REFUSALS: Readonly<Record<string, InviteRefusal>> = Object.freeze({
	'nonce required': 'nonce_required',
	'not invited': 'not_invited',
	'token already used': 'nonce_rejected',
	'token expired': 'nonce_rejected',
	'token not found': 'nonce_rejected',
	'token mismatch': 'nonce_rejected',
	'no bind vouch': 'nonce_rejected',
});

/** Which origin-gate refusal a failure (an incomplete write's `reason`) is, or null for any other failure. */
export const inviteRefusalOf = (failure: ReviewFailure | null | undefined): InviteRefusal | null => {
	if (failure?.kind !== 'rejected' || failure.rejection.kind !== 'rejected') return null;
	const { error } = failure.rejection;
	return Object.hasOwn(INVITE_REFUSALS, error) ? INVITE_REFUSALS[error] : null;
};

// --- The review list key in User Storage ---

/** The User Storage slot of the author's review list key (docs/storage-slots.md). */
export const REVIEW_LIST_KEY_SLOT = 'review_list_key';

export type ReviewListKeyRecord = {
	/** The current key, padded base64 of 32 bytes. */
	key_b64: string;
	/** Seconds since the epoch. */
	created_at: number;
	/** The key a rotation replaces, until the rotation has re-sealed every list row; null otherwise. */
	previous_key_b64: string | null;
};

export interface ReviewListKeys {
	key: Uint8Array;
	/** Set while a rotation is unfinished: list rows may still be sealed under it. */
	previous: Uint8Array | null;
	createdAt: number;
}

export type ReviewListKeyRead =
	| { kind: 'found'; keys: ReviewListKeys; row: UserStorageRow }
	| { kind: 'absent' }
	/** The slot holds something that is not a key record; nothing writes over it. */
	| { kind: 'malformed'; row: UserStorageRow | null }
	| { kind: 'unavailable' | 'unverified' | 'undecryptable'; outcome: Exclude<StorageRead<ReviewListKeyRecord>, { kind: 'found' | 'absent' }> };

const keyFromB64 = (value: unknown): Uint8Array | null => (isKey32B64(value, { padding: 'optional' }) ? toBytes(value) : null);

const keysOf = (record: unknown): ReviewListKeys | null => {
	if (!record || typeof record !== 'object') return null;
	const r = record as Partial<ReviewListKeyRecord>;
	const key = keyFromB64(r.key_b64);
	const previous = r.previous_key_b64 === null || r.previous_key_b64 === undefined ? null : keyFromB64(r.previous_key_b64);
	if (!key || (r.previous_key_b64 && !previous)) return null;
	return { key, previous, createdAt: Number(r.created_at) || 0 };
};

export const reviewListKeyRecord = (key: Uint8Array, createdAt: number, previous: Uint8Array | null = null): ReviewListKeyRecord => {
	assertKey(key, 'the review list key');
	if (previous) assertKey(previous, 'the previous review list key');
	return { key_b64: toBase64(key), created_at: createdAt, previous_key_b64: previous ? toBase64(previous) : null };
};

/** The author's review list key from User Storage, as every device of the author sees it. */
export const loadReviewListKey = async (storage: UserStorage): Promise<ReviewListKeyRead> => {
	const slot = await storage.readSlot<ReviewListKeyRecord>(REVIEW_LIST_KEY_SLOT);
	if (slot.kind === 'absent') return { kind: 'absent' };
	if (slot.kind !== 'found') return { kind: slot.kind, outcome: slot };
	const keys = keysOf(slot.value);
	return keys ? { kind: 'found', keys, row: slot.row } : { kind: 'malformed', row: slot.row };
};

export type EnsureReviewListKey = { kind: 'found'; keys: ReviewListKeys } | { kind: 'created'; keys: ReviewListKeys } | ReviewFailure;

/**
 * The stored review list key, or a new one stored first. `created` means this
 * call made it: the caller sends it to its contacts. A slot that cannot be
 * read is never replaced, and a key another device stored meanwhile is kept.
 */
export const ensureReviewListKey = async (storage: UserStorage, now: () => number = nowSeconds): Promise<EnsureReviewListKey> => {
	const loaded = await loadReviewListKey(storage);
	if (loaded.kind === 'found') return { kind: 'found', keys: loaded.keys };
	if (loaded.kind === 'malformed') return { kind: 'malformed' };
	if (loaded.kind !== 'absent') return failureOf(loaded.outcome);
	const fresh = reviewListKeyRecord(newReviewListKey(), now());
	const written = await storage.updateSlot<ReviewListKeyRecord & JsonRecord>(REVIEW_LIST_KEY_SLOT, (current) => current ?? { ...fresh });
	if (written.kind !== 'written') return failureOf(written);
	const keys = keysOf(written.value);
	if (!keys) return { kind: 'malformed' };
	return { kind: written.value.key_b64 === fresh.key_b64 ? 'created' : 'found', keys };
};

// --- Over a transport ---

export interface ReviewContext {
	transport: Pick<Transport, 'readShapeOnce' | 'ingest'>;
	/** The author, or the reader. */
	identity: IdentityHandle;
	/** The identity's own User Storage: the review list key lives there. */
	storage: UserStorage;
	sessions?: ReadSessions | null;
	/**
	 * Verified cards, shared with the rest of the application (messaging's
	 * `cards`), for reading contacts' reviews and keys. Without it every card
	 * is read from the server; with it a found card is read once, and absent
	 * or failed reads are retried. Card reads go through the cache's own
	 * transport. Sending the key always reads cards fresh, so a deleted
	 * account is never sent one.
	 */
	cards?: CardCache | null;
	now?: () => number;
	maxAttempts?: number;
}

export type ReaderContext = Pick<ReviewContext, 'transport' | 'identity' | 'sessions' | 'cards'>;

const nowOf = (ctx: Pick<ReviewContext, 'now'>) => (ctx.now ?? nowSeconds)();

const assertContext = (ctx: ReviewContext) => {
	if (ctx.storage.ownerHash !== ctx.identity.userHash) throw new TypeError('reviews: the storage belongs to another identity');
	if (ctx.sessions && ctx.sessions.userHash !== ctx.identity.userHash) throw new TypeError('reviews: the read sessions belong to another identity');
};

/**
 * The verified card of `userHash`, from the card cache when the context has
 * one. Any cache is held to the same answers as a fresh read: a rejection is
 * `unavailable`, and a card of another account is `invalid`.
 */
const readCard = async (ctx: Pick<ReviewContext, 'transport' | 'cards'>, userHash: string): Promise<CardRead> => {
	if (!ctx.cards) return readVerifiedCard(ctx.transport, userHash);
	let read: CardRead;
	try {
		read = await ctx.cards.read(userHash);
	} catch (error) {
		return { kind: 'unavailable', error };
	}
	return read.kind === 'found' && read.card.user_hash !== userHash ? { kind: 'invalid', reason: 'the cache answered with another account\'s card' } : read;
};

const quoted = (value: string) => `'${value.replace(/'/g, "''")}'`;

type Rows = { kind: 'rows'; rows: Record<string, unknown>[] } | { kind: 'unavailable'; error: unknown };

const readRows = async (ctx: Pick<ReviewContext, 'transport' | 'sessions'>, table: string, where: string): Promise<Rows> => {
	try {
		const read = () => ctx.transport.readShapeOnce<Record<string, unknown>>(table, where, { authorization: ctx.sessions?.bearer(table) ?? undefined });
		let res = await read();
		if (res.kind === 'read_session_required' && ctx.sessions && (await ctx.sessions.reopen(res.shape, table)).kind === 'opened') res = await read();
		if (res.kind !== 'rows') return { kind: 'unavailable', error: res };
		return { kind: 'rows', rows: res.rows };
	} catch (error) {
		return { kind: 'unavailable', error };
	}
};

const tryIngest = async (ctx: ReviewContext, mutations: RowMutation[], opts?: IngestOptions): Promise<Ingested> => {
	try {
		return await ctx.transport.ingest(mutations, ctx.identity.sign, opts);
	} catch (error) {
		return { kind: 'unknown', error };
	}
};

const whereOf = (relation: Relation, row: Record<string, unknown>) =>
	relation === 'contact_review'
		? `review_hash = ${quoted(String(row.review_hash))}`
		: `user_hash = ${quoted(String(row.user_hash))} AND review_hash = ${quoted(String(row.review_hash))}`;

const sameKey = (relation: Relation, a: Record<string, unknown>, b: Record<string, unknown>) =>
	a.review_hash === b.review_hash && (relation === 'contact_review' || a.user_hash === b.user_hash);

/**
 * One signed row written. A repeat of a write that was committed after all
 * (its answer lost) is refused as `exists` or `stale_timestamp`; the stored
 * row then carries our sign_hash, and that counts as written. A review insert
 * is checked against the stored row on any refusal: it passes the origin gate
 * before anything else, so its repeat is refused by the gate (`token already
 * used` for the nonce it spent, `nonce required` without one) or in words we
 * do not know. Its review_hash is the author's random id, so a stored review
 * under it by this author is our insert, in any revision (another device may
 * have edited it since), and counts as written.
 */
const writeRow = async (
	ctx: ReviewContext,
	relation: Relation,
	row: ContactReviewRow | ContactReviewListRow,
	type: 'insert' | 'update',
	opts?: IngestOptions,
): Promise<{ kind: 'written' } | Exclude<Ingested, { kind: 'written' }>> => {
	const outcome = await tryIngest(ctx, [rowMutation(relation, row, type)], opts);
	if (outcome.kind === 'written') return { kind: 'written' };
	if (outcome.kind === 'unknown') return outcome;
	const reviewInsert = relation === 'contact_review' && type === 'insert';
	if (!reviewInsert && outcome.rejection.kind !== 'exists' && outcome.rejection.kind !== 'stale_timestamp') return outcome;
	const stored = await readRows(ctx, relation, whereOf(relation, row));
	// review_hash is the author's random id: a review under it by this author is our insert, edited since or not.
	const committed = (r: Record<string, unknown>) =>
		sameKey(relation, r, row) && (reviewInsert ? ownerOf(relation, r) === ownerOf(relation, row) : r.sign_hash === row.sign_hash);
	if (stored.kind === 'rows' && stored.rows.some(committed)) return { kind: 'written' };
	return outcome;
};

export type ReviewStep = 'key' | 'review' | 'list';

export type PublishReview =
	| { kind: 'published'; review: ContactReviewRow; list: ContactReviewListRow }
	/** Resend the same rows (`built`) to finish: a repeat of what was committed counts as written. */
	| { kind: 'incomplete'; completed: ReviewStep[]; failed: ReviewStep; reason: ReviewFailure };

export interface PublishOptions {
	/**
	 * The nonce of a review write token the venue's bot bound to the author: a
	 * venue in `review_access = invite_only` admits a new review with it. Sent
	 * with the review insert only, never with the list row.
	 */
	nonce?: string;
}

/** Writes a built review: the review first, then the author's list row, each in a request of its own. */
export const publishContactsReview = async (
	ctx: ReviewContext,
	built: Pick<BuiltReview, 'review' | 'list'>,
	{ nonce }: PublishOptions = {},
): Promise<PublishReview> => {
	assertContext(ctx);
	if (nonce !== undefined) assertWriteNonce(nonce);
	if (built.review.author_hash !== ctx.identity.userHash || built.list.user_hash !== ctx.identity.userHash) {
		throw new TypeError('reviews: the review belongs to another identity than the context');
	}
	const review = await writeRow(ctx, 'contact_review', built.review, 'insert', { nonce });
	if (review.kind !== 'written') return { kind: 'incomplete', completed: [], failed: 'review', reason: failureOf(review) };
	const list = await writeRow(ctx, 'contact_review_list', built.list, 'insert');
	if (list.kind !== 'written') return { kind: 'incomplete', completed: ['review'], failed: 'list', reason: failureOf(list) };
	return { kind: 'published', review: built.review, list: built.list };
};

export type WriteContactsReview =
	| (Extract<PublishReview, { kind: 'published' }> & { listKeyCreated: boolean })
	| (Extract<PublishReview, { kind: 'incomplete' }> & { listKeyCreated: boolean; built?: BuiltReview });

/**
 * Writes a new contacts-only review at an origin: the review list key from
 * User Storage (made and stored first when the author has none), then the
 * review and its list row. With `listKeyCreated` (on an incomplete write
 * too: the key is stored even when the review is not), send the new key to
 * the author's contacts (sendReviewListKey). An incomplete write carries the
 * built rows to resend. `nonce` goes with the review insert (publishContactsReview).
 * Photos left out are none. The whole input (origin, timestamp, content) is
 * checked before the key is made.
 */
export const writeContactsReview = async (
	ctx: ReviewContext,
	input: Omit<ContactsReviewInput, 'ownerTimestamp'>,
	opts: PublishOptions = {},
): Promise<WriteContactsReview> => {
	assertContext(ctx);
	if (opts.nonce !== undefined) assertWriteNonce(opts.nonce);
	// Before the key: a first review refused here must not leave a stored key nobody is told to send.
	const review = { ...input, ownerTimestamp: nowOf(ctx) };
	assertContactsReviewInput(review);
	assertReviewContentInput(review);
	const key = await ensureReviewListKey(ctx.storage, () => nowOf(ctx));
	if (key.kind !== 'found' && key.kind !== 'created') return { kind: 'incomplete', completed: [], failed: 'key', reason: key, listKeyCreated: false };
	const listKeyCreated = key.kind === 'created';
	const built = await buildContactsReview(ctx.identity, key.keys.key, review);
	const published = await publishContactsReview(ctx, built, opts);
	if (published.kind === 'published') return { ...published, listKeyCreated };
	return { ...published, completed: ['key', ...published.completed], listKeyCreated, built };
};

export type OwnRows<T> = { kind: 'rows'; rows: T[]; unverified: Record<string, unknown>[] } | { kind: 'unavailable'; error: unknown };

/**
 * The identity's own rows of `relation`: one review's with `reviewHash`,
 * else all of them. Rows that are not the identity's or do not verify are
 * counted out in `unverified`.
 */
export const readOwnRows = async <T extends ContactReviewRow | ContactReviewListRow>(ctx: ReviewContext, relation: Relation, reviewHash?: string): Promise<OwnRows<T>> => {
	const me = ctx.identity.userHash;
	const where = reviewHash
		? whereOf(relation, { review_hash: reviewHash, user_hash: me })
		: `${relation === 'contact_review' ? 'author_hash' : 'user_hash'} = ${quoted(me)}`;
	const res = await readRows(ctx, relation, where);
	if (res.kind === 'unavailable') return res;
	const out: OwnRows<T> = { kind: 'rows', rows: [], unverified: [] };
	for (const row of res.rows) {
		// Rows outside the asked key are ignored. A review is keyed by its hash alone: another author's is counted out as unverified.
		if ((reviewHash !== undefined && row.review_hash !== reviewHash) || (relation === 'contact_review_list' && row.user_hash !== me)) continue;
		if (ownerOf(relation, row) === me && verifyRow(relation, row, ctx.identity.signPkey).status === 'ok') {
			out.rows.push({ ...row, deleted_flag: wireBool(row.deleted_flag), owner_timestamp: Number(row.owner_timestamp) } as T);
		} else {
			out.unverified.push(row);
		}
	}
	return out;
};

type OwnRead<T> = { kind: 'found'; row: T } | { kind: 'absent' } | { kind: 'unverified'; row: Record<string, unknown> } | { kind: 'unavailable'; error: unknown };

/** The identity's row of one review (readOwnRows with a review hash; the key admits one row). */
const readOwn = async <T extends ContactReviewRow | ContactReviewListRow>(ctx: ReviewContext, relation: Relation, reviewHash: string): Promise<OwnRead<T>> => {
	const res = await readOwnRows<T>(ctx, relation, reviewHash);
	if (res.kind === 'unavailable') return res;
	if (res.rows[0]) return { kind: 'found', row: res.rows[0] };
	return res.unverified[0] ? { kind: 'unverified', row: res.unverified[0] } : { kind: 'absent' };
};

export type ReviewWrite =
	| { kind: 'written'; review: ContactReviewRow }
	| { kind: 'rejected'; rejection: WriteRejection }
	| { kind: 'unknown'; detail?: unknown }
	| { kind: 'absent' | 'unavailable' | 'unverified' | 'undecryptable' | 'deleted' | 'no_list_key'; detail?: unknown };

const assertReviewHash = (reviewHash: string) => {
	if (!REVIEW_HASH.test(reviewHash)) throw new TypeError('review: review_hash must be crv_ + 128 hex');
};

/**
 * A revision built on a tip that is no longer the tip. The service checks the
 * timestamp first (`timestamp not newer`), then the chain: another device's
 * edit at an older timestamp than ours fails on parent_sign_hash
 * (chat ContactReview.Validation, validate_parent_is_current).
 */
const isStaleBase = (rejection: WriteRejection) =>
	rejection.kind === 'stale_timestamp' || (rejection.kind === 'validation' && 'parent_sign_hash' in rejection.details);

/**
 * Edits the identity's review: reads the tip and the list row, opens the
 * review key with the stored review list key, writes the new revision. A
 * stale base (another device edited meanwhile) is re-read and retried.
 * Photos: left out keeps the tip's photos (those this build reads, from a tip
 * that opens but is not a review too), `[]` removes them. Place: left out
 * removes it. The rest of the content is the change as given. A tip that does
 * not open under the review key is `undecryptable` unless photos are given.
 */
export const editReview = async (ctx: ReviewContext, reviewHash: string, change: ReviewContentInput): Promise<ReviewWrite> => {
	assertContext(ctx);
	assertReviewHash(reviewHash);
	assertReviewContentInput(change);
	const loaded = await loadReviewListKey(ctx.storage);
	if (loaded.kind !== 'found') return { kind: 'no_list_key', detail: loaded };
	const [list, tip] = await Promise.all([readOwn<ContactReviewListRow>(ctx, 'contact_review_list', reviewHash), readOwn<ContactReviewRow>(ctx, 'contact_review', reviewHash)]);
	if (list.kind !== 'found') return { kind: list.kind, detail: list };
	const opened = await openWithAny(loaded.keys.previous ? [loaded.keys.key, loaded.keys.previous] : [loaded.keys.key], list.row.password_b64);
	if (!opened) return { kind: 'undecryptable' };
	// A stale base re-reads the tip alone: the list row and the review key do not change with an edit.
	let current = tip;
	for (let attempt = 1; ; attempt++) {
		if (current.kind !== 'found') return { kind: current.kind, detail: current };
		if (current.row.deleted_flag) return { kind: 'deleted' };
		// Photos left out are the tip's, read again with each tip: those this
		// build reads, of a tip that is not a review it reads too (a rating or
		// text of a newer build); none when the content is not a JSON array.
		let photos = change.photos;
		if (photos === undefined) {
			let json: string;
			try {
				json = await openReviewJson(opened.reviewKey, current.row.content_b64 ?? '');
			} catch (error) {
				return { kind: 'undecryptable', detail: error };
			}
			photos = photosOf(contentArray(json) ?? []);
		}
		const { review } = await buildReviewEdit(ctx.identity, current.row, opened.reviewKey, {
			...change,
			photos,
			ownerTimestamp: Math.max(nowOf(ctx), current.row.owner_timestamp + 1),
		});
		const outcome = await tryIngest(ctx, [rowMutation('contact_review', review, 'update')]);
		if (outcome.kind === 'unknown') return { kind: 'unknown', detail: outcome.error };
		if (outcome.kind === 'written') return { kind: 'written', review };
		if (!isStaleBase(outcome.rejection) || attempt >= (ctx.maxAttempts ?? 3)) return { kind: 'rejected', rejection: outcome.rejection };
		current = await readOwn<ContactReviewRow>(ctx, 'contact_review', reviewHash);
	}
};

export type DeleteReview =
	| { kind: 'deleted'; review: ContactReviewRow | null; list: ContactReviewListRow | null }
	| { kind: 'incomplete'; completed: Array<'review' | 'list'>; failed: 'review' | 'list'; reason: ReviewFailure };

/**
 * Deletes the identity's review: the review revision first, then the list
 * row. Calling it again finishes an incomplete deletion; rows deleted already
 * are left alone.
 */
export const deleteReview = async (ctx: ReviewContext, reviewHash: string): Promise<DeleteReview> => {
	assertContext(ctx);
	assertReviewHash(reviewHash);
	const [current, list] = await Promise.all([readOwn<ContactReviewRow>(ctx, 'contact_review', reviewHash), readOwn<ContactReviewListRow>(ctx, 'contact_review_list', reviewHash)]);
	if (current.kind !== 'found') return { kind: 'incomplete', completed: [], failed: 'review', reason: { kind: current.kind, detail: current } };
	if (list.kind === 'unavailable' || list.kind === 'unverified') {
		return { kind: 'incomplete', completed: [], failed: 'list', reason: { kind: list.kind, detail: list } };
	}
	const listRow = list.kind === 'found' ? list.row : null;
	const ownerTimestamp = Math.max(nowOf(ctx), current.row.owner_timestamp + 1, (listRow?.owner_timestamp ?? 0) + 1);
	const built = buildReviewDeletion(ctx.identity, { review: current.row, list: listRow }, ownerTimestamp);
	const completed: Array<'review' | 'list'> = [];
	if (built.review) {
		const outcome = await writeRow(ctx, 'contact_review', built.review, 'update');
		if (outcome.kind !== 'written') return { kind: 'incomplete', completed, failed: 'review', reason: failureOf(outcome) };
		completed.push('review');
	}
	if (built.list) {
		const outcome = await writeRow(ctx, 'contact_review_list', built.list, 'update');
		if (outcome.kind !== 'written') return { kind: 'incomplete', completed, failed: 'list', reason: failureOf(outcome) };
	}
	return { kind: 'deleted', review: built.review, list: built.list };
};

// --- Key delivery ---

export type KeyDeliveryFailure =
	| Exclude<SendResult, { kind: 'sent' }>
	/** The account has no verified card on the server, or it is deleted. */
	| { kind: 'no_card'; card: CardRead };

export interface KeyDelivery {
	sent: string[];
	failed: Array<{ accountHash: string; failure: KeyDeliveryFailure }>;
}

const assertUserHashes = (hashes: readonly string[]) => {
	for (const hash of hashes) if (!isUserHash(hash)) throw new TypeError(`reviews: ${JSON.stringify(hash)} is not a user_hash`);
};

/**
 * Sends the review list key to each account as a dialog message, with the
 * dialog sending of dialogSend (the sender's dialog_keys row first when the
 * server has none). The accounts are sent to in parallel, and one failing
 * does not stop the others; `sent` and `failed` keep the order of the input.
 */
export const sendReviewListKey = async (
	ctx: Pick<ReviewContext, 'transport' | 'identity' | 'now'>,
	listKey: Uint8Array,
	accountHashes: Iterable<string>,
): Promise<KeyDelivery> => {
	const parts = reviewListKeyContent(listKey);
	const accounts = [...new Set(accountHashes)];
	assertUserHashes(accounts);
	const outcomes = await Promise.all(
		accounts.map(async (accountHash): Promise<KeyDeliveryFailure | null> => {
			// Read fresh, past any cache: a cached card may have been deleted since
			const card = await readVerifiedCard(ctx.transport, accountHash);
			if (card.kind !== 'found' || card.deleted) return { kind: 'no_card', card };
			const result = await sendMessage({ transport: ctx.transport, identity: ctx.identity, peerHash: accountHash, peerCard: card.card, parts, now: ctx.now });
			return result.kind === 'sent' ? null : result;
		}),
	);
	const delivery: KeyDelivery = { sent: [], failed: [] };
	outcomes.forEach((failure, i) => {
		if (failure) delivery.failed.push({ accountHash: accounts[i], failure });
		else delivery.sent.push(accounts[i]);
	});
	return delivery;
};

export type RotateStep = 'key' | 'rows' | 'settle';

export type RotateListKey =
	| { kind: 'rotated'; key: Uint8Array; rows: ContactReviewListRow[]; skipped: ListKeyRotation['skipped']; delivery: KeyDelivery }
	/** Call again to finish: an unfinished rotation is resumed with its key, which nobody has been sent yet. */
	| { kind: 'incomplete'; completed: RotateStep[]; failed: RotateStep; reason: ReviewFailure };

/**
 * Rotates the review list key, to leave out the contacts no longer in
 * `accountHashes`: a new key stored in User Storage with the old one beside
 * it, every own list row re-sealed under the new key, the old key dropped,
 * then the new key sent to `accountHashes`. A removed contact keeps what it
 * has read already. List rows that do not verify, and deleted ones, are left
 * as they are and reported in `skipped`.
 */
export const rotateReviewListKey = async (ctx: ReviewContext, accountHashes: Iterable<string>): Promise<RotateListKey> => {
	assertContext(ctx);
	const accounts = [...accountHashes];
	assertUserHashes(accounts);
	const incomplete = (completed: RotateStep[], failed: RotateStep, reason: ReviewFailure): RotateListKey => ({ kind: 'incomplete', completed, failed, reason });

	const loaded = await loadReviewListKey(ctx.storage);
	if (loaded.kind === 'absent' || loaded.kind === 'malformed') return incomplete([], 'key', { kind: loaded.kind });
	if (loaded.kind !== 'found') return incomplete([], 'key', failureOf(loaded.outcome));
	let newKey: Uint8Array;
	let oldKeys: Uint8Array[];
	if (loaded.keys.previous) {
		newKey = loaded.keys.key;
		oldKeys = [loaded.keys.previous];
	} else {
		newKey = newReviewListKey();
		oldKeys = [loaded.keys.key];
		const record = reviewListKeyRecord(newKey, nowOf(ctx), loaded.keys.key);
		const loadedB64 = toBase64(loaded.keys.key);
		// Another device's change since the read is kept, and this rotation stops.
		const written = await ctx.storage.updateSlot<ReviewListKeyRecord & JsonRecord>(REVIEW_LIST_KEY_SLOT, (current) =>
			current?.key_b64 === loadedB64 && !current.previous_key_b64 ? { ...record } : current);
		if (written.kind !== 'written') return incomplete([], 'key', failureOf(written));
		if (written.value?.key_b64 !== record.key_b64) return incomplete([], 'key', { kind: 'mismatch' });
	}

	// Read, re-seal, and read again until a read finds nothing left under an
	// old key: a review another device wrote with the key it loaded before step
	// one lands under the old key after our read, and clearing the previous key
	// then would leave it unreadable to the new key's holders.
	const maxAttempts = ctx.maxAttempts ?? 3;
	const rows: ContactReviewListRow[] = [];
	let skipped: ListKeyRotation['skipped'];
	for (let pass = 1; ; pass++) {
		// Unverified rows go to the builder too, which reports them in `skipped`.
		const own = await readRows(ctx, 'contact_review_list', `user_hash = ${quoted(ctx.identity.userHash)}`);
		if (own.kind === 'unavailable') return incomplete(['key'], 'rows', { kind: 'unavailable', detail: own.error });
		const rotation = await buildListKeyRotation(ctx.identity, own.rows as ContactReviewListRow[], oldKeys, newKey, nowOf(ctx));
		skipped = rotation.skipped;
		if (!rotation.mutations.length) break;
		// Rows keep arriving under the old key: the previous key stays, and a later call finishes.
		if (pass > maxAttempts) return incomplete(['key'], 'rows', { kind: 'mismatch', detail: { pending: rotation.rows.map((r) => r.review_hash) } });
		const outcome = await tryIngest(ctx, rotation.mutations);
		if (outcome.kind === 'written') rows.push(...rotation.rows);
		else if (outcome.kind === 'unknown' || outcome.rejection.kind !== 'stale_timestamp' || pass >= maxAttempts) {
			return incomplete(['key'], 'rows', failureOf(outcome));
		}
	}

	const newB64 = toBase64(newKey);
	const settled = await ctx.storage.updateSlot<ReviewListKeyRecord & JsonRecord>(REVIEW_LIST_KEY_SLOT, (current) =>
		current?.key_b64 === newB64 ? { ...current, previous_key_b64: null } : current);
	if (settled.kind !== 'written') return incomplete(['key', 'rows'], 'settle', failureOf(settled));
	if (settled.value?.key_b64 !== newB64) return incomplete(['key', 'rows'], 'settle', { kind: 'mismatch' });

	const delivery = await sendReviewListKey(ctx, newKey, accounts);
	return { kind: 'rotated', key: newKey, rows, skipped, delivery };
};

// --- A contact's side ---

type CardOrFailure = { kind: 'found'; card: UserCardRow } | { kind: 'no_card'; card: CardRead } | { kind: 'unavailable'; error: unknown };

/** The contact's verified card, or why there is none. */
const cardOrFailure = async (ctx: ReaderContext, contactHash: string): Promise<CardOrFailure> => {
	const read = await readCard(ctx, contactHash);
	if (read.kind === 'found') return { kind: 'found', card: read.card };
	return read.kind === 'unavailable' ? { kind: 'unavailable', error: read.error } : { kind: 'no_card', card: read };
};

export type ContactListKeyRead =
	/** `card` is the contact's verified card: pass it on to readContactReviews. */
	| { kind: 'found'; key: Uint8Array; card: UserCardRow }
	| { kind: 'absent' }
	| { kind: 'no_card'; card: CardRead }
	| { kind: 'unavailable'; error: unknown }
	/** The contact's dialog_keys row does not open: see `reason`. */
	| { kind: 'invalid'; reason: string };

/**
 * The review list key a contact sent the identity last, read from their
 * dialog: the contact's dialog_keys row, then their messages newest first,
 * each verified against the contact's card and opened until one carries a
 * key. A reader that already opens the dialog (dialogReader) can call
 * latestReviewListKey on its messages instead.
 */
export const readReviewListKey = async (ctx: ReaderContext, contactHash: string): Promise<ContactListKeyRead> => {
	if (!isUserHash(contactHash)) throw new TypeError('reviews: the contact must be a user_hash');
	const dialog = dialogHash(ctx.identity.userHash, contactHash);
	const scope = `dialog_hash = ${quoted(dialog)} AND sender_hash = ${quoted(contactHash)}`;
	// The card and the dialog_keys row go out together (neither read throws);
	// a failed card read is reported before a failed dialog_keys read, as if
	// they had been read one by one. The messages, a whole history, are read
	// only once the row opened a key to read them with.
	const [card, keyRows] = await Promise.all([cardOrFailure(ctx, contactHash), readRows(ctx, 'dialog_keys', scope)]);
	if (card.kind !== 'found') return card;
	if (keyRows.kind === 'unavailable') return keyRows;
	const keyRow = keyRows.rows.find((r) => r.dialog_hash === dialog && r.sender_hash === contactHash);
	if (!keyRow) return { kind: 'absent' };
	const reader = createDialogReader(ctx.identity);
	const peerKey = await reader.peerKey(contactHash, keyRow as unknown as DialogKeyRow, card.card);
	if (peerKey.status === 'deleted') return { kind: 'absent' };
	if (peerKey.status !== 'ok') return { kind: 'invalid', reason: peerKey.status === 'invalid' ? peerKey.reason : 'undecryptable' };
	const messageRows = await readRows(ctx, 'dialog_messages', scope);
	if (messageRows.kind === 'unavailable') return messageRows;
	const newestFirst = (messageRows.rows as DialogMessageRow[])
		.filter((row) => row.sender_hash === contactHash)
		.map((row) => ({ row, at: Number(row.owner_timestamp), id: row.message_id }))
		.sort(newerFirst);
	for (const { row } of newestFirst) {
		const message = await reader.openMessage(row, contactHash, { peerCard: card.card, peerMsgKey: peerKey.senderMsgKey });
		const key = message.status === 'ok' && !message.deleted ? listKeyOf(message.parts) : null;
		if (key) return { kind: 'found', key, card: card.card };
	}
	return { kind: 'absent' };
};

export type ContactReviewsRead =
	| ({ kind: 'read' } & OpenedContactReviews)
	| { kind: 'no_card'; card: CardRead }
	| { kind: 'unavailable'; error: unknown };

/**
 * A contact's contact reviews: `contact_review_list where user_hash =
 * <contact>`, then the contact reviews of each origin the list names
 * (`contact_review where origin_hash = ...`, a shape every reader of that
 * origin shares), opened with the list key. Public reviews (`review`,
 * `review_list`) are not read, even when the same list key opens them. Pass
 * the `card` readReviewListKey returned to skip reading it again.
 */
export const readContactReviews = async (
	ctx: ReaderContext,
	contactHash: string,
	listKey: Uint8Array | readonly Uint8Array[],
	{ card }: { card?: UserCardRow } = {},
): Promise<ContactReviewsRead> => {
	if (!isUserHash(contactHash)) throw new TypeError('reviews: the contact must be a user_hash');
	if (card && card.user_hash !== contactHash) throw new TypeError('reviews: the card is not the contact\'s');
	// The card and the list go out together; a failed card read is reported
	// before a failed list read, as if they had been read one by one.
	const [author, list] = await Promise.all([
		card ? ({ kind: 'found', card } as const) : cardOrFailure(ctx, contactHash),
		readRows(ctx, 'contact_review_list', `user_hash = ${quoted(contactHash)}`),
	]);
	if (author.kind !== 'found') return author;
	const authorCard = author.card;
	if (list.kind === 'unavailable') return list;
	const origins = new Set<string>();
	for (const row of list.rows) {
		// The origin goes into a where clause: only a well-formed hash does.
		if (row.user_hash === contactHash && !wireBool(row.deleted_flag) && typeof row.origin_hash === 'string' && isUserHash(row.origin_hash)) origins.add(row.origin_hash);
	}
	const reads = await Promise.all([...origins].map((origin) => readRows(ctx, 'contact_review', `origin_hash = ${quoted(origin)}`)));
	const reviewRows: Record<string, unknown>[] = [];
	for (const res of reads) {
		if (res.kind === 'unavailable') return res;
		reviewRows.push(...res.rows);
	}
	return { kind: 'read', ...(await openContactReviews({ card: authorCard, listRows: list.rows, reviewRows, listKey })) };
};
