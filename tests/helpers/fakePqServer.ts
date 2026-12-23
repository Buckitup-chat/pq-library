import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from '@noble/hashes/utils';
import { createTransport, type Mutation } from '@buckitup/pq-client/transport';
import { generateIdentityKeys, openIdentity, type IdentityHandle } from '@buckitup/pq-client/identity';
import { rowMutation, SIGNABLE, toBase64Url, toBytes, verifyRow, wireBool } from '@buckitup/pq-client/rows';
import { userHashOf, verifyUserCard } from '@buckitup/pq-client/verifyCard';
import type { UserCardRow } from '@buckitup/pq-client/types';

type Row = Record<string, unknown>;

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
	new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
const text = (status: number, body: string) => new Response(body, { status, headers: { 'content-type': 'text/plain' } });

/** A review write token nonce as chat makes them (ReviewBot.TokenCreator.generate_nonce): 24 random bytes, base64url unpadded. */
export const writeNonce = (): string => toBase64Url(randomBytes(24));

/** A request predicate for hold/fault: an /ingest carrying a row of `relation`. */
export const isIngestOf = (relation: string) => (path: string, body: Row | null): boolean =>
	path === '/ingest' && Array.isArray(body?.mutations) && body.mutations.some((m: Mutation) => (m.syncMetadata as Row | undefined)?.relation === relation);

const KEYS: Record<string, string[]> = {
	user_cards: ['user_hash'],
	user_storage: ['user_hash', 'uuid'],
	vouch_tokens: ['kind', 'issuer_hash', 'subject_hash'],
	origins: ['origin_hash'],
	origin_settings: ['origin_hash', 'key'],
	contact_review: ['review_hash'],
	contact_review_list: ['user_hash', 'review_hash'],
	dialog_keys: ['dialog_hash', 'sender_hash'],
	dialog_messages: ['message_id'],
	files: ['file_id'],
};

// The columns an update may change; the rest of the stored row stands. Every chat schema casts a fixed set
// (@update_fields); only files is modelled here so far: File.delete_changeset casts these.
const UPDATE_FIELDS: Record<string, readonly string[]> = {
	files: ['deleted_flag', 'chunk_sign_hashes', 'owner_timestamp', 'sign_b64'],
};

const VERSIONED = new Set(['user_storage', 'dialog_messages']);

const SHAPE_NAMES: Record<string, string> = {
	user_cards: 'user_card',
	vouch_tokens: 'vouch_token',
	user_storage: 'user_storage',
	origins: 'origin',
	origin_settings: 'origin_setting',
	contact_review: 'contact_review',
	contact_review_list: 'contact_review_list',
	dialog_keys: 'dialog_keys',
	dialog_messages: 'dialog_messages',
	files: 'file',
};

const UNGATED_SHAPES = new Set(['user_card', 'vouch_token']);

const keyOf = (relation: string, row: Row) => KEYS[relation].map((k) => String(row[k])).join('|');
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const sameBinary = (a: unknown, b: unknown) =>
	typeof a === 'string' && typeof b === 'string' && a.replace(/=+$/, '') === b.replace(/=+$/, '');

class Refusal {
	constructor(readonly response: () => Response, readonly row: Row) {}
}

const refuse = (status: number, body: Row) => new Refusal(() => json(status, body), body);
const refuseText = (message: string) => new Refusal(() => text(400, message), { error: message });
const validation = (details: Record<string, string[]>) => refuse(422, { error: 'validation_failed', details });

export type FaultMode = 'before-commit' | 'after-commit';

export interface FakePqServerOptions {
	trust?: { readers: Set<string> };
	/** How long a live shape request waits for a change before answering up-to-date with nothing. */
	liveWaitMs?: number;
}

export interface ReviewToken {
	userHash: string | null;
	originHash: string;
	/** The review the token admitted (linked in that insert's transaction). */
	reviewHash: string | null;
	deleted: boolean;
	/** The bind vouch `origins.<oh>.reviews.write.<nonce_hash>` from the bot to the author is live, and so is the bot's chain from the origin. */
	bindVouch: boolean;
}

export interface FakePqServer {
	transport: ReturnType<typeof createTransport>;
	tables: Map<string, Map<string, Row>>;
	requests: Array<{ path: string; body: Row | null; authorization: string | null }>;
	pendingReviews: Set<string>;
	hold(match: (path: string, body: Row | null) => boolean): () => void;
	fault(match: (path: string, body: Row | null) => boolean, mode: FaultMode): void;
	/** Refuse every write proved by this identity, as the access gate refuses one with no vouch chain. */
	deny(userHash: string): void;
	/**
	 * The origin gate's view of review write tokens (chat review_write_tokens
	 * and the bind vouch the token's bot issued), by plaintext nonce. Tests
	 * may change a token to model it used, expired or unbound.
	 */
	reviewTokens: Map<string, ReviewToken>;
	/** A direct vouch from the origin for review writing (`origins.<oh>.reviews.write.<x>`, not a token kind). */
	invite(originHash: string, authorHash: string): void;
	/** A review write token bound to the author by the origin's bot, with its live bind vouch; returns the nonce. */
	bindReviewToken(originHash: string, authorHash: string): string;
	/** The /ingest requests carrying a row of `relation` (isIngestOf), in order. */
	ingestsOf(relation: string): FakePqServer['requests'];
	rows(table: string): Row[];
	fetch: typeof fetch;
}

interface LogEntry {
	seq: number;
	table: string;
	key: string;
	operation: 'insert' | 'update';
	value: Row;
}

const WHERE_TERM = /^(\w+)\s*(?:=\s*('(?:[^']|'')*')|IN\s*\((.*)\))$/i;
const QUOTED = /'((?:[^']|'')*)'/g;

/** The where clauses the SDK sends: col = 'v', col IN ('a', 'b'), n=n. */
const whereMatcher = (where: string): ((row: Row) => boolean) => {
	const terms = where.split(' AND ').map((c) => c.trim()).filter((c) => !/^\d+=\d+$/.test(c)).map((c) => {
		const m = WHERE_TERM.exec(c);
		if (!m) throw new Error(`fake server cannot parse where: ${c}`);
		const values = [...(m[2] ?? m[3]).matchAll(QUOTED)].map((q) => q[1].replace(/''/g, "'"));
		return { col: m[1], values: new Set(values) };
	});
	return (row) => terms.every(({ col, values }) => values.has(String(row[col])));
};

const timeoutError = () => new DOMException('The operation timed out.', 'TimeoutError');

export function createFakePqServer(options: FakePqServerOptions = {}): FakePqServer {
	const tables = new Map<string, Map<string, Row>>(Object.keys(KEYS).map((t) => [t, new Map()]));
	const challenges = new Map<string, string>();
	const sessions = new Map<string, string>();
	const requests: FakePqServer['requests'] = [];
	const pendingReviews = new Set<string>();
	const holds: Array<{ match: (path: string, body: Row | null) => boolean; gate: Promise<void> }> = [];
	const faults: Array<{ match: (path: string, body: Row | null) => boolean; mode: FaultMode }> = [];
	const denied = new Set<string>();
	const reviewTokens = new Map<string, ReviewToken>();
	const invited = new Set<string>();

	const reviewAccess = (originHash: unknown) => {
		const setting = tables.get('origin_settings')!.get(`${originHash}|review_access`);
		return setting && !wireBool(setting.deleted_flag) ? String(setting.value) : 'open';
	};

	/**
	 * chat Review.OriginGate for a review insert, the vouch chains summed up as
	 * invite() (a direct vouch) and a token's bindVouch: in invite_only the
	 * author needs a direct vouch, a nonce or to be the origin, and one whose
	 * only access is a token vouch gets `nonce required`; a nonce, in any
	 * mode, must name a live, unused token bound to this author and origin.
	 */
	const reviewGate = (row: Row, nonce: string | null): Refusal | null => {
		const origin = String(row.origin_hash);
		const author = String(row.author_hash);
		const access = reviewAccess(origin);
		if (access !== 'open') {
			if (access !== 'invite_only') return refuseText('not invited');
			if (author !== origin && nonce === null && !invited.has(`${origin}|${author}`)) {
				const tokenOnly = [...reviewTokens.values()].some((t) => t.bindVouch && t.userHash === author && t.originHash === origin);
				return refuseText(tokenOnly ? 'nonce required' : 'not invited');
			}
		}
		if (nonce === null) return null;
		const token = reviewTokens.get(nonce);
		if (!token) return refuseText('token not found');
		if (token.reviewHash !== null) return refuseText('token already used');
		if (token.deleted) return refuseText('token expired');
		if (token.userHash !== author || token.originHash !== origin) return refuseText('token mismatch');
		if (!token.bindVouch) return refuseText('no bind vouch');
		return null;
	};

	const log: LogEntry[] = [];
	const staged: Omit<LogEntry, 'seq'>[] = [];
	const waiters = new Set<() => void>();
	const liveWaitMs = options.liveWaitMs ?? 250;
	let seq = 0;
	let n = 0;
	let txid = 1000;

	/** The rows written since the last commit go on the shape log. */
	const commit = () => {
		for (const entry of staged.splice(0)) log.push({ seq: ++seq, ...entry });
		for (const wake of [...waiters]) wake();
	};

	const card = (userHash: unknown) => tables.get('user_cards')!.get(String(userHash)) as UserCardRow | undefined;
	const pkeyOf = (userHash: unknown) => card(userHash)?.sign_pkey ?? null;
	const signedBy = (relation: string, row: Row, userHash: unknown) => {
		const pkey = pkeyOf(userHash);
		return !!pkey && verifyRow(relation, row, pkey).status === 'ok';
	};
	const proves = (challenge: string, signature: string, pkey: string | null) =>
		!!pkey && ml_dsa87.verify(fromB64(signature), new TextEncoder().encode(challenge), toBytes(pkey));

	const proverFor = (relation: string, type: string, row: Row, existing: Row | undefined, original: Row): Array<string | null> => {
		switch (relation) {
			// chat File.Validation.file_allowed: an update's prover is original.uploader_hash, as the client claims it;
			// the signature check against the stored uploader keeps another identity from deleting.
			case 'files': return type === 'insert' ? [pkeyOf(row.uploader_hash)] : [pkeyOf(original.uploader_hash)];
			case 'user_cards': return [String(row.sign_pkey)];
			case 'user_storage': return [pkeyOf(row.user_hash)];
			case 'vouch_tokens': return [pkeyOf(row.issuer_hash)];
			case 'dialog_keys':
			case 'dialog_messages': return [pkeyOf(row.sender_hash)];
			case 'origins': return type === 'insert' ? [pkeyOf(row.origin_hash)] : [pkeyOf(existing?.owner_hash)];
			case 'origin_settings': {
				const origin = tables.get('origins')!.get(String(row.origin_hash));
				return [pkeyOf(row.origin_hash), pkeyOf(origin?.owner_hash)];
			}
			case 'contact_review': return type === 'insert' ? [pkeyOf(row.author_hash)] : [pkeyOf(existing?.author_hash)];
			case 'contact_review_list': return [pkeyOf(row.user_hash)];
			default: return [];
		}
	};

	const check = (relation: string, type: string, row: Row, existing: Row | undefined): Refusal | null => {
		if (!VERSIONED.has(relation) && type === 'update' && existing && Number(row.owner_timestamp) <= Number(existing.owner_timestamp)) {
			return validation({ owner_timestamp: ['timestamp not newer'] });
		}
		const badSignature = () => validation({ sign_b64: ['invalid signature: invalid_signature'] });
		switch (relation) {
			case 'user_cards':
				return verifyUserCard(row as UserCardRow).status === 'verified' ? null : badSignature();
			case 'user_storage':
				return signedBy(relation, row, row.user_hash) ? null : badSignature();
			case 'vouch_tokens':
				return signedBy(relation, row, row.issuer_hash) ? null : badSignature();
			case 'dialog_keys':
				return signedBy(relation, row, row.sender_hash) ? null : badSignature();
			case 'dialog_messages':
				if (!tables.get('dialog_keys')!.has(`${row.dialog_hash}|${row.sender_hash}`)) return refuseText('dialog_key required before posting to dialog');
				return signedBy(relation, row, row.sender_hash) ? null : badSignature();
			case 'origins': {
				if (!['none', 'post', 'pre'].includes(String(row.moderation_mode))) return validation({ moderation_mode: ['is invalid'] });
				if (type === 'insert') {
					const venue = pkeyOf(row.origin_hash);
					const owner = pkeyOf(row.owner_hash);
					if (!venue || !owner || !ml_dsa87.verify(toBytes(String(row.owner_cert)), toBytes(venue), toBytes(owner))) {
						return validation({ owner_cert: ['invalid owner certificate'] });
					}
					return signedBy(relation, row, row.origin_hash) ? null : badSignature();
				}
				return signedBy(relation, row, row.origin_hash) || signedBy(relation, row, existing?.owner_hash) ? null : badSignature();
			}
			case 'origin_settings': {
				if (!tables.get('origins')!.has(String(row.origin_hash))) return refuseText('Invalid operation');
				if (row.key === 'review_access' && !['open', 'invite_only'].includes(String(row.value))) return validation({ value: ['is invalid'] });
				if (row.key === 'review_token_ttl_days') {
					const days = Number(row.value);
					if (!/^\d+$/.test(String(row.value)) || days < 1 || days > 365) return validation({ value: ['must be an integer in 1..365'] });
				}
				const owner = tables.get('origins')!.get(String(row.origin_hash))?.owner_hash;
				if (type === 'insert') return signedBy(relation, row, row.origin_hash) ? null : badSignature();
				return signedBy(relation, row, row.origin_hash) || signedBy(relation, row, owner) ? null : badSignature();
			}
			// chat ContactReview.Validation and ContactReviewList.Validation; never moderated.
			case 'contact_review': {
				if (!tables.get('origins')!.has(String(row.origin_hash))) return validation({ origin_hash: ['origin does not exist'] });
				if (type === 'insert' && existing) {
					for (const field of ['author_hash', 'origin_hash']) if (row[field] !== existing[field]) return validation({ [field]: ['cannot change'] });
				}
				if (type === 'update' && existing && row.parent_sign_hash !== existing.sign_hash) return validation({ parent_sign_hash: ['does not match current version'] });
				return signedBy(relation, row, row.author_hash) ? null : badSignature();
			}
			// chat File.Validation.file_validate: the signature over the whole row under the stored uploader's key.
			// On update row.uploader_hash is the stored one: it is not in UPDATE_FIELDS.files. The insert's check that
			// every chunk is stored (file_pre_apply_insert) is not modelled.
			case 'files':
				return signedBy(relation, row, row.uploader_hash) ? null : badSignature();
			case 'contact_review_list': {
				const review = tables.get('contact_review')!.get(String(row.review_hash));
				if (!review) return validation({ review_hash: ['contact review does not exist'] });
				if (row.user_hash !== review.author_hash) return validation({ user_hash: ["does not match the review's author"] });
				if (row.origin_hash !== review.origin_hash) return validation({ origin_hash: ["does not match the review's origin"] });
				return signedBy(relation, row, row.user_hash) ? null : badSignature();
			}
			default:
				return refuseText(`unknown relation ${relation}`);
		}
	};

	const apply = (m: Mutation, challenge: string, signature: string, nonce: string | null): Refusal | null => {
		const relation = String((m.syncMetadata as Row).relation);
		const table = tables.get(relation);
		if (!table) return refuseText(`unknown relation ${relation}`);
		const type = String(m.type);
		let incoming = { ...((type === 'insert' ? m.modified : m.changes) as Row) };
		const original = (type === 'insert' ? {} : m.original ?? {}) as Row;
		// Phoenix.Sync.Writer finds an update's row by the primary key in `original` alone.
		if (type === 'update' && KEYS[relation].some((k) => original[k] === undefined)) {
			return refuseText('Operation data is missing required primary keys');
		}
		const key = keyOf(relation, type === 'insert' ? incoming : original);
		const existing = table.get(key);
		if (type === 'update' && !existing) return refuseText('Invalid operation');
		const updatable = type === 'update' ? UPDATE_FIELDS[relation] : undefined;
		if (updatable) incoming = Object.fromEntries(updatable.filter((f) => f in incoming).map((f) => [f, incoming[f]]));
		const row = type === 'insert' ? incoming : { ...existing, ...incoming };
		const prover = proverFor(relation, type, row, existing, original).find((pkey) => proves(challenge, signature, pkey));
		if (!prover) return refuseText('Invalid operation');
		if (denied.has(userHashOf(toBytes(prover)))) return refuse(403, { error: 'not_in_trust_chain', max_depth: 7 });
		if (relation === 'contact_review' && type === 'insert') {
			const gated = reviewGate(row, nonce);
			if (gated) return gated;
		}
		if (relation === 'origins' && type === 'update' && pendingReviews.has(String(row.origin_hash))) {
			return refuseText('Cannot modify origin while reviews are pending moderation');
		}
		const refusal = check(relation, type, row, existing);
		if (refusal) return refusal;
		if (VERSIONED.has(relation) && existing) {
			if (Number(row.owner_timestamp) <= Number(existing.owner_timestamp)) return validation({ owner_timestamp: ['timestamp not newer'] });
			row.parent_sign_hash = existing.sign_hash;
		}
		if (type === 'insert' && existing) {
			const fingerprint = (r: Row) => (r.sign_hash !== undefined && r.sign_hash !== null ? r.sign_hash : r.sign_b64);
			const conflicted = VERSIONED.has(relation) ? fingerprint(existing) !== fingerprint(row) : !sameBinary(existing.sign_b64, row.sign_b64);
			return refuse(409, { status: 'exists', conflicted });
		}
		const stored: Row = {};
		for (const field of [...Object.keys(SIGNABLE[relation]), 'sign_b64', ...(row.sign_hash !== undefined ? ['sign_hash'] : [])]) stored[field] = row[field];
		table.set(key, stored);
		// Review.Validation.link_token_if_nonce, in the insert's transaction: the gate passed only a live, unused token.
		if (relation === 'contact_review' && type === 'insert' && nonce !== null) reviewTokens.get(nonce)!.reviewHash = String(row.review_hash);
		staged.push({ table: relation, key, operation: type === 'insert' ? 'insert' : 'update', value: stored });
		return null;
	};

	const takeChallenge = (auth: Row | undefined) => {
		const challenge = challenges.get(String(auth?.challenge_id));
		challenges.delete(String(auth?.challenge_id));
		return challenge;
	};

	/** Electric's log: the snapshot at offset -1, then the changes past an offset, long-polled when live. */
	const shapeLog = async (table: string, url: URL, signal: AbortSignal | null | undefined) => {
		const match = whereMatcher(url.searchParams.get('where') ?? '');
		const offset = url.searchParams.get('offset') ?? '-1';
		const handle = url.searchParams.get('handle') ?? `h${++n}`;
		const answer = (messages: Row[]) =>
			json(200, [...messages, { headers: { control: 'up-to-date' } }], { 'electric-handle': handle, 'electric-offset': `${seq}_0`, 'electric-up-to-date': '' });
		if (offset === '-1') {
			const rows = [...tables.get(table)!.values()].filter(match);
			return answer(rows.map((row) => ({ key: keyOf(table, row), value: onWire(table, row), headers: { operation: 'insert' } })));
		}
		const from = Number(offset.split('_')[0]);
		const since = () =>
			log.filter((e) => e.seq > from && e.table === table && match(e.value)).map((e) => ({ key: e.key, value: onWire(table, e.value), headers: { operation: e.operation } }));
		if (!since().length && url.searchParams.get('live') === 'true') {
			await new Promise<void>((resolve, reject) => {
				const done = () => {
					clearTimeout(timer);
					waiters.delete(wake);
					signal?.removeEventListener('abort', abort);
				};
				const wake = () => since().length && (done(), resolve());
				const abort = () => (done(), reject(signal?.reason ?? new DOMException('aborted', 'AbortError')));
				const timer = setTimeout(() => (done(), resolve()), liveWaitMs);
				waiters.add(wake);
				signal?.addEventListener('abort', abort, { once: true });
			});
		}
		return answer(since());
	};

	const onWire = (table: string, row: Row): Row => {
		const out: Row = {};
		for (const [k, v] of Object.entries(row)) {
			const binary = SIGNABLE[table]?.[k] === 'binary' || k === 'sign_b64';
			out[k] = typeof v === 'boolean' ? (v ? 't' : 'f') : binary && typeof v === 'string' ? v.replace(/=+$/, '') : typeof v === 'number' ? String(v) : v;
		}
		return out;
	};

	const takeFault = (path: string, body: Row | null) => {
		const index = faults.findIndex((f) => f.match(path, body));
		return index >= 0 ? faults.splice(index, 1)[0].mode : null;
	};

	const fetchImpl = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
		if (init?.signal?.aborted) throw init.signal.reason ?? new DOMException('aborted', 'AbortError');
		const url = new URL(String(input));
		const path = url.pathname.replace('/electric/v1', '');
		const body = init?.body ? (JSON.parse(String(init.body)) as Row) : null;
		const authorization = new Headers(init?.headers).get('authorization');
		requests.push({ path, body, authorization });
		for (const h of holds) if (h.match(path, body)) await h.gate;
		const fault = takeFault(path, body);
		if (fault === 'before-commit') throw timeoutError();
		if (path === '/challenge') {
			const id = `c${++n}`;
			challenges.set(id, Array.from(randomBytes(32), (b) => b.toString(16).padStart(2, '0')).join(''));
			return json(200, { challenge_id: id, challenge: challenges.get(id), expires_in: 60 });
		}
		if (path === '/device_identity') return json(200, { device_id: 'Server_test_example', admin: null, sync_bot: null });
		if (path === '/read_session') {
			const shape = String(body?.shape);
			if (!Object.values(SHAPE_NAMES).includes(shape)) return json(400, { error: 'unknown_shape' });
			const challenge = takeChallenge(body ?? undefined);
			if (!challenge) return json(401, { error: 'Invalid or expired challenge' });
			if (!card(body?.user_hash)) return json(401, { error: 'unknown_user' });
			if (!proves(challenge, String(body?.signature), pkeyOf(body?.user_hash))) return json(401, { error: 'invalid_signature' });
			if (!options.trust?.readers.has(String(body?.user_hash))) return json(403, { error: 'not_in_trust_chain', max_depth: 7 });
			const token = `t${++n}`;
			sessions.set(token, shape);
			return json(200, { token, shape, expires_in: 300 });
		}
		if (path === '/shapes') {
			const table = url.searchParams.get('table')!;
			const shape = SHAPE_NAMES[table];
			if (options.trust && !UNGATED_SHAPES.has(shape)) {
				const token = authorization?.startsWith('Bearer ') ? authorization.slice(7) : null;
				if (!token || sessions.get(token) !== shape) return json(401, { error: 'read_session_required', shape });
			}
			return shapeLog(table, url, init?.signal);
		}
		const auth = body?.auth as Row | undefined;
		const challenge = takeChallenge(auth);
		if (!challenge) return json(401, { error: 'Invalid or expired challenge' });
		const mutations = (body?.mutations ?? []) as Mutation[];
		// IngestPop.context: a string `auth.nonce` holds for the whole request.
		const nonce = typeof auth?.nonce === 'string' ? auth.nonce : null;
		if (path === '/ingest') {
			const snapshot = new Map([...tables].map(([t, m]) => [t, new Map(m)]));
			const tokenSnapshot = [...reviewTokens.values()].map((t) => [t, { ...t }] as const);
			for (const m of mutations) {
				const refusal = apply(m, challenge, String(auth?.signature), nonce);
				if (refusal) {
					for (const [t, m2] of snapshot) tables.set(t, m2);
					for (const [t, before] of tokenSnapshot) Object.assign(t, before);
					staged.length = 0;
					return refusal.response();
				}
			}
			commit();
			if (fault === 'after-commit') throw timeoutError();
			return json(200, { txid: ++txid });
		}
		if (path === '/ingest_each') {
			const results = mutations.map((m, index) => {
				const refusal = apply(m, challenge, String(auth?.signature), nonce);
				commit();
				if (!refusal) return { index, status: 'ok', txid: ++txid };
				return 'status' in refusal.row ? { index, ...refusal.row } : { index, status: 'error', ...refusal.row };
			});
			if (fault === 'after-commit') throw timeoutError();
			const failed = results.filter((r) => r.status === 'error');
			const gated = failed.every((r) => (r as Row).error === 'not_in_trust_chain');
			return json(!failed.length ? 200 : gated ? 403 : 422, { results });
		}
		return json(404, { error: 'not found' });
	}) as typeof fetch;

	return {
		transport: createTransport({ baseUrl: 'https://fake.example/electric/v1', fetch: fetchImpl }),
		tables,
		requests,
		pendingReviews,
		fetch: fetchImpl,
		hold(match) {
			let release!: () => void;
			const gate = new Promise<void>((r) => (release = r));
			const entry = { match, gate };
			holds.push(entry);
			return () => {
				holds.splice(holds.indexOf(entry), 1);
				release();
			};
		},
		fault(match, mode) {
			faults.push({ match, mode });
		},
		reviewTokens,
		invite(originHash, authorHash) {
			invited.add(`${originHash}|${authorHash}`);
		},
		bindReviewToken(originHash, authorHash) {
			const nonce = writeNonce();
			reviewTokens.set(nonce, { userHash: authorHash, originHash, reviewHash: null, deleted: false, bindVouch: true });
			return nonce;
		},
		deny(userHash) {
			denied.add(userHash);
		},
		ingestsOf: (relation) => requests.filter((r) => isIngestOf(relation)(r.path, r.body)),
		rows:(table) => [...(tables.get(table)?.values() ?? [])],
	};
}

/** A fresh identity whose card the server has stored. */
export const identityOn = async (server: FakePqServer, name: string): Promise<IdentityHandle> => {
	const me = openIdentity(generateIdentityKeys());
	const outcome = await server.transport.ingest([rowMutation('user_cards', me.userCard({ name, ownerTimestamp: 1 }))], me.sign);
	if (outcome.kind !== 'written') throw new Error(`${name}'s card was not written: ${JSON.stringify(outcome)}`);
	return me;
};
