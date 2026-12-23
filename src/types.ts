// Row types for Electric-synced tables, mirroring the backend schema
// (chat repo: priv/repo/migrations, frontend legacy: src/utils/db/schemaV4.sql).
// Only server-side columns — local sync bookkeeping (modified_columns,
// sent_to_server, created_at, updated_at) does not exist in this layer.

export interface UserCardRow {
	user_hash: string;
	sign_pkey: string | null;
	crypt_pkey: string | null;
	crypt_cert: string | null;
	contact_pkey: string | null;
	contact_cert: string | null;
	name: string;
	deleted_flag: boolean;
	owner_timestamp: number | null;
	sign_b64: string | null;
	[key: string]: unknown;
}

// Exactly the server schema (chat: lib/chat/data/schemas/user_storage.ex).
// No `version`, no `hash_b64` — those were client inventions; comparing a
// synthetic local counter against Electric rows silently preferred stale
// local data (third-party review, finding 4). Local-only metadata lives in
// src/lib/data/userStorage.ts, never in this row type.
export interface UserStorageRow {
	user_hash: string;
	uuid: string;
	value_b64: string | null;
	deleted_flag: boolean;
	parent_sign_hash: string | null;
	sign_hash: string | null;
	owner_timestamp: number | null;
	sign_b64: string | null;
	[key: string]: unknown;
}

export interface DialogKeyRow {
	dialog_hash: string;
	sender_hash: string;
	peer_hash: string | null;
	peer_kem_wrap_key_b64: string | null;
	peer_wrapped_msg_key_b64: string | null;
	owner_timestamp: number | null;
	deleted_flag: boolean;
	sign_b64: string | null;
	[key: string]: unknown;
}

export interface DialogMessageRow {
	message_id: string;
	dialog_hash: string;
	sender_hash: string;
	content_b64: string | null;
	deleted_flag: boolean;
	refs_map_b64: string | null;
	parent_sign_hash: string | null;
	owner_timestamp: number;
	sign_b64: string | null;
	sign_hash: string | null;
	[key: string]: unknown;
}

export interface DialogMessageVersionRow {
	message_id: string;
	sign_hash: string;
	dialog_hash: string;
	sender_hash: string;
	content_b64: string | null;
	deleted_flag: boolean;
	refs_map_b64: string | null;
	parent_sign_hash: string | null;
	owner_timestamp: number;
	sign_b64: string | null;
	[key: string]: unknown;
}

export interface DialogMessageReactionRow {
	reaction_hash: string;
	dialog_hash: string;
	message_id: string;
	message_sign_hash: string | null;
	reactor_hash: string;
	type_b64: string | null;
	deleted_flag: boolean;
	owner_timestamp: number;
	sign_b64: string | null;
	[key: string]: unknown;
}

export interface DialogMessageReceiptRow {
	receipt_hash: string;
	dialog_hash: string;
	message_id: string;
	peer_hash: string;
	type: string | null;
	message_sign_hash: string | null;
	owner_timestamp: number;
	sign_b64: string | null;
	[key: string]: unknown;
}

export type ModerationMode = 'none' | 'post' | 'pre';

export interface OriginRow {
	origin_hash: string;
	owner_hash: string;
	owner_cert: string | null;
	name: string;
	moderation_mode: ModerationMode;
	deleted_flag: boolean;
	owner_timestamp: number;
	sign_b64: string | null;
	sign_hash: string | null;
	[key: string]: unknown;
}

export interface OriginSettingRow {
	origin_hash: string;
	key: string;
	value: string;
	deleted_flag: boolean;
	owner_timestamp: number;
	sign_b64: string | null;
	[key: string]: unknown;
}

// chat: lib/chat/data/schemas/file.ex. A file's manifest: one row per
// committed upload. The service's delete changeset sets deleted_flag,
// chunk_sign_hashes, owner_timestamp and sign_b64, and the row stays as a
// tombstone. A peer-sync upsert with a newer owner_timestamp rewrites every
// column but file_id and uploader_hash.
export interface FileRow {
	file_id: string;
	uploader_hash: string;
	total_size: number;
	chunk_size: number;
	chunk_count: number;
	/** Base64 SHA3-512 of each chunk's raw signature bytes, by index. */
	chunk_sign_hashes: string[];
	owner_timestamp: number;
	deleted_flag: boolean;
	sign_b64: string | null;
	[key: string]: unknown;
}

// chat: lib/chat/data/schemas/contact_review.ex. A review only the author's
// contacts read: content_b64 is the content JSON sealed under the review's own
// key. review_hash is `crv_` + 128 hex; author_hash and origin_hash never change.
export interface ContactReviewRow {
	review_hash: string;
	origin_hash: string;
	author_hash: string;
	content_b64: string | null;
	deleted_flag: boolean;
	parent_sign_hash: string | null;
	owner_timestamp: number;
	sign_b64: string | null;
	sign_hash: string | null;
	[key: string]: unknown;
}

// chat: lib/chat/data/schemas/contact_review_list.ex. One row per contact
// review of its author: password_b64 is the review's key sealed under the
// author's review list key. No moderation proofs.
export interface ContactReviewListRow {
	user_hash: string;
	review_hash: string;
	origin_hash: string;
	password_b64: string | null;
	deleted_flag: boolean;
	owner_timestamp: number;
	sign_b64: string | null;
	sign_hash: string | null;
	[key: string]: unknown;
}

/** Per-row outcome of POST /ingest_each. */
export interface IngestRowResult {
	index: number;
	/**
	 * 'exists' is the server's own idempotency verdict on a PK conflict:
	 * `conflicted: false` means the stored row already carries our exact
	 * fields (a safe retry), `true` means a different revision is there.
	 */
	status: 'ok' | 'error' | 'exists';
	txid?: number;
	conflicted?: boolean;
	error?: string;
	details?: Record<string, string[]>;
}
