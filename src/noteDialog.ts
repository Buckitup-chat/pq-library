// The dialog of a note to self (chat/docs/pq/reqs/pq_notes_to_self.proposed.md,
// "A note is a dialog"): the notes identity writes, the note peer only has a
// card. Everything here is the ordinary dialog protocol (./dialogs.ts) bound
// to one note: its hashes, its message key, row builders that refuse rows of
// another dialog, the writes a note allows, the deletion order, and dialogs
// whose list entry is gone.
//
// No key material is kept here. A context reads the account's AccountNotes
// each time it needs a key, so wiping AccountNotes on session close makes
// every context of that session unusable. Delivery, retries and the outbox
// belong to the application.
import type { ContentPart } from './content.js';
import { signedUserCard, wipeIdentity } from './derivedIdentity.js';
import {
	DialogRowError,
	buildDialogKeyRow,
	buildMessageRow,
	buildRevisionRow,
	decodeColumn,
	deriveSenderMsgKey,
	dialogHash,
	openDialogMessage,
	type DialogMessage,
	type DialogRowCrypto,
	type RefsMap,
	type RevisionBase,
} from './dialogs.js';
import { openIdentity, type IdentityHandle } from './identity.js';
import { isNoteId, type AccountNotes } from './notes.js';
import type { Note } from './notesList.js';
import { verifyRow, wireBool } from './rows.js';
import { toBase64 } from './signature.js';
import type { DialogKeyRow, DialogMessageRow, UserCardRow } from './types.js';

const USER_HASH = /^u_[0-9a-f]{128}$/;

export class NoteDialogError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'NoteDialogError';
	}
}

/**
 * One note's dialog: the notes identity (author) and the note peer. A
 * recovered dialog — found through the notes identity's `dialog_keys` rows,
 * with no list entry — has `noteId: null`: a note id cannot be recovered from
 * a peer hash.
 */
export interface NoteDialogContext {
	readonly noteId: string | null;
	readonly authorHash: string;
	readonly peerHash: string;
	readonly dialogHash: string;
	/** The notes identity's public signing key, a copy: what verifies every row of the note. */
	authorSignPkey(): Uint8Array;
	/** The note's sender_msg_key, a fresh copy the caller wipes after use. */
	senderMsgKey(): Uint8Array;
	/** The note peer's `crypt_pkey`; a named note only. */
	peerCryptPkey(): Uint8Array;
	/** The note peer's card, signed by the peer; a named note only. */
	peerCard(ownerTimestamp: number): UserCardRow;
}

const contextOf = (notes: AccountNotes, noteId: string | null, peerHash: string): NoteDialogContext => {
	const authorHash = notes.identity.userHash;
	const withPeer = <T>(use: (peer: ReturnType<AccountNotes['peer']>) => T): T => {
		if (noteId === null) throw new NoteDialogError('a recovered note dialog has no note id: its peer keys cannot be derived');
		const peer = notes.peer(noteId);
		try {
			return use(peer);
		} finally {
			wipeIdentity(peer);
		}
	};
	return Object.freeze({
		noteId,
		authorHash,
		peerHash,
		dialogHash: dialogHash(authorHash, peerHash),
		authorSignPkey: () => new Uint8Array(notes.identity.signPkey),
		senderMsgKey: () => {
			const { signSkey, cryptSkey } = notes.identity;
			return deriveSenderMsgKey(signSkey, cryptSkey, peerHash);
		},
		peerCryptPkey: () => withPeer((peer) => new Uint8Array(peer.cryptPkey)),
		peerCard: (ownerTimestamp: number) => withPeer((peer) => signedUserCard(peer, ownerTimestamp)),
	});
};

/** The dialog of the note `noteId`, the same on every device of the account. */
export const noteDialogContext = (notes: AccountNotes, noteId: string): NoteDialogContext => {
	if (!isNoteId(noteId)) throw new NoteDialogError('note id: 32 lowercase hex characters');
	return contextOf(notes, noteId, notes.peerHash(noteId));
};

/** The dialog with a note peer known only by its hash, from a `dialog_keys` row. */
export const recoveredNoteDialogContext = (notes: AccountNotes, peerHash: string): NoteDialogContext => {
	if (!USER_HASH.test(peerHash)) throw new NoteDialogError('peer hash: u_ and 128 lowercase hex characters');
	if (peerHash === notes.identity.userHash) throw new NoteDialogError('the notes identity is not a note peer');
	return contextOf(notes, null, peerHash);
};

/** A user hash that recoveredNoteDialogContext accepts as a note peer of `authorHash`. */
const isNotePeerHash = (peer: unknown, authorHash: string): peer is string =>
	typeof peer === 'string' && USER_HASH.test(peer) && peer !== authorHash;

/**
 * A handle on the notes identity's keys, for signing note rows and proving
 * ingest requests. It holds a copy of the keys: close it when the operation
 * ends or the session closes.
 */
export const openNotesAuthor = (notes: AccountNotes): IdentityHandle => openIdentity(notes.identity);

/** The notes identity's card under its derived name, signed by itself. */
export const notesAuthorCard = (notes: AccountNotes, ownerTimestamp: number): UserCardRow =>
	signedUserCard(notes.identity, ownerTimestamp);

const withKey = async <T>(ctx: NoteDialogContext, use: (key: Uint8Array) => Promise<T>): Promise<T> => {
	const key = ctx.senderMsgKey();
	try {
		return await use(key);
	} finally {
		key.fill(0);
	}
};

const requireNamed = (ctx: NoteDialogContext, what: string) => {
	if (ctx.noteId === null) throw new NoteDialogError(`a recovered note dialog allows reading and deletion only, not ${what}`);
};

const assertOwnMessage = (ctx: NoteDialogContext, base: RevisionBase) => {
	if (base.dialog_hash !== ctx.dialogHash) throw new NoteDialogError(`message ${base.message_id} is not in this note's dialog`);
	if (base.sender_hash !== ctx.authorHash) throw new NoteDialogError(`message ${base.message_id} is not the notes identity's`);
};

/** The notes identity's `dialog_keys` row for the note, wrapped to the note peer. Unsigned. */
export const buildNoteDialogKeyRow = async (ctx: NoteDialogContext, ownerTimestamp: number, crypto: DialogRowCrypto = {}): Promise<DialogKeyRow> => {
	requireNamed(ctx, 'publishing a dialog key');
	return withKey(ctx, (senderMsgKey) => buildDialogKeyRow({
		senderHash: ctx.authorHash,
		peerHash: ctx.peerHash,
		dialogHash: ctx.dialogHash,
		senderMsgKey,
		peerCryptPkey: ctx.peerCryptPkey(),
		ownerTimestamp,
	}, crypto));
};

export interface NoteMessageInput {
	parts: ContentPart[];
	refs: RefsMap;
	messageId?: string;
	ownerTimestamp: number;
}

/** A new message of the note, by the notes identity. Unsigned. */
export const buildNoteMessageRow = async (ctx: NoteDialogContext, input: NoteMessageInput, crypto: DialogRowCrypto = {}): Promise<DialogMessageRow> => {
	requireNamed(ctx, 'new messages');
	return withKey(ctx, (key) => buildMessageRow(key, { ...input, senderHash: ctx.authorHash, dialogHash: ctx.dialogHash }, crypto));
};

/** An edit of one of the note's messages: a new revision over its signed tip. Unsigned. */
export const buildNoteEditRow = async (
	ctx: NoteDialogContext,
	base: RevisionBase,
	change: { parts: ContentPart[]; refs: RefsMap; ownerTimestamp: number },
	crypto: DialogRowCrypto = {},
): Promise<DialogMessageRow> => {
	requireNamed(ctx, 'edits');
	assertOwnMessage(ctx, base);
	return withKey(ctx, (key) => buildRevisionRow(key, base, change, crypto));
};

/** A retraction of one of the note's messages: a signed tombstone revision. Unsigned. */
export const buildNoteRetractionRow = async (
	ctx: NoteDialogContext,
	base: RevisionBase,
	change: { refs: RefsMap; ownerTimestamp: number },
	crypto: DialogRowCrypto = {},
): Promise<DialogMessageRow> => {
	assertOwnMessage(ctx, base);
	return withKey(ctx, (key) => buildRevisionRow(key, base, { deleted: true, ...change }, crypto));
};

/**
 * The note's `dialog_keys` row with `deleted_flag` set: the stored row's
 * columns, binary ones as padded base64, and a newer `owner_timestamp`.
 * Unsigned.
 */
export const buildNoteDialogKeyDeletion = (ctx: NoteDialogContext, base: Record<string, unknown>, ownerTimestamp: number): DialogKeyRow => {
	if (base.dialog_hash !== ctx.dialogHash || base.sender_hash !== ctx.authorHash || base.peer_hash !== ctx.peerHash) {
		throw new NoteDialogError('the dialog_keys row is not the notes identity\'s key for this note');
	}
	if (!Number.isSafeInteger(ownerTimestamp) || ownerTimestamp <= Number(base.owner_timestamp)) {
		throw new DialogRowError(`owner_timestamp ${ownerTimestamp} is not newer than the stored row's ${base.owner_timestamp}`);
	}
	const binary = (column: string) => {
		const value = base[column];
		if (typeof value !== 'string' || !value) throw new NoteDialogError(`the dialog_keys row has no ${column}`);
		return toBase64(decodeColumn(value));
	};
	return {
		dialog_hash: ctx.dialogHash,
		sender_hash: ctx.authorHash,
		peer_hash: ctx.peerHash,
		peer_kem_wrap_key_b64: binary('peer_kem_wrap_key_b64'),
		peer_wrapped_msg_key_b64: binary('peer_wrapped_msg_key_b64'),
		owner_timestamp: ownerTimestamp,
		deleted_flag: true,
		sign_b64: null,
	};
};

/**
 * A message row of the note, verified and decrypted. Only the notes identity
 * writes in a note: a row by the peer is `wrong_sender`.
 */
export const openNoteMessage = (
	ctx: NoteDialogContext,
	row: DialogMessageRow | Record<string, unknown>,
	authorCard: UserCardRow | Record<string, unknown> | null | undefined,
): Promise<DialogMessage> => {
	if (row.sender_hash !== ctx.authorHash) return Promise.resolve({ status: 'invalid', reason: 'wrong_sender' });
	return withKey(ctx, (senderMsgKey) => openDialogMessage(row, { me: ctx.authorHash, peerHash: ctx.peerHash, senderCard: authorCard, senderMsgKey }));
};

export type NoteWriteRefusal =
	/** Receipts are never written in a note: the peer never reads. */
	| 'receipt'
	/** Not a relation a note writes. */
	| 'not_a_note_relation'
	| 'wrong_dialog'
	| 'wrong_author'
	| 'wrong_peer'
	/** A card of neither the notes identity nor this note's peer. */
	| 'wrong_card'
	/** A recovered dialog takes only deletions: no card, and no row without `deleted_flag`. */
	| 'recovered_note';

export type NoteWriteCheck = { ok: true; signer: string } | { ok: false; reason: NoteWriteRefusal };

/**
 * Whether a row may be written for the note, and which identity signs it and
 * proves the request. Cards are signed by their own identity: the peer signs
 * only its card. Every other row is the notes identity's, never the account's.
 *
 * A note's attachments are files as in any dialog, uploaded by the notes
 * identity: its manifest (`files`) and chunk rows (`file_chunks`) name it as
 * `uploader_hash`. They carry no dialog hash; what ties a file to the note is
 * the note's message that carries it, and a reader holds the manifest and
 * chunks to that message's sender.
 *
 * A recovered dialog takes the same rows as a named one, with one rule for
 * every relation: only a row with `deleted_flag` set — a retraction, a
 * deleted dialog key, a withdrawn reaction, a deleted file. A card or a chunk
 * is never a deletion, so a recovered dialog takes none. A row of the wrong
 * dialog or author is refused for that reason first.
 */
export const checkNoteWrite = (ctx: NoteDialogContext, relation: string, row: Record<string, unknown>): NoteWriteCheck => {
	const refuse = (reason: NoteWriteRefusal): NoteWriteCheck => ({ ok: false, reason });
	const author: NoteWriteCheck = ctx.noteId === null && !wireBool(row.deleted_flag) ? refuse('recovered_note') : { ok: true, signer: ctx.authorHash };
	switch (relation) {
		case 'user_cards':
			if (row.user_hash !== ctx.authorHash && row.user_hash !== ctx.peerHash) return refuse('wrong_card');
			if (ctx.noteId === null) return refuse('recovered_note');
			return { ok: true, signer: row.user_hash as string };
		case 'dialog_keys':
			if (row.dialog_hash !== ctx.dialogHash) return refuse('wrong_dialog');
			if (row.sender_hash !== ctx.authorHash) return refuse('wrong_author');
			if (row.peer_hash !== ctx.peerHash) return refuse('wrong_peer');
			return author;
		case 'dialog_messages':
			if (row.dialog_hash !== ctx.dialogHash) return refuse('wrong_dialog');
			if (row.sender_hash !== ctx.authorHash) return refuse('wrong_author');
			return author;
		case 'dialog_message_reactions':
			if (row.dialog_hash !== ctx.dialogHash) return refuse('wrong_dialog');
			if (row.reactor_hash !== ctx.authorHash) return refuse('wrong_author');
			return author;
		case 'files':
		case 'file_chunks':
			if (row.uploader_hash !== ctx.authorHash) return refuse('wrong_author');
			return author;
		case 'dialog_message_receipts':
			return refuse('receipt');
		default:
			return refuse('not_a_note_relation');
	}
};

/**
 * The note's messages as the server holds them. `complete` is the adapter's
 * statement that `tips` is the current tip of every message of the dialog,
 * from a read of the server's rows that has caught up; anything less is
 * `incomplete`.
 */
export type NoteMessagesEvidence =
	| { status: 'complete'; tips: ReadonlyArray<Record<string, unknown>> }
	| { status: 'incomplete' };

/** The notes identity's `dialog_keys` row for the note, from a read that has caught up. */
export type NoteDialogKeyEvidence =
	| { status: 'found'; row: Record<string, unknown> }
	| { status: 'absent' }
	| { status: 'unknown' };

/** The note's list entry, from a verified read of the notes slot (notesList). */
export type NoteListEntryEvidence = { status: 'listed' } | { status: 'absent' } | { status: 'unknown' };

/** What the application knows of the note. Rows are verified here against the notes identity's key. */
export interface NoteDeletionState {
	messages: NoteMessagesEvidence;
	dialogKey: NoteDialogKeyEvidence;
	/** Always `absent` for a recovered dialog. */
	listEntry: NoteListEntryEvidence;
}

export type NoteDeletionPlan =
	/** Retract these messages; build each with buildNoteRetractionRow at dispatch. */
	| { phase: 'retract_messages'; messages: RevisionBase[] }
	/** Every message is retracted: mark the dialog key deleted (buildNoteDialogKeyDeletion). */
	| { phase: 'delete_dialog_key'; dialogKey: Record<string, unknown> }
	/** The dialog is deleted: remove the list entry (notesList planRemoveNote). */
	| { phase: 'remove_list_entry'; noteId: string }
	| { phase: 'done' }
	/** Part of the state is not known: nothing may be deleted until it is read. */
	| { phase: 'blocked'; missing: Array<'messages' | 'dialog_key' | 'list_entry'> }
	/** A row of the state is not a verified row of this note: nothing may be deleted on it. */
	| { phase: 'invalid'; reason: string };

/**
 * The next phase of deleting a note, from the current state: retract every
 * message, then mark the dialog key deleted, then remove the list entry.
 *
 * No phase is planned on partial or unverified evidence. Every row must be the
 * notes identity's row of this dialog with a valid signature, message tips
 * must be one per message, and the messages, the dialog key and the list
 * entry must all be known; otherwise the plan is `invalid` or `blocked`.
 * Each phase starts only once the previous one shows in the state, so a
 * deletion interrupted anywhere resumes by planning again. The list entry is
 * removed last: removing it alone is not a deletion.
 */
export const planNoteDeletion = (ctx: NoteDialogContext, state: NoteDeletionState): NoteDeletionPlan => {
	const signPkey = ctx.authorSignPkey();
	const missing: Array<'messages' | 'dialog_key' | 'list_entry'> = [];

	const tips = state.messages.status === 'complete' ? state.messages.tips : [];
	const seen = new Set<unknown>();
	for (const tip of tips) {
		const id = tip.message_id;
		if (tip.dialog_hash !== ctx.dialogHash) return { phase: 'invalid', reason: `message ${id} is not in this note's dialog` };
		if (tip.sender_hash !== ctx.authorHash) return { phase: 'invalid', reason: `message ${id} is not the notes identity's` };
		if (seen.has(id)) return { phase: 'invalid', reason: `message ${id} has more than one tip` };
		seen.add(id);
		if (verifyRow('dialog_messages', tip, signPkey).status !== 'ok') return { phase: 'invalid', reason: `message ${id} does not verify` };
	}
	if (state.messages.status !== 'complete') missing.push('messages');

	const key = state.dialogKey.status === 'found' ? state.dialogKey.row : null;
	if (key) {
		if (key.dialog_hash !== ctx.dialogHash || key.sender_hash !== ctx.authorHash || key.peer_hash !== ctx.peerHash) {
			return { phase: 'invalid', reason: 'the dialog_keys row is not the notes identity\'s key for this note' };
		}
		if (verifyRow('dialog_keys', key, signPkey).status !== 'ok') return { phase: 'invalid', reason: 'the dialog_keys row does not verify' };
	}
	if (state.dialogKey.status === 'unknown') missing.push('dialog_key');

	if (state.listEntry.status === 'listed' && ctx.noteId === null) return { phase: 'invalid', reason: 'a recovered note dialog has no list entry' };
	if (state.listEntry.status === 'unknown') missing.push('list_entry');
	if (missing.length) return { phase: 'blocked', missing };

	const live = tips.filter((m) => !wireBool(m.deleted_flag)) as unknown as RevisionBase[];
	if (live.length) return { phase: 'retract_messages', messages: live };
	if (key && !wireBool(key.deleted_flag)) return { phase: 'delete_dialog_key', dialogKey: key };
	if (state.listEntry.status === 'listed') return { phase: 'remove_list_entry', noteId: ctx.noteId! };
	return { phase: 'done' };
};

export type NoteDialogEntry =
	| {
		kind: 'named';
		note: Note;
		peerHash: string;
		dialogHash: string;
		/** `deleted`: a deletion stopped before removing the entry. `none`: nothing written yet. */
		dialogKey: 'present' | 'deleted' | 'none';
	}
	| {
		kind: 'recovered';
		peerHash: string;
		dialogHash: string;
	};

export interface NoteDialogDirectory {
	/** Named notes in list order, then recovered dialogs by peer hash. */
	entries: NoteDialogEntry[];
	/**
	 * Rows that are not verified `dialog_keys` rows of the notes identity for a
	 * valid peer: every recovered entry's peer hash opens with recoveredNoteDialogContext.
	 */
	ignored: Record<string, unknown>[];
}

/**
 * The notes of an account: the list's entries with their dialogs, and the
 * dialogs the notes identity keeps that have no entry — recovered, unnamed.
 * `keyRows` are the notes identity's `dialog_keys` rows as read; each is
 * verified here against the notes identity's key.
 *
 * A recovered dialog stays unnamed: its note id is not derivable from the
 * peer hash, and a new entry would mint a new id, which is another dialog.
 * It can be read and deleted. A deleted dialog key without an entry is a
 * finished deletion and is not listed.
 */
export const noteDialogDirectory = (notes: AccountNotes, listed: readonly Note[], keyRows: readonly Record<string, unknown>[]): NoteDialogDirectory => {
	const author = notes.identity;
	const ignored: Record<string, unknown>[] = [];
	const latest = new Map<string, Record<string, unknown>>();
	for (const row of keyRows) {
		const peer = row.peer_hash;
		const valid = isNotePeerHash(peer, author.userHash)
			&& row.sender_hash === author.userHash
			&& row.dialog_hash === dialogHash(author.userHash, peer)
			&& verifyRow('dialog_keys', row, author.signPkey).status === 'ok';
		if (!valid) {
			ignored.push(row);
			continue;
		}
		const known = latest.get(peer);
		if (!known || Number(row.owner_timestamp) > Number(known.owner_timestamp)) latest.set(peer, row);
	}

	const entries: NoteDialogEntry[] = [];
	const named = new Set<string>();
	for (const note of listed) {
		const peerHash = notes.peerHash(note.id);
		named.add(peerHash);
		const key = latest.get(peerHash);
		entries.push({
			kind: 'named',
			note,
			peerHash,
			dialogHash: dialogHash(author.userHash, peerHash),
			dialogKey: !key ? 'none' : wireBool(key.deleted_flag) ? 'deleted' : 'present',
		});
	}
	const recovered = [...latest.entries()]
		.filter(([peer, row]) => !named.has(peer) && !wireBool(row.deleted_flag))
		.map(([peerHash]) => peerHash)
		.sort();
	for (const peerHash of recovered) entries.push({ kind: 'recovered', peerHash, dialogHash: dialogHash(author.userHash, peerHash) });
	return { entries, ignored };
};
