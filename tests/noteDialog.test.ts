// @buckitup/pq-client/noteDialog: a note's dialog between the notes identity
// and the note peer (pq_notes_to_self.proposed.md, "A note is a dialog").
import { describe, it, expect } from 'vitest';
import { accountNotes } from '@buckitup/pq-client/notes';
import { deriveSenderMsgKey, dialogHash, newMessageId, unwrapSenderMsgKey } from '@buckitup/pq-client/dialogs';
import { verifyRow } from '@buckitup/pq-client/rows';
import { verifyUserCard } from '@buckitup/pq-client/verifyCard';
import {
	NoteDialogError,
	buildNoteDialogKeyDeletion,
	buildNoteDialogKeyRow,
	buildNoteEditRow,
	buildNoteMessageRow,
	buildNoteRetractionRow,
	checkNoteWrite,
	noteDialogContext,
	noteDialogDirectory,
	notesAuthorCard,
	openNoteMessage,
	openNotesAuthor,
	planNoteDeletion,
	recoveredNoteDialogContext,
	type NoteDialogContext,
} from '@buckitup/pq-client/noteDialog';
import type { Note } from '@buckitup/pq-client/notesList';
import { makeTestIdentity } from './helpers/signedFixtures';

const fixed = makeTestIdentity(1);
const account = { signSkey: fixed.signSkey, cryptSkey: fixed.kemSkey };
const NOTE = '00112233445566778899aabbccddeeff';
const OTHER = 'ffeeddccbbaa99887766554433221100';
const notes = accountNotes(account);
const ctx = noteDialogContext(notes, NOTE);
const author = openNotesAuthor(notes);
const authorCard = notesAuthorCard(notes, 1);
const text = (t: string) => [{ kind: 'text' as const, text: t }];

const signedMessage = async (context: NoteDialogContext, words: string, ownerTimestamp = 10) =>
	author.signRow('dialog_messages', await buildNoteMessageRow(context, { parts: text(words), refs: {}, messageId: newMessageId(), ownerTimestamp }));

describe('a note dialog context', () => {
	it('is the dialog of the notes identity and the note peer, with the key every device derives', () => {
		const again = noteDialogContext(accountNotes(account), NOTE);
		expect(ctx.noteId).toBe(NOTE);
		expect(ctx.authorHash).toBe(notes.identity.userHash);
		expect(ctx.peerHash).toBe(notes.peerHash(NOTE));
		expect(ctx.dialogHash).toBe(dialogHash(notes.identity.userHash, notes.peerHash(NOTE)));
		expect([again.authorHash, again.peerHash, again.dialogHash]).toEqual([ctx.authorHash, ctx.peerHash, ctx.dialogHash]);
		expect(ctx.senderMsgKey()).toEqual(deriveSenderMsgKey(notes.identity.signSkey, notes.identity.cryptSkey, ctx.peerHash));
		expect(again.senderMsgKey()).toEqual(ctx.senderMsgKey());
	});

	it('differs for another note and another account', () => {
		const other = noteDialogContext(notes, OTHER);
		const otherAccount = noteDialogContext(accountNotes({ signSkey: makeTestIdentity(2).signSkey, cryptSkey: makeTestIdentity(2).kemSkey }), NOTE);
		expect(new Set([ctx.dialogHash, other.dialogHash, otherAccount.dialogHash]).size).toBe(3);
		expect(other.senderMsgKey()).not.toEqual(ctx.senderMsgKey());
		expect(() => noteDialogContext(notes, 'note-1')).toThrow(NoteDialogError);
	});

	it('hands out a fresh key copy, and nothing once the account\'s notes are wiped', () => {
		const own = accountNotes(account);
		const context = noteDialogContext(own, NOTE);
		const key = context.senderMsgKey();
		key.fill(0);
		expect(context.senderMsgKey().some((b) => b !== 0)).toBe(true);
		own.wipe();
		expect(() => context.senderMsgKey()).toThrow(/wiped/);
		expect(() => context.peerCard(1)).toThrow(/wiped/);
	});

	it('publishes cards that verify: the notes identity\'s and the note peer\'s, each signed by itself', () => {
		const peerCard = ctx.peerCard(5);
		expect(peerCard.user_hash).toBe(ctx.peerHash);
		expect(verifyUserCard(peerCard).status).toBe('verified');
		expect(authorCard.user_hash).toBe(ctx.authorHash);
		expect(verifyUserCard(authorCard).status).toBe('verified');
	});
});

describe('note rows', () => {
	it('wraps the note\'s key to the note peer in a dialog_keys row signed by the notes identity', async () => {
		const row = author.signRow('dialog_keys', await buildNoteDialogKeyRow(ctx, 3));
		expect(row).toMatchObject({ dialog_hash: ctx.dialogHash, sender_hash: ctx.authorHash, peer_hash: ctx.peerHash, deleted_flag: false });
		expect(verifyRow('dialog_keys', row, author.signPkey).status).toBe('ok');
		const peer = notes.peer(NOTE);
		expect(await unwrapSenderMsgKey(peer.cryptSkey, row.peer_kem_wrap_key_b64!, row.peer_wrapped_msg_key_b64!)).toEqual(ctx.senderMsgKey());
	});

	it('writes, edits and retracts a message that any device of the account opens', async () => {
		const message = await signedMessage(ctx, 'buy milk');
		const elsewhere = noteDialogContext(accountNotes(account), NOTE);
		expect(await openNoteMessage(elsewhere, message, authorCard)).toMatchObject({ status: 'ok', parts: text('buy milk'), deleted: false });

		const edit = author.signRow('dialog_messages', await buildNoteEditRow(ctx, message, { parts: text('buy oat milk'), refs: {}, ownerTimestamp: 11 }));
		expect(edit.parent_sign_hash).toBe(message.sign_hash);
		expect(await openNoteMessage(elsewhere, edit, authorCard)).toMatchObject({ status: 'ok', parts: text('buy oat milk') });

		const retraction = author.signRow('dialog_messages', await buildNoteRetractionRow(ctx, edit, { refs: {}, ownerTimestamp: 12 }));
		expect(retraction).toMatchObject({ deleted_flag: true, content_b64: null, parent_sign_hash: edit.sign_hash });
		expect(await openNoteMessage(elsewhere, retraction, authorCard)).toMatchObject({ status: 'ok', parts: [], deleted: true });
	});

	it('refuses a message of the peer, of another note, or a revision of another dialog\'s message', async () => {
		const message = await signedMessage(ctx, 'mine');
		expect(await openNoteMessage(ctx, { ...message, sender_hash: ctx.peerHash }, authorCard)).toEqual({ status: 'invalid', reason: 'wrong_sender' });
		const other = noteDialogContext(notes, OTHER);
		expect(await openNoteMessage(other, message, authorCard)).toEqual({ status: 'invalid', reason: 'wrong_dialog' });
		await expect(buildNoteEditRow(other, message, { parts: text('x'), refs: {}, ownerTimestamp: 20 })).rejects.toThrow(NoteDialogError);
		await expect(buildNoteRetractionRow(other, message, { refs: {}, ownerTimestamp: 20 })).rejects.toThrow(NoteDialogError);
	});

	it('marks the dialog key deleted with the stored row\'s columns and a newer timestamp', async () => {
		const stored = author.signRow('dialog_keys', await buildNoteDialogKeyRow(ctx, 3));
		const asRead = { ...stored, peer_kem_wrap_key_b64: stored.peer_kem_wrap_key_b64!.replace(/=+$/, '') };
		const deletion = author.signRow('dialog_keys', buildNoteDialogKeyDeletion(ctx, asRead, 4));
		expect(deletion).toMatchObject({
			deleted_flag: true,
			owner_timestamp: 4,
			peer_kem_wrap_key_b64: stored.peer_kem_wrap_key_b64,
			peer_wrapped_msg_key_b64: stored.peer_wrapped_msg_key_b64,
		});
		expect(verifyRow('dialog_keys', deletion, author.signPkey).status).toBe('ok');
		expect(() => buildNoteDialogKeyDeletion(ctx, stored, 3)).toThrow(/not newer/);
		expect(() => buildNoteDialogKeyDeletion(noteDialogContext(notes, OTHER), stored, 4)).toThrow(NoteDialogError);
	});
});

describe('note writes', () => {
	const key = { dialog_hash: ctx.dialogHash, sender_hash: ctx.authorHash, peer_hash: ctx.peerHash, deleted_flag: false };
	const message = { dialog_hash: ctx.dialogHash, sender_hash: ctx.authorHash, deleted_flag: false };

	it('are signed by the notes identity, except the peer\'s own card', () => {
		expect(checkNoteWrite(ctx, 'user_cards', { user_hash: ctx.authorHash })).toEqual({ ok: true, signer: ctx.authorHash });
		expect(checkNoteWrite(ctx, 'user_cards', { user_hash: ctx.peerHash })).toEqual({ ok: true, signer: ctx.peerHash });
		expect(checkNoteWrite(ctx, 'dialog_keys', key)).toEqual({ ok: true, signer: ctx.authorHash });
		expect(checkNoteWrite(ctx, 'dialog_messages', message)).toEqual({ ok: true, signer: ctx.authorHash });
		expect(checkNoteWrite(ctx, 'dialog_message_reactions', { dialog_hash: ctx.dialogHash, reactor_hash: ctx.authorHash }))
			.toEqual({ ok: true, signer: ctx.authorHash });
	});

	it('include files the notes identity uploads, and no file of another uploader', () => {
		const manifest = { file_id: 'f_1', uploader_hash: ctx.authorHash, deleted_flag: false };
		const chunk = { file_id: 'f_1', chunk_index: 0, uploader_hash: ctx.authorHash };
		expect(checkNoteWrite(ctx, 'files', manifest)).toEqual({ ok: true, signer: ctx.authorHash });
		expect(checkNoteWrite(ctx, 'file_chunks', chunk)).toEqual({ ok: true, signer: ctx.authorHash });
		for (const uploader of [fixed.userHash, ctx.peerHash, undefined]) {
			expect(checkNoteWrite(ctx, 'files', { ...manifest, uploader_hash: uploader })).toEqual({ ok: false, reason: 'wrong_author' });
			expect(checkNoteWrite(ctx, 'file_chunks', { ...chunk, uploader_hash: uploader })).toEqual({ ok: false, reason: 'wrong_author' });
		}
	});

	it('never include receipts, rows of the account or the peer, other dialogs, or other relations', () => {
		const account = fixed.userHash;
		const refused = (relation: string, row: Record<string, unknown>) => checkNoteWrite(ctx, relation, row);
		expect(refused('dialog_message_receipts', { dialog_hash: ctx.dialogHash })).toEqual({ ok: false, reason: 'receipt' });
		expect(refused('user_cards', { user_hash: account })).toEqual({ ok: false, reason: 'wrong_card' });
		expect(refused('dialog_messages', { ...message, sender_hash: account })).toEqual({ ok: false, reason: 'wrong_author' });
		expect(refused('dialog_messages', { ...message, sender_hash: ctx.peerHash })).toEqual({ ok: false, reason: 'wrong_author' });
		expect(refused('dialog_message_reactions', { dialog_hash: ctx.dialogHash, reactor_hash: account })).toEqual({ ok: false, reason: 'wrong_author' });
		expect(refused('dialog_keys', { ...key, sender_hash: ctx.peerHash })).toEqual({ ok: false, reason: 'wrong_author' });
		expect(refused('dialog_keys', { ...key, peer_hash: account })).toEqual({ ok: false, reason: 'wrong_peer' });
		expect(refused('dialog_messages', { ...message, dialog_hash: noteDialogContext(notes, OTHER).dialogHash })).toEqual({ ok: false, reason: 'wrong_dialog' });
		expect(refused('user_storage', { user_hash: ctx.authorHash })).toEqual({ ok: false, reason: 'not_a_note_relation' });
	});

	it('in a recovered dialog are deletions only', async () => {
		const recovered = recoveredNoteDialogContext(notes, ctx.peerHash);
		expect(recovered).toMatchObject({ noteId: null, dialogHash: ctx.dialogHash, peerHash: ctx.peerHash });
		expect(recovered.senderMsgKey()).toEqual(ctx.senderMsgKey());
		expect(checkNoteWrite(recovered, 'dialog_messages', message)).toEqual({ ok: false, reason: 'recovered_note' });
		expect(checkNoteWrite(recovered, 'dialog_messages', { ...message, deleted_flag: true })).toEqual({ ok: true, signer: ctx.authorHash });
		expect(checkNoteWrite(recovered, 'dialog_keys', { ...key, deleted_flag: true })).toEqual({ ok: true, signer: ctx.authorHash });
		await expect(buildNoteMessageRow(recovered, { parts: text('x'), refs: {}, ownerTimestamp: 1 })).rejects.toThrow(/recovered/);
		await expect(buildNoteDialogKeyRow(recovered, 1)).rejects.toThrow(/recovered/);
		expect(() => recovered.peerCard(1)).toThrow(/note id/);
		const tip = await signedMessage(ctx, 'old');
		expect(await openNoteMessage(recovered, tip, authorCard)).toMatchObject({ status: 'ok', parts: text('old') });
		expect((await buildNoteRetractionRow(recovered, tip, { refs: {}, ownerTimestamp: 30 })).deleted_flag).toBe(true);
		expect(() => recoveredNoteDialogContext(notes, notes.identity.userHash)).toThrow(NoteDialogError);
		expect(() => recoveredNoteDialogContext(notes, 'u_1')).toThrow(NoteDialogError);
	});

	it('in a recovered dialog follow one rule for every relation: deletions only, and no cards', () => {
		const recovered = recoveredNoteDialogContext(notes, ctx.peerHash);
		const reaction = { dialog_hash: ctx.dialogHash, reactor_hash: ctx.authorHash, deleted_flag: false };
		const manifest = { file_id: 'f_1', uploader_hash: ctx.authorHash, deleted_flag: false };
		const rows: Array<[string, Record<string, unknown>]> = [['dialog_keys', key], ['dialog_messages', message], ['dialog_message_reactions', reaction], ['files', manifest]];
		for (const [relation, row] of rows) {
			expect(checkNoteWrite(recovered, relation, row)).toEqual({ ok: false, reason: 'recovered_note' });
			expect(checkNoteWrite(recovered, relation, { ...row, deleted_flag: 'true' })).toEqual({ ok: true, signer: ctx.authorHash });
			expect(checkNoteWrite(ctx, relation, row)).toEqual({ ok: true, signer: ctx.authorHash });
		}
		expect(checkNoteWrite(recovered, 'user_cards', { user_hash: ctx.peerHash })).toEqual({ ok: false, reason: 'recovered_note' });
		expect(checkNoteWrite(recovered, 'user_cards', { user_hash: ctx.authorHash })).toEqual({ ok: false, reason: 'recovered_note' });
		expect(checkNoteWrite(recovered, 'user_cards', { user_hash: fixed.userHash })).toEqual({ ok: false, reason: 'wrong_card' });
		expect(checkNoteWrite(recovered, 'dialog_messages', { ...message, sender_hash: fixed.userHash, deleted_flag: true })).toEqual({ ok: false, reason: 'wrong_author' });
		expect(checkNoteWrite(recovered, 'dialog_message_reactions', { ...reaction, reactor_hash: fixed.userHash, deleted_flag: true })).toEqual({ ok: false, reason: 'wrong_author' });
		expect(checkNoteWrite(recovered, 'dialog_message_receipts', { dialog_hash: ctx.dialogHash })).toEqual({ ok: false, reason: 'receipt' });
		expect(checkNoteWrite(recovered, 'file_chunks', { file_id: 'f_1', chunk_index: 0, uploader_hash: ctx.authorHash }))
			.toEqual({ ok: false, reason: 'recovered_note' });
		expect(checkNoteWrite(recovered, 'files', { ...manifest, uploader_hash: fixed.userHash, deleted_flag: true })).toEqual({ ok: false, reason: 'wrong_author' });
	});
});

describe('deleting a note', () => {
	const complete = (tips: Record<string, unknown>[]) => ({ status: 'complete' as const, tips });
	const found = (row: Record<string, unknown>) => ({ status: 'found' as const, row });
	const ABSENT = { status: 'absent' as const };
	const LISTED = { status: 'listed' as const };
	const UNKNOWN = { status: 'unknown' as const };
	const retract = async (tip: Record<string, unknown>, ownerTimestamp = 20) =>
		author.signRow('dialog_messages', await buildNoteRetractionRow(ctx, tip as never, { refs: {}, ownerTimestamp }));
	const liveKey = async () => author.signRow('dialog_keys', await buildNoteDialogKeyRow(ctx, 3));

	it('retracts every message, then deletes the dialog key, then removes the list entry', async () => {
		const a = await signedMessage(ctx, 'a');
		const b = await signedMessage(ctx, 'b');
		const gone = await retract(await signedMessage(ctx, 'c'));
		const key = await liveKey();
		const deletedKey = author.signRow('dialog_keys', buildNoteDialogKeyDeletion(ctx, key, 4));
		expect(planNoteDeletion(ctx, { messages: complete([a, gone, b]), dialogKey: found(key), listEntry: LISTED }))
			.toEqual({ phase: 'retract_messages', messages: [a, b] });
		const aGone = await retract(a);
		expect(planNoteDeletion(ctx, { messages: complete([aGone, gone, b]), dialogKey: found(key), listEntry: LISTED }))
			.toEqual({ phase: 'retract_messages', messages: [b] });
		expect(planNoteDeletion(ctx, { messages: complete([aGone, gone, await retract(b)]), dialogKey: found(key), listEntry: LISTED }))
			.toEqual({ phase: 'delete_dialog_key', dialogKey: key });
		expect(planNoteDeletion(ctx, { messages: complete([gone]), dialogKey: found(deletedKey), listEntry: LISTED })).toEqual({ phase: 'remove_list_entry', noteId: NOTE });
		expect(planNoteDeletion(ctx, { messages: complete([gone]), dialogKey: found(deletedKey), listEntry: ABSENT })).toEqual({ phase: 'done' });
	});

	it('skips what was never written, and keeps the list entry until the dialog is deleted', async () => {
		expect(planNoteDeletion(ctx, { messages: complete([]), dialogKey: ABSENT, listEntry: LISTED })).toEqual({ phase: 'remove_list_entry', noteId: NOTE });
		expect(planNoteDeletion(ctx, { messages: complete([await signedMessage(ctx, 'x')]), dialogKey: ABSENT, listEntry: LISTED }).phase).toBe('retract_messages');
		expect(planNoteDeletion(ctx, { messages: complete([]), dialogKey: found(await liveKey()), listEntry: ABSENT }).phase).toBe('delete_dialog_key');
	});

	it('plans no step on incomplete or unknown evidence', async () => {
		const live = complete([await signedMessage(ctx, 'x')]);
		expect(planNoteDeletion(ctx, { messages: { status: 'incomplete' }, dialogKey: ABSENT, listEntry: LISTED })).toEqual({ phase: 'blocked', missing: ['messages'] });
		expect(planNoteDeletion(ctx, { messages: live, dialogKey: UNKNOWN, listEntry: LISTED })).toEqual({ phase: 'blocked', missing: ['dialog_key'] });
		expect(planNoteDeletion(ctx, { messages: complete([]), dialogKey: ABSENT, listEntry: UNKNOWN })).toEqual({ phase: 'blocked', missing: ['list_entry'] });
		expect(planNoteDeletion(ctx, { messages: { status: 'incomplete' }, dialogKey: UNKNOWN, listEntry: UNKNOWN }))
			.toEqual({ phase: 'blocked', missing: ['messages', 'dialog_key', 'list_entry'] });
	});

	it('plans no step on a row that does not verify, is of another dialog or author, or repeats a message', async () => {
		const message = await signedMessage(ctx, 'x');
		const key = await liveKey();
		const other = noteDialogContext(notes, OTHER);
		const invalid = (state: Parameters<typeof planNoteDeletion>[1]) => planNoteDeletion(ctx, state).phase;
		expect(invalid({ messages: complete([{ ...message, deleted_flag: true }]), dialogKey: found(key), listEntry: LISTED })).toBe('invalid');
		expect(invalid({ messages: complete([message]), dialogKey: found({ ...key, deleted_flag: true }), listEntry: LISTED })).toBe('invalid');
		expect(invalid({ messages: complete([message, await retract(message)]), dialogKey: found(key), listEntry: LISTED })).toBe('invalid');
		expect(invalid({ messages: complete([await signedMessage(other, 'y')]), dialogKey: ABSENT, listEntry: LISTED })).toBe('invalid');
		expect(invalid({ messages: complete([{ ...message, sender_hash: ctx.peerHash }]), dialogKey: ABSENT, listEntry: LISTED })).toBe('invalid');
		expect(invalid({ messages: complete([]), dialogKey: found({ ...key, peer_hash: other.peerHash }), listEntry: LISTED })).toBe('invalid');
		expect(invalid({ messages: { status: 'incomplete' }, dialogKey: found({ ...key, owner_timestamp: 9 }), listEntry: UNKNOWN })).toBe('invalid');
	});

	it('deletes a recovered dialog without a list entry', async () => {
		const recovered = recoveredNoteDialogContext(notes, ctx.peerHash);
		const key = await liveKey();
		expect(planNoteDeletion(recovered, { messages: complete([]), dialogKey: found(key), listEntry: ABSENT }).phase).toBe('delete_dialog_key');
		expect(planNoteDeletion(recovered, { messages: complete([]), dialogKey: found(author.signRow('dialog_keys', buildNoteDialogKeyDeletion(ctx, key, 4))), listEntry: ABSENT }))
			.toEqual({ phase: 'done' });
		expect(planNoteDeletion(recovered, { messages: complete([]), dialogKey: ABSENT, listEntry: LISTED }).phase).toBe('invalid');
	});
});

describe('the directory of note dialogs', () => {
	const listed: Note[] = [{ id: NOTE, name: 'Groceries', createdAt: 1 }, { id: OTHER, name: 'Ideas', createdAt: 2 }];
	const keyOf = async (noteId: string, ownerTimestamp: number) => author.signRow('dialog_keys', await buildNoteDialogKeyRow(noteDialogContext(notes, noteId), ownerTimestamp));

	it('lists named notes with their dialog state, then unnamed dialogs recovered from dialog keys', async () => {
		const lost = '0123456789abcdef0123456789abcdef';
		const finished = 'abcdefabcdefabcdefabcdefabcdef00';
		const named = await keyOf(NOTE, 3);
		const namedDeleted = author.signRow('dialog_keys', buildNoteDialogKeyDeletion(ctx, named, 4));
		const recovered = await keyOf(lost, 3);
		const finishedKey = await keyOf(finished, 3);
		const finishedDeleted = author.signRow('dialog_keys', buildNoteDialogKeyDeletion(noteDialogContext(notes, finished), finishedKey, 4));
		const forged = { ...(await keyOf(OTHER, 5)), owner_timestamp: 6 };
		const accountRow = { ...recovered, sender_hash: fixed.userHash };

		const directory = noteDialogDirectory(notes, listed, [named, namedDeleted, recovered, finishedKey, finishedDeleted, forged, accountRow]);
		expect(directory.entries).toEqual([
			{ kind: 'named', note: listed[0], peerHash: ctx.peerHash, dialogHash: ctx.dialogHash, dialogKey: 'deleted' },
			{ kind: 'named', note: listed[1], peerHash: notes.peerHash(OTHER), dialogHash: noteDialogContext(notes, OTHER).dialogHash, dialogKey: 'none' },
			{ kind: 'recovered', peerHash: notes.peerHash(lost), dialogHash: noteDialogContext(notes, lost).dialogHash },
		]);
		expect(directory.ignored).toEqual([forged, accountRow]);
	});

	it('recovers only signed rows whose peer hash opens a recovered context', async () => {
		const valid = await keyOf('0123456789abcdef0123456789abcdef', 3);
		const signedFor = (peerHash: string) => author.signRow('dialog_keys', {
			...valid, peer_hash: peerHash, dialog_hash: dialogHash(ctx.authorHash, peerHash), sign_b64: null,
		});
		const self = signedFor(ctx.authorHash);
		const short = signedFor('u_1');
		const halfLength = signedFor(`u_${'ab'.repeat(32)}`);
		expect(verifyRow('dialog_keys', short, author.signPkey).status).toBe('ok');

		const directory = noteDialogDirectory(notes, [], [valid, self, short, halfLength]);
		expect(directory.ignored).toEqual([self, short, halfLength]);
		expect(directory.entries).toHaveLength(1);
		for (const entry of directory.entries) {
			expect(recoveredNoteDialogContext(notes, entry.peerHash).dialogHash).toBe(entry.dialogHash);
		}
	});

	it('opens a recovered dialog with the context of its peer hash', async () => {
		const lost = '0123456789abcdef0123456789abcdef';
		const message = await signedMessage(noteDialogContext(notes, lost), 'kept');
		const [entry] = noteDialogDirectory(notes, [], [await keyOf(lost, 3)]).entries;
		if (entry.kind !== 'recovered') throw new Error('expected a recovered dialog');
		expect(await openNoteMessage(recoveredNoteDialogContext(notes, entry.peerHash), message, authorCard)).toMatchObject({ status: 'ok', parts: text('kept') });
	});
});
