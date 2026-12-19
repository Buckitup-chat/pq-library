import { previewText, type ContentPart } from './content.js';
import { dialogHash, openMessageRow, openPeerDialogKey, type PeerDialogKey } from './dialogs.js';
import type { IdentityHandle } from './identity.js';
import type { DialogKeyRow, DialogMessageRow, UserCardRow } from './types.js';

export type MessageStatus = 'ok' | 'waiting_key' | 'undecryptable' | 'invalid';

export interface ChatMessage {
	id: string;
	senderHash: string;
	mine: boolean;
	/** previewText of the parts: an attachment becomes a one-line label. */
	text: string;
	/** The opened parts; empty unless the status is 'ok' and the message is not deleted, or the reader keeps none. */
	parts: ContentPart[];
	deleted: boolean;
	/** Milliseconds since the epoch, from owner_timestamp. */
	at: number;
	status: MessageStatus;
	/** Written by this client and not yet seen on the live shape. */
	local?: boolean;
}

/**
 * Opens dialog rows for one identity (`me`): its own messages with its own
 * sender_msg_key, a peer's with the key the peer's dialog_keys row carries.
 * Results are cached per signature, so re-rendering a growing log decrypts
 * each row once. `keepParts: false` caches the text alone, for a view that
 * shows no more (a photo's bytes would stay in the cache).
 */
export function createDialogReader(me: IdentityHandle, { keepParts = true }: { keepParts?: boolean } = {}) {
	const keyCache = new Map<string, Promise<PeerDialogKey>>();
	const messageCache = new Map<string, Promise<ChatMessage>>();
	const peers = new Map<string, { dialog: string; ownMsgKey: Uint8Array }>();
	const peerOf = (peerHash: string) => {
		let p = peers.get(peerHash);
		if (!p) {
			p = { dialog: dialogHash(me.userHash, peerHash), ownMsgKey: me.senderMsgKey(peerHash) };
			peers.set(peerHash, p);
		}
		return p;
	};

	const peerKey = (peerHash: string, row: DialogKeyRow, peerCard: UserCardRow): Promise<PeerDialogKey> => {
		const id = `${peerHash}:${row.sign_b64}`;
		let hit = keyCache.get(id);
		if (!hit) {
			hit = openPeerDialogKey(me, row, { peerHash, peerCard });
			keyCache.set(id, hit);
		}
		return hit;
	};

	/** `peerCard` must come verified (the card cache); its sign_pkey checks the peer's rows. */
	const openMessage = (
		row: DialogMessageRow,
		peerHash: string,
		ctx: { peerCard: UserCardRow | null; peerMsgKey: Uint8Array | null },
	): Promise<ChatMessage> => {
		const mine = row.sender_hash === me.userHash;
		const base = {
			id: row.message_id,
			senderHash: row.sender_hash,
			mine,
			at: Number(row.owner_timestamp) * 1000,
			deleted: false,
			text: '',
			parts: [],
		};
		const id = `${row.message_id}:${row.sign_b64}`;
		const cached = messageCache.get(id);
		if (cached) return cached;
		const peer = peerOf(peerHash);
		if (row.dialog_hash !== peer.dialog || (!mine && row.sender_hash !== peerHash)) {
			return Promise.resolve({ ...base, status: 'invalid' });
		}
		const senderSignPkey = mine ? me.signPkey : ctx.peerCard?.sign_pkey;
		const senderMsgKey = mine ? peer.ownMsgKey : ctx.peerMsgKey;
		if (!senderSignPkey || !senderMsgKey) return Promise.resolve({ ...base, status: 'waiting_key' });
		const message = openMessageRow(row, { senderSignPkey, senderMsgKey }).then((opened): ChatMessage => {
			if (opened.status !== 'ok') return { ...base, status: opened.status };
			if (opened.deleted) return { ...base, status: 'ok', deleted: true };
			return { ...base, status: 'ok', text: previewText(opened.parts), parts: keepParts ? opened.parts : [] };
		});
		messageCache.set(id, message);
		return message;
	};

	return { peerKey, openMessage };
}

export type DialogReader = ReturnType<typeof createDialogReader>;

export const byMessageId = (a: { id: string }, b: { id: string }): number => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
