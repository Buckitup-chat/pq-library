import type { ContentPart } from './content.js';
import { buildMessageRow, dialogHash, ensureDialogKey } from './dialogs.js';
import type { IdentityHandle } from './identity.js';
import { rowMutation } from './rows.js';
import { TransportError, type Transport, type WriteRejection } from './transport.js';
import type { DialogMessageRow, UserCardRow } from './types.js';

/** 07 §"Inline": the sealed content of one message stays within 1 MB. */
export const MESSAGE_CONTENT_MAX = 1024 * 1024;
/** 07 §"Inline": an inline object's base64 stays within 500 KB. */
export const INLINE_OBJECT_SOFT_MAX = 500 * 1024;

export type SendStep = 'dialog_key' | 'message';

export type SendResult =
	| { kind: 'sent'; row: DialogMessageRow; txid: number }
	/** The server refused: gate (not vouched), stale timestamp, missing parent… */
	| { kind: 'rejected'; step: SendStep; rejection: WriteRejection }
	/** No usable answer; the write may or may not have happened. Retrying the same send is safe for the key, not for the message id. */
	| { kind: 'unavailable'; step: SendStep; error: unknown }
	/** Nothing to send ('empty'), too much ('too_large'), or the peer card or our own key row is not usable. */
	| { kind: 'invalid'; step: SendStep; reason: string };

export interface SendOptions {
	transport: Pick<Transport, 'readShapeOnce' | 'ingest'>;
	identity: IdentityHandle;
	peerHash: string;
	/** Verified (readVerifiedCard); its crypt_pkey wraps our key for the peer. */
	peerCard: UserCardRow | null;
	/** The message: text, an inline image, or both. */
	parts: ContentPart[];
	/** Skip the dialog_keys read once a previous send saw our row. */
	dialogKeyReady?: boolean;
	now?: () => number;
}

export const nowSeconds = (): number => Math.floor(Date.now() / 1000);

const isEmpty = (parts: ContentPart[]) => parts.every((p) => p.kind === 'text' && !p.text.trim());

/**
 * One message to a peer, in a two-party dialog: our dialog_keys row first
 * when the server has none, then the message. The content is sealed and
 * measured before anything is written.
 */
export async function sendMessage(options: SendOptions): Promise<SendResult> {
	const { transport, identity, peerHash, peerCard, parts } = options;
	const now = options.now ?? nowSeconds;
	if (isEmpty(parts)) return { kind: 'invalid', step: 'message', reason: 'empty' };
	const unsigned = await buildMessageRow(identity.senderMsgKey(peerHash), {
		senderHash: identity.userHash,
		dialogHash: dialogHash(identity.userHash, peerHash),
		parts,
		refs: {},
		ownerTimestamp: now(),
	});
	if ((unsigned.content_b64?.length ?? 0) > MESSAGE_CONTENT_MAX) return { kind: 'invalid', step: 'message', reason: 'too_large' };
	if (!options.dialogKeyReady) {
		const key = await ensureDialogKey({ transport, identity, peerHash, peerCard, now });
		switch (key.kind) {
			case 'present':
			case 'written':
				break;
			case 'rejected':
				return { kind: 'rejected', step: 'dialog_key', rejection: key.rejection };
			case 'unknown':
			case 'unavailable':
				return { kind: 'unavailable', step: 'dialog_key', error: key.error };
			case 'deleted':
				return { kind: 'invalid', step: 'dialog_key', reason: 'own_key_deleted' };
			case 'invalid':
				return { kind: 'invalid', step: 'dialog_key', reason: key.reason };
		}
	}
	const row = identity.signRow('dialog_messages', unsigned);
	try {
		const outcome = await transport.ingest([rowMutation('dialog_messages', row)], identity.sign);
		if (outcome.kind === 'written') return { kind: 'sent', row: { ...row, sign_hash: row.sign_hash ?? null }, txid: outcome.txid };
		return { kind: 'rejected', step: 'message', rejection: outcome.rejection };
	} catch (error) {
		if (error instanceof TransportError) return { kind: 'unavailable', step: 'message', error };
		throw error;
	}
}

/** One line for a person, from a failed send. */
export function describeSendFailure(result: Exclude<SendResult, { kind: 'sent' }>): string {
	switch (result.kind) {
		case 'rejected':
			if (result.rejection.kind === 'gate') return 'The server does not admit this identity yet (no vouch).';
			return `The server refused the ${result.step === 'dialog_key' ? 'dialog key' : 'message'}: ${result.rejection.kind}.`;
		case 'unavailable':
			return 'The server did not answer. Try again.';
		case 'invalid':
			if (result.reason === 'peer_card') return 'The recipient has no valid card on this server.';
			if (result.reason === 'too_large') return 'The message is too large to send.';
			return `Cannot send: ${result.reason}.`;
	}
}
