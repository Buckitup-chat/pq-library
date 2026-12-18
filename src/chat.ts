import type { CardCache, CardRead } from './cardCache.js';
import type { ContentPart } from './content.js';
import { byMessageId, createDialogReader, type ChatMessage } from './dialogReader.js';
import { describeSendFailure, sendMessage, type SendResult } from './dialogSend.js';
import { dialogHash } from './dialogs.js';
import type { IdentityHandle } from './identity.js';
import { subscribeShape, type ShapeSubscription, type ShapeSubscriptionError } from './shapeStream.js';
import { createStore, type ReadableStore, type WritableStore } from './store.js';
import type { Transport } from './transport.js';
import type { DialogKeyRow, DialogMessageRow } from './types.js';

export type ConnectionStatus = 'connecting' | 'live' | 'reconnecting' | 'failed';

export interface ChatState {
	peerHash: string;
	/** The peer's card as read and verified; messages from the peer wait for it. */
	peer: { status: 'loading' | CardRead['kind']; name: string | null };
	connection: ConnectionStatus;
	messages: ChatMessage[];
	sending: boolean;
	/** The last error worth showing (send failure, failed subscription). */
	error: string | null;
}

export interface ChatSession extends ReadableStore<ChatState> {
	/** Text, or parts (an inline image with a caption, say). */
	send(content: string | ContentPart[]): Promise<SendResult>;
	dispose(): void;
}

export interface OpenChatOptions {
	transport: Pick<Transport, 'readShapeOnce' | 'readShapeChunk' | 'ingest'>;
	cards: CardCache;
	/** Who reads and writes: the guest, or the venue answering a guest. */
	me: IdentityHandle;
	peerHash: string;
	now?: () => number;
	/** Retry delay for live shape reads (tests shorten it). */
	retryDelayMs?: (attempt: number) => number;
}

const subscriptionMessage = (e: ShapeSubscriptionError) =>
	e.kind === 'server' ? `server answered HTTP ${e.status}` : e.kind === 'read_session_required' ? 'the server requires a read session (access mode trust)' : e.kind;

type ConnectionStore = WritableStore<{ connection: ConnectionStatus; error: string | null }>;

/**
 * Connection status of a session's live shapes, written to its store.
 * 'failed' stays until the session is reopened. subscribeShape reports a
 * retried error but not the recovery when the next chunk brings no rows, so
 * `watch` wraps the transport and marks any answered chunk.
 */
export function connectionHandlers(store: ConnectionStore, disposed: () => boolean) {
	const setLive = (from: ConnectionStatus[]) => {
		if (!disposed() && from.includes(store.getSnapshot().connection)) store.update((s) => ({ ...s, connection: 'live' }));
	};
	return {
		onError(e: ShapeSubscriptionError) {
			if (disposed() || store.getSnapshot().connection === 'failed') return;
			store.update((s) => ({ ...s, ...(e.retrying ? { connection: 'reconnecting' } : { connection: 'failed', error: subscriptionMessage(e) }) }));
		},
		/** A shape reached up-to-date. */
		onLive: () => setLive(['connecting', 'reconnecting']),
		watch: (transport: Pick<Transport, 'readShapeChunk'>): Pick<Transport, 'readShapeChunk'> => ({
			readShapeChunk: (async (...args: Parameters<Transport['readShapeChunk']>) => {
				const chunk = await transport.readShapeChunk(...args);
				if (chunk.kind === 'chunk') setLive(['reconnecting']);
				return chunk;
			}) as Transport['readShapeChunk'],
		}),
	};
}

export const partsOf = (content: string | ContentPart[]): ContentPart[] => (typeof content === 'string' ? [{ kind: 'text', text: content }] : content);

/**
 * A dialog between `me` and `peerHash`, live. The same session serves a
 * guest writing to a venue and the venue replying to one guest: in both
 * cases it is a two-party dialog, and nothing on the server is venue-specific.
 */
export function openChat(options: OpenChatOptions): ChatSession {
	const { transport, cards, me, peerHash } = options;
	const dialog = dialogHash(me.userHash, peerHash);
	const reader = createDialogReader(me);
	const store = createStore<ChatState>({
		peerHash,
		peer: { status: 'loading', name: null },
		connection: 'connecting',
		messages: [],
		sending: false,
		error: null,
	});
	const patch = (p: Partial<ChatState>) => store.update((s) => ({ ...s, ...p }));

	let disposed = false;
	const { onError, onLive, watch } = connectionHandlers(store, () => disposed);
	const peerCard = () => cards.peek(peerHash)?.card ?? null;
	let peerKeyRow: DialogKeyRow | null = null;
	let peerMsgKey: Uint8Array | null = null;
	let ownKeyReady = false;
	const local = new Map<string, DialogMessageRow>();
	let generation = 0;

	const loadPeer = async () => {
		const read = await cards.read(peerHash);
		if (disposed) return;
		patch({ peer: { status: read.kind, name: read.kind === 'found' ? read.name : null } });
		await resolvePeerKey();
	};

	const resolvePeerKey = async () => {
		const card = peerCard();
		if (!card || !peerKeyRow || peerMsgKey) return render();
		const opened = await reader.peerKey(peerHash, peerKeyRow, card);
		if (disposed) return;
		if (opened.status === 'ok') peerMsgKey = opened.senderMsgKey;
		await render();
	};

	const render = async () => {
		const mine = ++generation;
		const rows = new Map<string, DialogMessageRow>();
		for (const row of messages.rows.values()) rows.set(row.message_id, row);
		for (const [id, row] of local) {
			if (rows.has(id)) local.delete(id);
			else rows.set(id, row);
		}
		const ctx = { peerCard: peerCard(), peerMsgKey };
		const opened = await Promise.all(
			[...rows.values()].map(async (row) => {
				const m = await reader.openMessage(row, peerHash, ctx);
				return local.has(row.message_id) ? { ...m, local: true } : m;
			}),
		);
		if (disposed || mine !== generation) return;
		patch({ messages: opened.sort(byMessageId) });
		retryKeysIfWaiting(opened);
	};

	// One long-poll per chat, not two: a browser keeps at most six HTTP/1.1
	// connections per host and each live shape holds one. The peer writes its
	// dialog_keys row before its first message, so the keys are read once at
	// start and again while a peer message waits for a key (or for the peer's
	// card): a few tries for each newest waiting message.
	let keysInFlight: Promise<void> | null = null;
	let keysTimer: ReturnType<typeof setTimeout> | null = null;
	let keyRetries = 0;
	let waitingFor = '';
	const readKeys = (): Promise<void> => {
		if (keysInFlight) return keysInFlight;
		keysInFlight = (async () => {
			try {
				const res = await transport.readShapeOnce<DialogKeyRow>('dialog_keys', `dialog_hash = '${dialog}'`);
				if (res.kind === 'rows') {
					const row = res.rows.find((r) => r.dialog_hash === dialog && r.sender_hash === peerHash);
					if (row && row.sign_b64 !== peerKeyRow?.sign_b64) {
						peerKeyRow = row;
						peerMsgKey = null;
					}
				}
			} catch {
				// Unanswered: retried below while a peer message waits.
			} finally {
				keysInFlight = null;
			}
			if (!disposed) await resolvePeerKey();
		})();
		return keysInFlight;
	};
	const retryKeysIfWaiting = (shown: ChatMessage[]) => {
		let waiting: ChatMessage | undefined;
		for (const m of shown) if (!m.mine && m.status === 'waiting_key') waiting = m;
		if (!waiting) return;
		if (waiting.id !== waitingFor) {
			waitingFor = waiting.id;
			keyRetries = 0;
		}
		if (disposed || keysTimer || keysInFlight || keyRetries >= 5) return;
		keyRetries++;
		keysTimer = setTimeout(() => {
			keysTimer = null;
			void (peerCard() ? readKeys() : loadPeer());
		}, 1500);
	};

	const messages: ShapeSubscription<DialogMessageRow> = subscribeShape<DialogMessageRow>(watch(transport), {
		table: 'dialog_messages',
		where: `dialog_hash = '${dialog}'`,
		retryDelayMs: options.retryDelayMs,
		onError,
		onChange: ({ upToDate }) => {
			if (upToDate) onLive();
			void render();
		},
	});

	void loadPeer();
	void readKeys();

	return {
		getSnapshot: store.getSnapshot,
		subscribe: store.subscribe,
		async send(content) {
			patch({ sending: true, error: null });
			let result: SendResult;
			try {
				if (!peerCard()) await loadPeer();
				result = await sendMessage({ transport, identity: me, peerHash, peerCard: peerCard(), parts: partsOf(content), dialogKeyReady: ownKeyReady, now: options.now });
			} catch (error) {
				if (!disposed) patch({ sending: false, error: `Cannot send: ${String(error)}` });
				throw error;
			}
			if (disposed) return result;
			if (result.kind === 'sent') {
				ownKeyReady = true;
				local.set(result.row.message_id, result.row);
				patch({ sending: false });
				await render();
			} else {
				patch({ sending: false, error: describeSendFailure(result) });
			}
			return result;
		},
		dispose() {
			disposed = true;
			if (keysTimer) clearTimeout(keysTimer);
			messages.dispose();
		},
	};
}
