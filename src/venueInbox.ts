import type { CardCache } from './cardCache.js';
import { connectionHandlers, type ConnectionStatus } from './chat.js';
import { createDialogReader, type ChatMessage } from './dialogReader.js';
import { dialogHash } from './dialogs.js';
import type { IdentityHandle } from './identity.js';
import { wireBool } from './rows.js';
import { subscribeShape, type ShapeSubscription } from './shapeStream.js';
import { createStore, type ReadableStore } from './store.js';
import type { Transport } from './transport.js';
import type { DialogKeyRow, DialogMessageRow } from './types.js';

// A venue's inbox: "every dialog whose peer is the venue", then the messages
// of a set of dialogs that grows as guests arrive. One live subscription to
// dialog_keys where peer_hash = the venue, and one to dialog_messages where
// dialog_hash IN (...), replaced whenever the set grows.

export interface InboxThread {
	guestHash: string;
	guestName: string | null;
	dialogHash: string;
	/** The guest's key row opened (verified, unwrapped): its messages can be read. */
	readable: boolean;
	last: ChatMessage | null;
	messageCount: number;
}

export interface InboxState {
	connection: ConnectionStatus;
	/** Newest activity first. */
	threads: InboxThread[];
	error: string | null;
}

export interface VenueInbox extends ReadableStore<InboxState> {
	dispose(): void;
}

export interface OpenInboxOptions {
	transport: Pick<Transport, 'readShapeChunk' | 'readShapeOnce'>;
	cards: CardCache;
	/** The venue's identity, opened from the owner's `origins` slot. */
	venue: IdentityHandle;
	retryDelayMs?: (attempt: number) => number;
}

interface Guest {
	hash: string;
	dialog: string;
	keyRow: DialogKeyRow;
	msgKey: Uint8Array | null;
}

export function openVenueInbox(options: OpenInboxOptions): VenueInbox {
	const { transport, cards, venue } = options;
	// The thread list shows each thread's last text alone.
	const reader = createDialogReader(venue, { keepParts: false });
	const store = createStore<InboxState>({ connection: 'connecting', threads: [], error: null });
	const patch = (p: Partial<InboxState>) => store.update((s) => ({ ...s, ...p }));
	const guests = new Map<string, Guest>();
	let disposed = false;
	let messages: ShapeSubscription<DialogMessageRow> | null = null;
	// The replaced subscription, shown until the new one has its snapshot.
	let previous: ShapeSubscription<DialogMessageRow> | null = null;
	let subscribedTo = '';
	let generation = 0;
	const { onError, onLive, watch } = connectionHandlers(store, () => disposed);
	const watched = { ...transport, ...watch(transport) };

	const resubscribe = () => {
		const dialogs = [...guests.values()].map((g) => g.dialog).sort();
		const key = dialogs.join(',');
		if (key === subscribedTo) return;
		subscribedTo = key;
		if (messages?.upToDate) {
			previous?.dispose();
			previous = messages;
		} else {
			messages?.dispose();
		}
		messages = null;
		if (!dialogs.length) return scheduleRender();
		// The where grows with the guest list; a server caps URL length, so a
		// venue with thousands of guests needs paging or a server-side view.
		// Each change refetches every dialog: the server needs a filter by
		// recipient for an incremental inbox.
		const next = subscribeShape<DialogMessageRow>(watched, {
			table: 'dialog_messages',
			where: `dialog_hash IN (${dialogs.map((d) => `'${d}'`).join(', ')})`,
			retryDelayMs: options.retryDelayMs,
			onError,
			onChange: ({ upToDate }) => {
				if (upToDate && messages === next) {
					previous?.dispose();
					previous = null;
				}
				scheduleRender();
			},
		});
		messages = next;
	};

	const openGuest = async (guest: Guest, attempt = 0): Promise<void> => {
		if (disposed || guests.get(guest.hash) !== guest) return;
		const card = await cards.read(guest.hash);
		if (disposed) return;
		if (card.kind === 'unavailable' && attempt < 5) {
			setTimeout(() => void openGuest(guest, attempt + 1), 1500);
			return;
		}
		if (card.kind !== 'found') return;
		const key = await reader.peerKey(guest.hash, guest.keyRow, card.card);
		if (key.status === 'ok') guest.msgKey = key.senderMsgKey;
		scheduleRender();
	};

	const render = async () => {
		const mine = ++generation;
		const byDialog = new Map<string, { last: DialogMessageRow; count: number }>();
		const shown = messages?.upToDate ? messages : (previous ?? messages);
		for (const row of shown?.rows.values() ?? []) {
			const seen = byDialog.get(row.dialog_hash);
			if (!seen) byDialog.set(row.dialog_hash, { last: row, count: 1 });
			else {
				seen.count++;
				if (row.message_id > seen.last.message_id) seen.last = row;
			}
		}
		const threads = await Promise.all(
			[...guests.values()].map(async (g): Promise<InboxThread> => {
				const seen = byDialog.get(g.dialog);
				const card = cards.peek(g.hash);
				const last = seen ? await reader.openMessage(seen.last, g.hash, { peerCard: card?.card ?? null, peerMsgKey: g.msgKey }) : null;
				return { guestHash: g.hash, guestName: card?.name ?? null, dialogHash: g.dialog, readable: !!g.msgKey, last, messageCount: seen?.count ?? 0 };
			}),
		);
		if (disposed || mine !== generation) return;
		threads.sort((a, b) => (b.last?.id ?? '').localeCompare(a.last?.id ?? ''));
		patch({ threads });
	};

	// Many guests open at once on start; one rebuild per tick, not one each.
	let renderQueued = false;
	const scheduleRender = () => {
		if (renderQueued) return;
		renderQueued = true;
		queueMicrotask(() => {
			renderQueued = false;
			void render();
		});
	};

	const keys = subscribeShape<DialogKeyRow>(watched, {
		table: 'dialog_keys',
		where: `peer_hash = '${venue.userHash}'`,
		retryDelayMs: options.retryDelayMs,
		onError,
		onChange: ({ changes, upToDate }) => {
			if (upToDate) onLive();
			for (const { value: row } of changes) {
				if (!row) continue;
				const hash = row.sender_hash;
				if (hash === venue.userHash || wireBool(row.deleted_flag)) continue;
				// Only the guest's own dialog with V counts; a row naming another dialog is ignored.
				if (row.dialog_hash !== dialogHash(venue.userHash, hash)) continue;
				const known = guests.get(hash);
				if (known && known.keyRow.sign_b64 === row.sign_b64) continue;
				const guest: Guest = { hash, dialog: row.dialog_hash, keyRow: row, msgKey: null };
				guests.set(hash, guest);
				void openGuest(guest);
			}
			resubscribe();
		},
	});

	return {
		getSnapshot: store.getSnapshot,
		subscribe: store.subscribe,
		dispose() {
			disposed = true;
			keys.dispose();
			messages?.dispose();
			previous?.dispose();
		},
	};
}
