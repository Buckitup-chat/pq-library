import { createCardCache, type CardCache } from './cardCache.js';
import { openChat, partsOf, type ChatSession } from './chat.js';
import type { ContentPart } from './content.js';
import { nowSeconds, sendMessage, type SendResult } from './dialogSend.js';
import { generateIdentityKeys, openIdentity, publishUserCard, wipeIdentityKeys, type IdentityHandle } from './identity.js';
import type { IdentitySource } from './identitySource.js';
import { rowMutation } from './rows.js';
import { TransportError, createTransport, type Transport, type WriteRejection } from './transport.js';
import { openVenueInbox, type VenueInbox } from './venueInbox.js';
import { openOwner, type OwnerSession } from './venueOwner.js';

export { readVerifiedCard, createCardCache, type CardRead, type CardCache, type FoundCard } from './cardCache.js';
export { openChat, connectionHandlers, type ChatSession, type ChatState, type ConnectionStatus, type OpenChatOptions } from './chat.js';
export { createDialogReader, byMessageId, type ChatMessage, type DialogReader, type MessageStatus } from './dialogReader.js';
export {
	sendMessage,
	describeSendFailure,
	nowSeconds,
	MESSAGE_CONTENT_MAX,
	INLINE_OBJECT_SOFT_MAX,
	type SendResult,
	type SendStep,
	type SendOptions,
} from './dialogSend.js';
export {
	devLocalSource,
	memorySource,
	prfVaultSource,
	exportKeys,
	importKeys,
	describeIdentityError,
	DeviceAccountUnavailableError,
	type DeviceAccountUnavailable,
	type IdentitySource,
	type ExportedKeys,
	type PrfVaultSourceOptions,
} from './identitySource.js';
export { DeviceAccountsBusyError, readDeviceAccounts, renameDeviceAccount, type DeviceAccount } from './deviceAccounts.js';
export { createStore, type ReadableStore, type WritableStore } from './store.js';
export { openVenueInbox, type VenueInbox, type InboxState, type InboxThread, type OpenInboxOptions } from './venueInbox.js';
export { openOwner, listOwnedVenues, type OwnerSession, type OwnerState, type OwnedVenue, type VenueList, type OpenOwnerOptions } from './venueOwner.js';
export { PrfUnsupportedError, PasskeyMismatchError, PrfMissingError, VaultMissingError } from './vault.js';

export interface MessagingClientOptions {
	/** The server's /electric/v1 base: '/electric/v1' behind the app's own proxy, or an absolute URL. */
	serverUrl: string;
	fetch?: typeof fetch;
	timeoutMs?: number;
	/** Seconds since the epoch; tests pin it. */
	now?: () => number;
	/** Delay before a live shape read is retried (tests shorten it). */
	retryDelayMs?: (attempt: number) => number;
}

export type StartIdentityCard =
	| { kind: 'present' | 'published' }
	/** The server refused the card (e.g. a gate on user_cards, or a taken key). */
	| { kind: 'card_rejected'; rejection: WriteRejection }
	| { kind: 'card_unavailable'; error: unknown };

export type RenameCard =
	| { kind: 'renamed' | 'unchanged' }
	| { kind: 'card_rejected'; rejection: WriteRejection }
	| { kind: 'card_unavailable'; error: unknown };

/** The identity is open whatever happened to its card. */
export interface StartIdentity {
	identity: IdentityHandle;
	created: boolean;
	card: StartIdentityCard;
}

/**
 * Two-party messaging on one server: a guest and a venue, or any two
 * identities. Framework-free: sessions are observable stores (getSnapshot,
 * subscribe), which a UI binds as it likes.
 */
export interface MessagingClient {
	readonly transport: Transport;
	readonly cards: CardCache;
	/**
	 * Open the identity the source holds, or create and save one, then make
	 * sure the server has its card.
	 */
	startIdentity(source: IdentitySource, opts: { name: string }): Promise<StartIdentity>;
	/** Write the identity's card unless the server already has a verified one. */
	publishCard(identity: IdentityHandle, name: string): Promise<StartIdentityCard>;
	/**
	 * Give the identity's card a new name. Cards are public: everyone who reads the card sees it.
	 * The device's list of accounts keeps its own name; renameDeviceAccount changes it.
	 */
	renameCard(identity: IdentityHandle, name: string): Promise<RenameCard>;
	/** Guest → venue, or venue → one guest. */
	openChat(me: IdentityHandle, peerHash: string): ChatSession;
	/** One message without a session open: a note sent from a form. */
	send(me: IdentityHandle, peerHash: string, content: string | ContentPart[]): Promise<SendResult>;
	openVenueInbox(venue: IdentityHandle): VenueInbox;
	openOwner(owner: IdentityHandle): OwnerSession;
}

/** Bare identity keys, for a source that cannot make a whole account. */
async function saveNewKeys(source: IdentitySource) {
	const keys = generateIdentityKeys();
	await source.save(keys);
	return keys;
}

export function createMessagingClient(options: MessagingClientOptions): MessagingClient {
	const transport = createTransport({ baseUrl: options.serverUrl, fetch: options.fetch, timeoutMs: options.timeoutMs });
	const cards = createCardCache(transport);
	const now = options.now ?? nowSeconds;
	const { retryDelayMs } = options;
	// Pairs whose dialog key a send of ours already saw or wrote, as a chat remembers it.
	const keyReady = new Set<string>();

	const publishCard = async (identity: IdentityHandle, name: string): Promise<StartIdentityCard> => {
		const existing = await cards.read(identity.userHash);
		if (existing.kind === 'found') return { kind: 'present' };
		if (existing.kind === 'unavailable') return { kind: 'card_unavailable', error: existing.error };
		const row = identity.userCard({ name, ownerTimestamp: now() });
		try {
			const outcome = await publishUserCard(transport, identity, row);
			if (outcome.kind === 'rejected') return { kind: 'card_rejected', rejection: outcome.rejection };
			const first = outcome.rows[0];
			if (first?.kind === 'written' || (first?.kind === 'rejected' && first.rejection.kind === 'exists' && !first.rejection.conflicted)) {
				cards.remember(row);
				return { kind: 'published' };
			}
			// Another device published a different card for this identity meanwhile.
			if (first?.kind === 'rejected' && first.rejection.kind === 'exists' && (await cards.read(identity.userHash)).kind === 'found') {
				return { kind: 'present' };
			}
			return { kind: 'card_rejected', rejection: first?.kind === 'rejected' ? first.rejection : { kind: 'rejected', error: 'no result' } };
		} catch (error) {
			if (error instanceof TransportError) return { kind: 'card_unavailable', error };
			throw error;
		}
	};

	const renameCard = async (identity: IdentityHandle, name: string): Promise<RenameCard> => {
		let current = await cards.read(identity.userHash);
		if (current.kind === 'absent' || current.kind === 'invalid') {
			const published = await publishCard(identity, name);
			if (published.kind === 'card_rejected' || published.kind === 'card_unavailable') return published;
			if (published.kind === 'published') return { kind: 'renamed' };
			// Another device published its card first: rename that one.
			current = await cards.read(identity.userHash);
		}
		if (current.kind !== 'found') return { kind: 'card_unavailable', error: current.kind === 'unavailable' ? current.error : new Error(`card ${current.kind}`) };
		if (current.name === name) return { kind: 'unchanged' };
		// The server takes an update only with a newer timestamp, also within the card's own second.
		const row = identity.userCard({ name, ownerTimestamp: Math.max(now(), Number(current.card.owner_timestamp) + 1) });
		try {
			const outcome = await transport.ingest([rowMutation('user_cards', row, 'update')], identity.sign);
			if (outcome.kind !== 'written') return { kind: 'card_rejected', rejection: outcome.rejection };
			cards.remember(row);
			return { kind: 'renamed' };
		} catch (error) {
			if (error instanceof TransportError) return { kind: 'card_unavailable', error };
			throw error;
		}
	};

	return {
		transport,
		cards,
		async startIdentity(source, { name }) {
			let keys = await source.load();
			const created = !keys;
			keys ??= source.create ? await source.create({ name }) : await saveNewKeys(source);
			const identity = openIdentity(keys);
			wipeIdentityKeys(keys);
			return { identity, created, card: await publishCard(identity, name) };
		},
		publishCard,
		renameCard,
		openChat: (me, peerHash) => openChat({ transport, cards, me, peerHash, now, retryDelayMs }),
		async send(me, peerHash, content) {
			const peer = await cards.read(peerHash);
			const peerCard = peer.kind === 'found' ? peer.card : null;
			const pair = `${me.userHash} ${peerHash}`;
			const result = await sendMessage({ transport, identity: me, peerHash, peerCard, parts: partsOf(content), dialogKeyReady: keyReady.has(pair), now });
			// A failed send checks the key again next time: it may be gone.
			if (result.kind === 'sent') keyReady.add(pair);
			else keyReady.delete(pair);
			return result;
		},
		openVenueInbox: (venue) => openVenueInbox({ transport, cards, venue, retryDelayMs }),
		openOwner: (owner) => openOwner({ transport, owner, now }),
	};
}
