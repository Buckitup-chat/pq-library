import { isUserHash } from './handshake.js';
import type { IdentityHandle } from './identity.js';
import { createOrigin, openOrigin, readOrigin, resumeOrigin, type CreateOrigin, type OriginContext } from './origins.js';
import { ORIGINS_SLOT, createUserStorage, type OriginsSlot, type UserStorage } from './storage.js';
import { createStore, type ReadableStore } from './store.js';
import type { Transport } from './transport.js';

export interface OwnedVenue {
	originHash: string;
	name: string;
}

export type VenueList =
	| { kind: 'ok'; venues: OwnedVenue[] }
	| { kind: 'unavailable' | 'unverified' | 'undecryptable'; detail: unknown };

/**
 * The venues an owner holds: the whole `origins` slot (loadOriginKeys reads
 * one venue's keys). A device that has the owner's keys sees every venue.
 */
export async function listOwnedVenues(storage: Pick<UserStorage, 'readSlot'>): Promise<VenueList> {
	const read = await storage.readSlot<OriginsSlot>(ORIGINS_SLOT);
	if (read.kind === 'absent') return { kind: 'ok', venues: [] };
	if (read.kind !== 'found') return { kind: read.kind, detail: read };
	const venues = Object.entries(read.value ?? {})
		.filter(([hash, record]) => isUserHash(hash) && record && typeof record === 'object')
		.map(([originHash, record]) => ({ originHash, name: String(record.name ?? '') }))
		.sort((a, b) => a.name.localeCompare(b.name) || a.originHash.localeCompare(b.originHash));
	return { kind: 'ok', venues };
}

export interface OwnerState {
	status: 'loading' | 'ready' | 'failed';
	venues: OwnedVenue[];
	/** Venues whose keys are stored but whose card or origins row is not on the server yet. */
	incomplete: Record<string, string>;
	busy: boolean;
	error: string | null;
}

export interface OwnerSession extends ReadableStore<OwnerState> {
	refresh(): Promise<void>;
	createVenue(name: string): Promise<CreateOrigin>;
	/** Finish a venue whose keys are stored but whose card/origin write failed. */
	resumeVenue(originHash: string): Promise<CreateOrigin>;
	/** The venue's identity from the `origins` slot; one handle per venue, closed by dispose. */
	openVenue(originHash: string): Promise<IdentityHandle | null>;
	/** Whether the origins row is on the server and verifies against this owner. */
	checkVenue(originHash: string): Promise<string>;
	dispose(): void;
}

export interface OpenOwnerOptions {
	transport: Pick<Transport, 'readShapeOnce' | 'ingest'>;
	owner: IdentityHandle;
	now?: () => number;
}

const describeIncomplete = (r: Extract<CreateOrigin, { kind: 'incomplete' }>) =>
	`step ${r.failed} failed: ${r.reason.kind === 'rejected' ? r.reason.rejection.kind : r.reason.kind}`;

export function openOwner(options: OpenOwnerOptions): OwnerSession {
	const { transport, owner, now } = options;
	const storage = createUserStorage({ transport, owner, now });
	const ctx: OriginContext = { transport, owner, storage, now };
	const store = createStore<OwnerState>({ status: 'loading', venues: [], incomplete: {}, busy: false, error: null });
	const patch = (p: Partial<OwnerState>) => store.update((s) => ({ ...s, ...p }));
	const opened = new Map<string, Promise<IdentityHandle | null>>();

	const refresh = async () => {
		const list = await listOwnedVenues(storage);
		if (list.kind === 'ok') patch({ status: 'ready', venues: list.venues, error: null });
		else patch({ status: 'failed', error: `cannot read the origins slot: ${list.kind}` });
	};

	const afterCreate = async (result: CreateOrigin) => {
		if (result.kind === 'created') {
			void opened.get(result.originHash)?.then((h) => h !== result.venue && h?.close());
			opened.set(result.originHash, Promise.resolve(result.venue));
			const incomplete = { ...store.getSnapshot().incomplete };
			delete incomplete[result.originHash];
			patch({ busy: false, incomplete });
		} else {
			const incomplete = result.originHash ? { ...store.getSnapshot().incomplete, [result.originHash]: describeIncomplete(result) } : store.getSnapshot().incomplete;
			patch({ busy: false, incomplete, error: `venue not created: ${describeIncomplete(result)}` });
		}
		await refresh();
		return result;
	};

	/** busy while `run` works; a throw clears it and shows the error. */
	const busy = async (run: () => Promise<CreateOrigin>) => {
		patch({ busy: true, error: null });
		try {
			return await afterCreate(await run());
		} catch (error) {
			patch({ busy: false, error: String(error) });
			throw error;
		}
	};

	void refresh();

	return {
		getSnapshot: store.getSnapshot,
		subscribe: store.subscribe,
		refresh,
		createVenue: (name) => busy(() => createOrigin(ctx, { name })),
		resumeVenue(originHash) {
			const venue = store.getSnapshot().venues.find((v) => v.originHash === originHash);
			return busy(() => resumeOrigin(ctx, originHash, { name: venue?.name || 'Venue' }));
		},
		openVenue(originHash) {
			let hit = opened.get(originHash);
			if (!hit) {
				hit = openOrigin(ctx, originHash).then((r) => (r.kind === 'found' ? r.identity : null));
				opened.set(originHash, hit);
				void hit.then((h) => h || opened.delete(originHash));
			}
			return hit;
		},
		async checkVenue(originHash) {
			const read = await readOrigin(ctx, originHash);
			return read.kind === 'found' ? `published (signed by ${read.signer})` : read.kind;
		},
		dispose() {
			for (const p of opened.values()) void p.then((h) => h?.close());
			opened.clear();
		},
	};
}
