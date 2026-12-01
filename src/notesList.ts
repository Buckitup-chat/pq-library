// The list of notes to self (chat/docs/pq/reqs/pq_notes_to_self.proposed.md,
// "The list of notes"): names and creation times kept in the account's own
// `notes` User Storage slot, keyed by note id. A note's messages live in its
// dialog (./notes.ts); this list is metadata only, so removing an entry here is
// not a complete note deletion.
//
// The slot is edited entry by entry: a patch names only the notes it changes,
// an entry replaces the stored one under its id whole, and null removes it.
// Planning a change is pure, so an application can apply the same patch through
// its own durable storage pipeline; `createNotesList` applies it directly
// through `UserStorage`.
import { isNoteId, newNoteId } from './notes.js';
import { mergeJson, type MergeOptions, type StorageRead, type StorageWrite, type UserStorage } from './storage.js';

/** Name of the account's User Storage slot that holds the list. */
export const NOTES_SLOT = 'notes';
/** The keyed map inside the slot: `{ notes: { [note_id]: NoteMetadata } }`. */
export const NOTES_FIELD = 'notes';
/** Merge of a notes patch onto the stored slot: by entry, null removes. */
export const NOTES_MERGE: MergeOptions = { maps: { [NOTES_FIELD]: 'patch' } };
/** Longest accepted note name, in Unicode code points after normalization. */
export const NOTE_NAME_MAX_LENGTH = 128;

/** One stored entry. Fields this version does not know are kept on rename. */
export interface NoteMetadata {
	name: string;
	/** Unix time in whole seconds. */
	created_at: number;
	[field: string]: unknown;
}

export interface NotesSlot {
	notes?: Record<string, NoteMetadata>;
	[field: string]: unknown;
}

/** A note as the list presents it. */
export interface Note {
	id: string;
	name: string;
	/** Unix time in whole seconds. */
	createdAt: number;
}

/** A keyed patch of the slot; null removes the entry. */
export interface NotesPatch {
	notes: Record<string, NoteMetadata | null>;
	[field: string]: unknown;
}

export class NoteMetadataError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'NoteMetadataError';
	}
}

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

const CONTROL = /[\p{Cc}\p{Zl}\p{Zp}]/u;
/**
 * A name as it is stored: NFC, trimmed, one line, 1 to NOTE_NAME_MAX_LENGTH
 * code points. Throws NoteMetadataError otherwise.
 */
export const normalizeNoteName = (name: unknown): string => {
	if (typeof name !== 'string') throw new NoteMetadataError('note name: a string');
	const normalized = name.normalize('NFC').trim();
	if (!normalized) throw new NoteMetadataError('note name: empty');
	if (CONTROL.test(normalized)) throw new NoteMetadataError('note name: control characters');
	if ([...normalized].length > NOTE_NAME_MAX_LENGTH) throw new NoteMetadataError(`note name: longer than ${NOTE_NAME_MAX_LENGTH} characters`);
	return normalized;
};

/** Latest accepted `created_at`: a millisecond timestamp is above it. */
export const NOTE_TIMESTAMP_MAX = 99_999_999_999;

/** Whole, non-negative Unix seconds, not above NOTE_TIMESTAMP_MAX. */
export const isNoteTimestamp = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= NOTE_TIMESTAMP_MAX;

const assertNoteId = (id: unknown): string => {
	if (!isNoteId(id)) throw new NoteMetadataError('note id: 32 lowercase hex characters');
	return id;
};

// Reading is structural only: a name another client stored is shown as it is.
const noteOf = (id: string, entry: unknown): Note | null => {
	if (!isNoteId(id) || !isRecord(entry)) return null;
	const { name, created_at: createdAt } = entry;
	if (typeof name !== 'string' || !name.trim() || !isNoteTimestamp(createdAt)) return null;
	return { id, name, createdAt };
};

const byCreation = (a: Note, b: Note) => a.createdAt - b.createdAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export type NotesListParse =
	| {
		kind: 'listed';
		/** Valid entries, oldest first, ties by id. */
		notes: Note[];
		/** Ids of entries that are present but not valid metadata. They stay stored. */
		invalid: string[];
	}
	| { kind: 'malformed'; reason: string };

/**
 * What a verified read found in the slot. `absent` is a confirmed absence: no
 * slot, or its row is a tombstone. `found` is a stored value, whatever it
 * holds — a stored JSON null is `found` with `value: null`, and malformed.
 */
export type NotesSlotState = { kind: 'absent' } | { kind: 'found'; value: unknown };

export const ABSENT_NOTES_SLOT: NotesSlotState = Object.freeze({ kind: 'absent' });

export const foundNotesSlot = (value: unknown): NotesSlotState => ({ kind: 'found', value });

/** The slot state of a User Storage read, or null when the read settled nothing. */
export const notesSlotStateOf = (read: StorageRead<unknown>): NotesSlotState | null =>
	read.kind === 'found' ? foundNotesSlot(read.value) : read.kind === 'absent' ? ABSENT_NOTES_SLOT : null;

/**
 * The list held by the slot. Only `absent` is an empty list without a slot;
 * a stored value that is not a slot record is malformed, never empty.
 */
export const parseNotesSlot = (state: NotesSlotState): NotesListParse => {
	if (state.kind === 'absent') return { kind: 'listed', notes: [], invalid: [] };
	const { value } = state;
	if (!isRecord(value)) return { kind: 'malformed', reason: value === null ? 'the notes slot holds null' : 'the notes slot is not an object' };
	const map = value[NOTES_FIELD];
	if (map === undefined) return { kind: 'listed', notes: [], invalid: [] };
	if (!isRecord(map)) return { kind: 'malformed', reason: 'the notes map is not an object' };
	const notes: Note[] = [];
	const invalid: string[] = [];
	for (const [id, entry] of Object.entries(map)) {
		const note = noteOf(id, entry);
		if (note) notes.push(note);
		else invalid.push(id);
	}
	return { kind: 'listed', notes: notes.sort(byCreation), invalid: invalid.sort() };
};

export type NotesListRead =
	| (Extract<NotesListParse, { kind: 'listed' }> & { exists: boolean })
	| Extract<NotesListParse, { kind: 'malformed' }>
	| Exclude<StorageRead<unknown>, { kind: 'found' } | { kind: 'absent' }>;

/** The list from a User Storage read. Only a confirmed absence is an empty list. */
export const notesListFromRead = (read: StorageRead<unknown>): NotesListRead => {
	if (read.kind !== 'found' && read.kind !== 'absent') return read;
	const parsed = parseNotesSlot(read.kind === 'found' ? foundNotesSlot(read.value) : ABSENT_NOTES_SLOT);
	return parsed.kind === 'listed' ? { ...parsed, exists: read.kind === 'found' } : parsed;
};

/**
 * One creation request. Its id is generated here, once: keep the request with
 * the pending write and retry with the same one, so a retry never makes a
 * second note.
 *
 * Creation inserts the entry only where the slot has none under the id, and
 * the slot keeps no record of removed ids. So a create replayed after its note
 * was removed adds the note again, with its original name and `created_at`. A
 * request is therefore retried only until it is settled: by a `written` or
 * `unchanged` outcome, or by a verified read in which `isNoteCreationApplied`
 * is true. A settled request is discarded, and a removal on the same device
 * settles or cancels any pending creation of that note before it is queued.
 *
 * Known limitation across devices: when a device's create has an unknown
 * outcome (the write may have landed) and another device removes the note
 * before the retry, the retry adds the note again. The slot schema records no
 * removed ids, so the retrying device cannot tell that removal from its own
 * lost write.
 */
export interface NoteCreation {
	id: string;
	entry: NoteMetadata;
}

export const newNoteCreation = (name: string, options: { createdAt?: number; id?: string } = {}): NoteCreation => {
	const createdAt = options.createdAt ?? Math.floor(Date.now() / 1000);
	if (!isNoteTimestamp(createdAt)) throw new NoteMetadataError('note created_at: whole non-negative seconds');
	const id = options.id === undefined ? newNoteId() : assertNoteId(options.id);
	return { id, entry: { name: normalizeNoteName(name), created_at: createdAt } };
};

export type NoteChange =
	/** Write this patch, merged by NOTES_MERGE (or `$keyed: ['notes']`). */
	| { kind: 'patch'; patch: NotesPatch; note: Note | null }
	/** The slot already says so; nothing to write. */
	| { kind: 'unchanged'; note: Note | null }
	| { kind: 'unknown_note'; id: string }
	| { kind: 'malformed'; reason: string };

const storedEntry = (current: NotesSlotState, id: string): { kind: 'ok'; entry: unknown } | { kind: 'malformed'; reason: string } => {
	const parsed = parseNotesSlot(current);
	if (parsed.kind === 'malformed') return parsed;
	return { kind: 'ok', entry: current.kind === 'found' ? (current.value as NotesSlot)[NOTES_FIELD]?.[id] : undefined };
};

/**
 * Whether the slot holds valid metadata under the request's id: the request
 * is settled. An entry that is not valid metadata, or a malformed slot, does
 * not settle it.
 */
export const isNoteCreationApplied = (current: NotesSlotState, request: NoteCreation): boolean => {
	const id = assertNoteId(request.id);
	const stored = storedEntry(current, id);
	return stored.kind === 'ok' && noteOf(id, stored.entry) !== null;
};

/*
 * Every plan reads the slot state of the write it is for. A consumer with a
 * durable intent stores the operation (create request, id and new name, id to
 * remove) and plans it again against the latest verified slot state each time
 * it is dispatched or reconciled; it never replays a patch planned earlier.
 * Replaying is wrong for a rename — a stored patch carries the whole entry and
 * brings back a note removed since — and for a create, whose entry would
 * overwrite a later rename. Only a removal patch is safe to replay.
 */

/**
 * Adds the request's entry to the slot. An entry already under the id is this
 * request applied before, possibly renamed since: it is kept, not overwritten.
 * See NoteCreation for a create replayed after the note was removed.
 */
export const planCreateNote = (current: NotesSlotState, request: NoteCreation): NoteChange => {
	const id = assertNoteId(request.id);
	const entry = { ...request.entry, name: normalizeNoteName(request.entry.name) };
	if (!isNoteTimestamp(entry.created_at)) throw new NoteMetadataError('note created_at: whole non-negative seconds');
	const stored = storedEntry(current, id);
	if (stored.kind === 'malformed') return stored;
	if (stored.entry !== undefined) {
		const note = noteOf(id, stored.entry);
		return note ? { kind: 'unchanged', note } : { kind: 'malformed', reason: `the entry of note ${id} is not valid metadata` };
	}
	return { kind: 'patch', patch: { [NOTES_FIELD]: { [id]: entry } }, note: noteOf(id, entry) };
};

/**
 * Renames a note. The patch carries the whole stored entry with the new name,
 * so `created_at` and unknown fields stay. A note not in the list is
 * `unknown_note`: a rename never brings back a removed note — provided the
 * rename is planned against the latest verified slot state when it is
 * written, never replayed from a patch planned earlier.
 */
export const planRenameNote = (current: NotesSlotState, id: string, name: string): NoteChange => {
	assertNoteId(id);
	const normalized = normalizeNoteName(name);
	const stored = storedEntry(current, id);
	if (stored.kind === 'malformed') return stored;
	if (stored.entry === undefined) return { kind: 'unknown_note', id };
	const note = noteOf(id, stored.entry);
	if (!note) return { kind: 'malformed', reason: `the entry of note ${id} is not valid metadata` };
	if (note.name === normalized) return { kind: 'unchanged', note };
	const entry = { ...(stored.entry as NoteMetadata), name: normalized };
	return { kind: 'patch', patch: { [NOTES_FIELD]: { [id]: entry } }, note: { ...note, name: normalized } };
};

/**
 * Removes a note's entry from `current`, valid or not. Removing one that is
 * not there is `unchanged`, so a repeated removal is safe. This removes the
 * metadata only; the note's dialog is deleted separately.
 */
export const planRemoveNote = (current: NotesSlotState, id: string): NoteChange => {
	assertNoteId(id);
	const stored = storedEntry(current, id);
	if (stored.kind === 'malformed') return stored;
	if (stored.entry === undefined) return { kind: 'unchanged', note: null };
	return { kind: 'patch', patch: { [NOTES_FIELD]: { [id]: null } }, note: noteOf(id, stored.entry) };
};

/**
 * The slot with the patch applied by entry: what it holds after the write.
 * Throws on a malformed slot, which no plan writes over.
 */
export const applyNotesPatch = (current: NotesSlotState, patch: NotesPatch): NotesSlot => {
	const parsed = parseNotesSlot(current);
	if (parsed.kind === 'malformed') throw new NoteMetadataError(`notes slot: ${parsed.reason}`);
	return mergeJson(current.kind === 'found' ? (current.value as NotesSlot) : null, patch, NOTES_MERGE) as NotesSlot;
};

export type NotesWrite =
	| { kind: 'written'; note: Note | null; value: NotesSlot }
	| Exclude<NoteChange, { kind: 'patch' }>
	| Exclude<StorageWrite<NotesSlot>, { kind: 'written' }>;

class Settled {
	constructor(readonly change: Exclude<NoteChange, { kind: 'patch' }>) {}
}

/**
 * The list kept directly through `UserStorage`. Each change is planned against
 * the freshest slot value on every write attempt, so a concurrent change to
 * another entry is kept and one to the same entry is seen before writing.
 * Nothing is written over a slot that is unavailable, unverified,
 * undecryptable or malformed. Applications with their own durable storage
 * pipeline use the plan functions instead.
 */
export function createNotesList(storage: Pick<UserStorage, 'readSlot' | 'updateSlot'>) {
	const read = async (): Promise<NotesListRead> => notesListFromRead(await storage.readSlot<NotesSlot>(NOTES_SLOT));

	const change = async (plan: (current: NotesSlotState) => NoteChange): Promise<NotesWrite> => {
		const before = await storage.readSlot<NotesSlot>(NOTES_SLOT);
		const state = notesSlotStateOf(before);
		if (!state) return before as Exclude<StorageRead<NotesSlot>, { kind: 'found' } | { kind: 'absent' }>;
		const first = plan(state);
		// Rename, removal and a create already applied write nothing, and an absent slot is not created for them.
		if (first.kind !== 'patch') return first;

		let note: Note | null = first.note;
		const written = await storage.updateSlot<NotesSlot>(NOTES_SLOT, (current, { found }) => {
			const latest = found ? foundNotesSlot(current) : ABSENT_NOTES_SLOT;
			const next = plan(latest);
			if (next.kind !== 'patch') throw new Settled(next);
			note = next.note;
			return applyNotesPatch(latest, next.patch);
		});
		if (written.kind === 'written') return { kind: 'written', note, value: written.value };
		if (written.kind === 'unavailable' && written.error instanceof Settled) return written.error.change;
		return written;
	};

	return {
		read,
		create: (request: NoteCreation) => change((current) => planCreateNote(current, request)),
		rename: (id: string, name: string) => change((current) => planRenameNote(current, id, name)),
		remove: (id: string) => change((current) => planRemoveNote(current, id)),
	};
}

export type NotesList = ReturnType<typeof createNotesList>;
