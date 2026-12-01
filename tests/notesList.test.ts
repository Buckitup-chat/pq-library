// @buckitup/pq-client/notesList: the account's list of notes to self in its
// `notes` User Storage slot (pq_notes_to_self.proposed.md, "The list of notes").
import { describe, it, expect, vi } from 'vitest';
import { generateIdentityKeys, openIdentity, type IdentityKeys } from '@buckitup/pq-client/identity';
import { createUserStorage, deriveStorageKey, sealJson, type StorageRead } from '@buckitup/pq-client/storage';
import { rowMutation } from '@buckitup/pq-client/rows';
import { isNoteId } from '@buckitup/pq-client/notes';
import {
	NOTE_NAME_MAX_LENGTH,
	NOTE_TIMESTAMP_MAX,
	NOTES_SLOT,
	ABSENT_NOTES_SLOT,
	NoteMetadataError,
	applyNotesPatch,
	createNotesList,
	foundNotesSlot,
	isNoteCreationApplied,
	notesSlotStateOf,
	newNoteCreation,
	normalizeNoteName,
	notesListFromRead,
	parseNotesSlot,
	planCreateNote,
	planRemoveNote,
	planRenameNote,
	type NotesSlot,
	type NotesSlotState,
} from '@buckitup/pq-client/notesList';
import { createFakePqServer, type FakePqServer } from './helpers/fakePqServer';

const A = '00000000000000000000000000000001';
const B = '00000000000000000000000000000002';
const C = '00000000000000000000000000000003';

const value = (notes: Record<string, unknown>): NotesSlot => ({ notes } as NotesSlot);
const slot = (notes: Record<string, unknown>): NotesSlotState => foundNotesSlot(value(notes));
const ABSENT = ABSENT_NOTES_SLOT;

describe('note metadata', () => {
	it('stores a name NFC-normalized and trimmed, on one line, of 1 to NOTE_NAME_MAX_LENGTH code points', () => {
		const combiningAcute = String.fromCodePoint(0x301);
		const lineSeparator = String.fromCodePoint(0x2028);
		const emoji = String.fromCodePoint(0x1f600);
		expect(normalizeNoteName(`  Cafe${combiningAcute} list `)).toBe(`Caf${String.fromCodePoint(0xe9)} list`);
		expect(normalizeNoteName(emoji.repeat(NOTE_NAME_MAX_LENGTH))).toHaveLength(NOTE_NAME_MAX_LENGTH * 2);
		for (const bad of ['', '   ', 'a\nb', 'a\0', `a${lineSeparator}b`, 'x'.repeat(NOTE_NAME_MAX_LENGTH + 1), 42, null]) {
			expect(() => normalizeNoteName(bad)).toThrow(NoteMetadataError);
		}
	});

	it('makes a creation request with an id generated once, a validated name and whole seconds', () => {
		const request = newNoteCreation(' Groceries ', { createdAt: 1_700_000_000 });
		expect(isNoteId(request.id)).toBe(true);
		expect(request.entry).toEqual({ name: 'Groceries', created_at: 1_700_000_000 });
		expect(newNoteCreation('x').id).not.toBe(request.id);
		expect(newNoteCreation('x', { id: A }).id).toBe(A);
		expect(Number.isSafeInteger(newNoteCreation('x').entry.created_at)).toBe(true);
		expect(() => newNoteCreation('x', { createdAt: 1.5 })).toThrow(/created_at/);
		expect(() => newNoteCreation('x', { createdAt: -1 })).toThrow(/created_at/);
		expect(() => newNoteCreation('x', { createdAt: 1_700_000_000_000 })).toThrow(/created_at/);
		expect(newNoteCreation('x', { createdAt: NOTE_TIMESTAMP_MAX }).entry.created_at).toBe(NOTE_TIMESTAMP_MAX);
		expect(() => newNoteCreation('x', { id: 'AB' })).toThrow(/note id/);
		expect(() => newNoteCreation('')).toThrow(/name/);
	});
});

describe('reading the list', () => {
	it('lists valid entries oldest first, ties by id, and names invalid entries without dropping them', () => {
		const listed = slot({
			[B]: { name: 'Second', created_at: 20 },
			[C]: { name: 'Tie', created_at: 10 },
			[A]: { name: 'First', created_at: 10, color: 'red' },
			'not-an-id': { name: 'x', created_at: 1 },
			'00000000000000000000000000000004': { name: '', created_at: 1 },
			'00000000000000000000000000000005': { name: 'ms', created_at: 1.5 },
		});
		expect(parseNotesSlot(listed)).toEqual({
			kind: 'listed',
			notes: [
				{ id: A, name: 'First', createdAt: 10 },
				{ id: C, name: 'Tie', createdAt: 10 },
				{ id: B, name: 'Second', createdAt: 20 },
			],
			invalid: ['00000000000000000000000000000004', '00000000000000000000000000000005', 'not-an-id'],
		});
	});

	it('is empty only for a confirmed absent slot or a slot without the map; any other stored value, JSON null too, is malformed', () => {
		expect(parseNotesSlot(ABSENT)).toEqual({ kind: 'listed', notes: [], invalid: [] });
		expect(parseNotesSlot(foundNotesSlot({ other: 1 }))).toEqual({ kind: 'listed', notes: [], invalid: [] });
		for (const bad of [null, undefined, [], 'notes', 0, { notes: [] }, { notes: 'x' }, { notes: null }]) {
			expect(parseNotesSlot(foundNotesSlot(bad)).kind).toBe('malformed');
		}
		expect(parseNotesSlot(foundNotesSlot(null))).toEqual({ kind: 'malformed', reason: 'the notes slot holds null' });
	});

	it('keeps absent, stored null, unavailable, unverified and undecryptable reads apart', () => {
		const row = {} as never;
		expect(notesListFromRead({ kind: 'absent', row: null })).toEqual({ kind: 'listed', notes: [], invalid: [], exists: false });
		expect(notesListFromRead({ kind: 'found', value: value({ [A]: { name: 'n', created_at: 1 } }), row }))
			.toMatchObject({ kind: 'listed', exists: true, notes: [{ id: A }] });
		expect(notesListFromRead({ kind: 'found', value: { notes: 7 }, row }).kind).toBe('malformed');
		expect(notesListFromRead({ kind: 'found', value: null, row }).kind).toBe('malformed');
		expect(notesSlotStateOf({ kind: 'found', value: null, row })).toEqual({ kind: 'found', value: null });
		expect(notesSlotStateOf({ kind: 'absent', row: null })).toEqual({ kind: 'absent' });
		expect(notesSlotStateOf({ kind: 'unavailable', error: null })).toBeNull();
		const failures: StorageRead<unknown>[] = [
			{ kind: 'unavailable', error: new TypeError('Failed to fetch') },
			{ kind: 'unverified', verdict: { status: 'invalid', reason: 'bad_signature' } as never, row },
			{ kind: 'undecryptable', error: new Error('OperationError'), row },
		];
		for (const failure of failures) expect(notesListFromRead(failure)).toBe(failure);
	});
});

describe('planning a change', () => {
	const request = newNoteCreation('Groceries', { id: A, createdAt: 100 });

	it('creates by a keyed patch of the one entry, on an absent slot as on an existing one', () => {
		const expected = { kind: 'patch', patch: { notes: { [A]: { name: 'Groceries', created_at: 100 } } }, note: { id: A, name: 'Groceries', createdAt: 100 } };
		expect(planCreateNote(ABSENT, request)).toEqual(expected);
		expect(planCreateNote(slot({ [B]: { name: 'Other', created_at: 1 } }), request)).toEqual(expected);
	});

	it('treats a repeated create as applied: it keeps the stored entry, renamed or not', () => {
		expect(planCreateNote(slot({ [A]: { name: 'Groceries', created_at: 100 } }), request))
			.toEqual({ kind: 'unchanged', note: { id: A, name: 'Groceries', createdAt: 100 } });
		expect(planCreateNote(slot({ [A]: { name: 'Renamed', created_at: 100 } }), request))
			.toEqual({ kind: 'unchanged', note: { id: A, name: 'Renamed', createdAt: 100 } });
		expect(planCreateNote(slot({ [A]: { name: 7 } }), request).kind).toBe('malformed');
		expect(isNoteCreationApplied(slot({ [A]: { name: 'Renamed', created_at: 100 } }), request)).toBe(true);
		expect(isNoteCreationApplied(slot({ [B]: { name: 'Other', created_at: 1 } }), request)).toBe(false);
		expect(isNoteCreationApplied(ABSENT, request)).toBe(false);
	});

	it('does not settle a creation on an invalid entry under its id or on a malformed slot', () => {
		for (const entry of [{ name: 7 }, { name: 'Groceries' }, { name: '', created_at: 100 }, { name: 'Groceries', created_at: 1.5 }, null, 'Groceries']) {
			expect(isNoteCreationApplied(slot({ [A]: entry }), request)).toBe(false);
		}
		expect(isNoteCreationApplied(foundNotesSlot(null), request)).toBe(false);
		expect(isNoteCreationApplied(foundNotesSlot({ notes: [] }), request)).toBe(false);
	});

	it('adds a removed note again when its create is replayed: the slot keeps no removed ids', () => {
		const created = planCreateNote(ABSENT, request);
		if (created.kind !== 'patch') throw new Error('expected a patch');
		const removed = planRemoveNote(foundNotesSlot(applyNotesPatch(ABSENT, created.patch)), A);
		if (removed.kind !== 'patch') throw new Error('expected a patch');
		const afterRemoval = foundNotesSlot(applyNotesPatch(slot({ [A]: { name: 'Groceries', created_at: 100 } }), removed.patch));
		expect(isNoteCreationApplied(afterRemoval, request)).toBe(false);
		expect(planCreateNote(afterRemoval, request)).toEqual(created);
	});

	it('renames with the whole stored entry, keeping created_at and fields it does not know', () => {
		const current = slot({ [A]: { name: 'Old', created_at: 100, color: 'red' } });
		expect(planRenameNote(current, A, ' New ')).toEqual({
			kind: 'patch',
			patch: { notes: { [A]: { name: 'New', created_at: 100, color: 'red' } } },
			note: { id: A, name: 'New', createdAt: 100 },
		});
		expect(planRenameNote(current, A, 'Old')).toEqual({ kind: 'unchanged', note: { id: A, name: 'Old', createdAt: 100 } });
	});

	it('never renames a note that is not in the list back into it', () => {
		expect(planRenameNote(ABSENT, A, 'New')).toEqual({ kind: 'unknown_note', id: A });
		expect(planRenameNote(slot({ [B]: { name: 'B', created_at: 1 } }), A, 'New')).toEqual({ kind: 'unknown_note', id: A });
		expect(planRenameNote(slot({ [A]: { name: 'x' } }), A, 'New').kind).toBe('malformed');
	});

	it('removes an entry, valid or not, and a repeated removal is unchanged', () => {
		expect(planRemoveNote(slot({ [A]: { name: 'A', created_at: 1 } }), A))
			.toEqual({ kind: 'patch', patch: { notes: { [A]: null } }, note: { id: A, name: 'A', createdAt: 1 } });
		expect(planRemoveNote(slot({ [A]: { broken: true } }), A)).toEqual({ kind: 'patch', patch: { notes: { [A]: null } }, note: null });
		expect(planRemoveNote(slot({}), A)).toEqual({ kind: 'unchanged', note: null });
		expect(planRemoveNote(ABSENT, A)).toEqual({ kind: 'unchanged', note: null });
	});

	it('plans nothing over a malformed slot, a stored null included, and refuses invalid input', () => {
		for (const stored of [null, { notes: [] }]) {
			const malformed = foundNotesSlot(stored);
			for (const plan of [planCreateNote(malformed, request), planRenameNote(malformed, A, 'x'), planRemoveNote(malformed, A)]) {
				expect(plan.kind).toBe('malformed');
			}
			expect(() => applyNotesPatch(malformed, { notes: { [A]: null } })).toThrow(NoteMetadataError);
		}
		expect(() => planRenameNote(ABSENT, 'nope', 'x')).toThrow(NoteMetadataError);
		expect(() => planRenameNote(slot({ [A]: { name: 'A', created_at: 1 } }), A, ' ')).toThrow(NoteMetadataError);
		expect(() => planRemoveNote(ABSENT, `ABCDEF${A.slice(6)}`)).toThrow(NoteMetadataError);
		expect(() => planCreateNote(ABSENT, { id: A, entry: { name: 'x', created_at: 0.5 } })).toThrow(/created_at/);
	});

	it('applies a patch to the freshest base by entry: other entries and other slot fields stay', () => {
		const stored = { ...value({ [B]: { name: 'B', created_at: 2 }, [C]: { name: 'C', created_at: 3 } }), extra: true };
		const fresher = foundNotesSlot(stored);
		const create = planCreateNote(ABSENT, request);
		const remove = planRemoveNote(fresher, C);
		if (create.kind !== 'patch' || remove.kind !== 'patch') throw new Error('expected patches');
		expect(applyNotesPatch(foundNotesSlot(applyNotesPatch(fresher, create.patch)), remove.patch)).toEqual({
			extra: true,
			notes: { [A]: { name: 'Groceries', created_at: 100 }, [B]: { name: 'B', created_at: 2 } },
		});
		expect(stored.notes?.[C]).toBeDefined();
	});

	it('re-planning a rename against the latest slot refuses a removed note; replaying the old patch brings it back', () => {
		const before = slot({ [A]: { name: 'Old', created_at: 100 }, [B]: { name: 'B', created_at: 2 } });
		const rename = planRenameNote(before, A, 'New');
		const removal = planRemoveNote(before, A);
		if (rename.kind !== 'patch' || removal.kind !== 'patch') throw new Error('expected patches');
		const latest = foundNotesSlot(applyNotesPatch(before, removal.patch));
		expect(planRenameNote(latest, A, 'New')).toEqual({ kind: 'unknown_note', id: A });
		expect(applyNotesPatch(latest, rename.patch).notes?.[A]).toEqual({ name: 'New', created_at: 100 });
	});
});

const publishCard = async (server: FakePqServer, keys: IdentityKeys) => {
	const me = openIdentity(keys);
	const outcome = await server.transport.ingest([rowMutation('user_cards', me.userCard({ name: 'Owner', ownerTimestamp: 1 }))], me.sign);
	expect(outcome.kind).toBe('written');
	return me;
};

const storageOf = (server: FakePqServer, keys: IdentityKeys) => createUserStorage({ transport: server.transport, owner: openIdentity(keys) });
const listOf = (server: FakePqServer, keys: IdentityKeys) => createNotesList(storageOf(server, keys));

const account = async () => {
	const server = createFakePqServer();
	const keys = generateIdentityKeys();
	const owner = await publishCard(server, keys);
	return { server, keys, owner };
};

describe('the list through User Storage', () => {
	it('creates, renames and removes notes that another client of the account reads', async () => {
		const { server, keys } = await account();
		const list = listOf(server, keys);
		expect(await list.read()).toEqual({ kind: 'listed', notes: [], invalid: [], exists: false });

		const groceries = newNoteCreation('Groceries', { createdAt: 100 });
		const ideas = newNoteCreation('Ideas', { createdAt: 200 });
		expect(await list.create(groceries)).toMatchObject({ kind: 'written', note: { id: groceries.id, name: 'Groceries' } });
		expect(await list.create(ideas)).toMatchObject({ kind: 'written' });
		expect(await list.rename(groceries.id, 'Shopping')).toMatchObject({ kind: 'written', note: { name: 'Shopping', createdAt: 100 } });

		const other = listOf(server, keys);
		expect(await other.read()).toMatchObject({
			kind: 'listed',
			exists: true,
			notes: [{ id: groceries.id, name: 'Shopping', createdAt: 100 }, { id: ideas.id, name: 'Ideas', createdAt: 200 }],
		});
		expect(await other.remove(ideas.id)).toMatchObject({ kind: 'written', value: { notes: { [groceries.id]: { name: 'Shopping', created_at: 100 } } } });
		expect(await list.read()).toMatchObject({ notes: [{ id: groceries.id }] });
	});

	it('repeats a create, a removal and a same-name rename without writing; renames no removed note', async () => {
		const { server, keys } = await account();
		const list = listOf(server, keys);
		const request = newNoteCreation('Groceries', { createdAt: 100 });
		await list.create(request);
		const writes = () => server.requests.filter((r) => r.path === '/ingest').length;
		const before = writes();
		expect(await list.create(request)).toMatchObject({ kind: 'unchanged', note: { id: request.id } });
		expect(await list.rename(request.id, 'Groceries')).toMatchObject({ kind: 'unchanged' });
		expect(await list.remove(B)).toEqual({ kind: 'unchanged', note: null });
		expect(writes()).toBe(before);

		expect(await list.remove(request.id)).toMatchObject({ kind: 'written' });
		expect(await list.remove(request.id)).toEqual({ kind: 'unchanged', note: null });
		expect(await list.rename(request.id, 'Back')).toEqual({ kind: 'unknown_note', id: request.id });
		expect(await list.read()).toMatchObject({ kind: 'listed', notes: [], exists: true });
	});

	it('creates no slot for a rename or removal on an account that has none', async () => {
		const { server, keys } = await account();
		const storage = storageOf(server, keys);
		const list = createNotesList(storage);
		expect(await list.remove(A)).toEqual({ kind: 'unchanged', note: null });
		expect(await list.rename(A, 'x')).toEqual({ kind: 'unknown_note', id: A });
		expect(await storage.slotUuid(NOTES_SLOT)).toBeNull();
		expect(server.tables.get('user_storage')?.size ?? 0).toBe(0);
	});

	it('keeps both of two notes created on two devices at once', async () => {
		const { server, keys } = await account();
		const a = listOf(server, keys);
		const b = listOf(server, keys);
		await a.create(newNoteCreation('First', { id: A, createdAt: 1 }));
		await b.read();
		const storage = storageOf(server, keys);
		const slotUuid = (await storage.slotUuid(NOTES_SLOT))!;
		let armed = true;
		const release = server.hold((path, body) => {
			if (!armed || path !== '/ingest' || !JSON.stringify(body).includes(slotUuid)) return false;
			armed = false;
			return true;
		});
		const first = a.create(newNoteCreation('Second', { id: B, createdAt: 2 }));
		await vi.waitFor(() => expect(armed).toBe(false), { timeout: 5000 });
		expect(await b.create(newNoteCreation('Third', { id: C, createdAt: 3 }))).toMatchObject({ kind: 'written' });
		release();
		expect(await first).toMatchObject({ kind: 'written' });
		expect(await listOf(server, keys).read()).toMatchObject({ notes: [{ id: A }, { id: B }, { id: C }] });
	});

	it('does not bring back a note another device removed while a rename was out', async () => {
		const { server, keys } = await account();
		const a = listOf(server, keys);
		const b = listOf(server, keys);
		await a.create(newNoteCreation('Note', { id: A, createdAt: 1 }));
		await a.create(newNoteCreation('Kept', { id: B, createdAt: 2 }));
		const slotUuid = (await storageOf(server, keys).slotUuid(NOTES_SLOT))!;
		let armed = true;
		const release = server.hold((path, body) => {
			if (!armed || path !== '/ingest' || !JSON.stringify(body).includes(slotUuid)) return false;
			armed = false;
			return true;
		});
		const rename = a.rename(A, 'Renamed');
		await vi.waitFor(() => expect(armed).toBe(false), { timeout: 5000 });
		expect(await b.remove(A)).toMatchObject({ kind: 'written' });
		release();
		expect(await rename).toEqual({ kind: 'unknown_note', id: A });
		expect(await listOf(server, keys).read()).toMatchObject({ notes: [{ id: B, name: 'Kept' }] });
	});

	it('adds a removed note again when a create is replayed after removal; a read that shows the entry settles the request', async () => {
		const { server, keys } = await account();
		const list = listOf(server, keys);
		const request = newNoteCreation('Groceries', { createdAt: 100 });
		expect(await list.create(request)).toMatchObject({ kind: 'written' });
		const seen = notesSlotStateOf(await storageOf(server, keys).readSlot(NOTES_SLOT));
		expect(seen && isNoteCreationApplied(seen, request)).toBe(true);

		expect(await list.remove(request.id)).toMatchObject({ kind: 'written' });
		expect(await list.create(request)).toMatchObject({ kind: 'written', note: { id: request.id, name: 'Groceries', createdAt: 100 } });
		expect(await list.read()).toMatchObject({ notes: [{ id: request.id }] });
	});

	it('writes nothing over a slot that is unavailable, undecryptable or malformed', async () => {
		const { server, keys, owner } = await account();
		const storage = storageOf(server, keys);
		await createNotesList(storage).create(newNoteCreation('Note', { id: A, createdAt: 1 }));

		const offline = createNotesList(createUserStorage({
			transport: { ...server.transport, readShapeOnce: async () => { throw new TypeError('Failed to fetch'); } },
			owner,
		}));
		expect((await offline.read()).kind).toBe('unavailable');
		expect((await offline.create(newNoteCreation('x'))).kind).toBe('unavailable');

		const uuid = (await storage.slotUuid(NOTES_SLOT))!;
		const stored = () => server.tables.get('user_storage')!.get(`${owner.userHash}|${uuid}`)!;
		const replace = async (value_b64: string) => {
			const base = stored();
			const row = owner.signRow('user_storage', {
				user_hash: owner.userHash, uuid, value_b64, deleted_flag: false,
				parent_sign_hash: base.sign_hash, owner_timestamp: Number(base.owner_timestamp) + 1,
			});
			expect((await server.transport.ingest([rowMutation('user_storage', row, 'update')], owner.sign)).kind).toBe('written');
			return row.sign_hash;
		};

		const valid = await storage.readJson(uuid);
		if (valid.kind !== 'found') throw new Error('expected the notes slot');
		const malformed = await storage.writeJson(uuid, { notes: ['x'] }, valid.row);
		expect(malformed.kind).toBe('written');
		const list = listOf(server, keys);
		expect((await list.read()).kind).toBe('malformed');
		expect((await list.create(newNoteCreation('x'))).kind).toBe('malformed');
		expect((await list.remove(A)).kind).toBe('malformed');

		const storedNull = await replace(await sealJson(await deriveStorageKey(keys.cryptSkey), null));
		expect(await storage.readJson(uuid)).toMatchObject({ kind: 'found', value: null });
		expect(await list.read()).toEqual({ kind: 'malformed', reason: 'the notes slot holds null' });
		expect((await list.create(newNoteCreation('x'))).kind).toBe('malformed');
		expect((await list.rename(A, 'x')).kind).toBe('malformed');
		expect((await list.remove(A)).kind).toBe('malformed');
		// A stale read that saw no slot: the write attempt still finds the stored null and plans nothing.
		const stale = createNotesList({ readSlot: async () => ({ kind: 'absent', row: null }), updateSlot: storage.updateSlot });
		expect((await stale.create(newNoteCreation('x'))).kind).toBe('malformed');
		expect(stored().sign_hash).toBe(storedNull);

		const wrongKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
		const foreign = await replace(await sealJson(wrongKey, { notes: {} }));
		expect((await list.read()).kind).toBe('undecryptable');
		expect((await list.create(newNoteCreation('x'))).kind).toBe('undecryptable');
		expect(stored().sign_hash).toBe(foreign);
	});
});
