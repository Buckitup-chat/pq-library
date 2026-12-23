import { describe, it, expect } from 'vitest';
import { generateIdentityKeys, openIdentity, type IdentityHandle } from '@buckitup/pq-client/identity';
import { buildFileDeletion } from '@buckitup/pq-client/fileUpload';
import { newFileId } from '@buckitup/pq-client/fileCrypto';
import { rowMutation, verifyRow, type RowMutation } from '@buckitup/pq-client/rows';
import { createFakePqServer, type FakePqServer } from './helpers/fakePqServer';

type Update = Extract<RowMutation, { type: 'update' }>;

let uuidSeq = 0;
const freshFileId = () => newFileId(`0192dddd-0000-7000-8000-${String(++uuidSeq).padStart(12, '0')}`);

const identityOn = async (server: FakePqServer, name: string): Promise<IdentityHandle> => {
	const me = openIdentity(generateIdentityKeys());
	const outcome = await server.transport.ingest([rowMutation('user_cards', me.userCard({ name, ownerTimestamp: 1 }))], me.sign);
	expect(outcome.kind).toBe('written');
	return me;
};

/** A committed manifest, as uploadFileChunks returns it and the application sends it. */
const committedFile = async (server: FakePqServer, uploader: IdentityHandle, ownerTimestamp = 1_790_000_000) => {
	const manifest = rowMutation('files', uploader.signRow('files', {
		file_id: freshFileId(),
		uploader_hash: uploader.userHash,
		total_size: 10,
		chunk_size: 4_194_304,
		chunk_count: 1,
		chunk_sign_hashes: ['q80='],
		owner_timestamp: ownerTimestamp,
		deleted_flag: false,
	}));
	expect((await server.transport.ingest([manifest], uploader.sign)).kind).toBe('written');
	return manifest as Extract<RowMutation, { type: 'insert' }>;
};

const storedFile = (server: FakePqServer, fileId: unknown) => server.tables.get('files')!.get(String(fileId))!;

describe('buildFileDeletion', () => {
	it('marks the file deleted through ingest: original carries file_id and uploader_hash', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann);

		const { file, mutation } = buildFileDeletion(ann, manifest);
		expect((mutation as Update).original).toEqual({ file_id: manifest.modified.file_id, uploader_hash: ann.userHash });
		expect(await server.transport.ingest([mutation], ann.sign)).toMatchObject({ kind: 'written' });

		const stored = storedFile(server, manifest.modified.file_id);
		expect(stored).toMatchObject({ deleted_flag: true, chunk_sign_hashes: [], total_size: 10, chunk_count: 1, uploader_hash: ann.userHash });
		expect(Number(stored.owner_timestamp)).toBeGreaterThan(Number(manifest.modified.owner_timestamp));
		expect(file.sign_b64).toBe(stored.sign_b64);
		expect(verifyRow('files', stored, ann.signPkey)).toEqual({ status: 'ok' });
	});

	// The regression: MUTATION_KEYS.files = ['file_id'] left uploader_hash out of
	// `original`, and chat's file_allowed answers 400 "Invalid operation".
	it('an update whose original lacks uploader_hash is refused, as chat refuses it', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann);
		const { mutation } = buildFileDeletion(ann, manifest);
		const { uploader_hash: _dropped, ...fileIdOnly } = (mutation as Update).original;

		const outcome = await server.transport.ingest([{ ...mutation, original: fileIdOnly }], ann.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 400, rejection: { error: 'Invalid operation' } });
		expect(storedFile(server, manifest.modified.file_id).deleted_flag).toBe(false);
	});

	it('deletes from the row as the files shape serves it (strings, t/f)', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann);
		const read = await server.transport.readShapeOnce<Record<string, unknown>>('files', `file_id = '${manifest.modified.file_id}'`);
		if (read.kind !== 'rows') throw new Error(read.kind);
		expect(read.rows[0]).toMatchObject({ deleted_flag: 'f', owner_timestamp: String(manifest.modified.owner_timestamp) });

		const { mutation } = buildFileDeletion(ann, read.rows[0], { ownerTimestamp: 1_790_000_001 });
		expect((await server.transport.ingest([mutation], ann.sign)).kind).toBe('written');
		expect(storedFile(server, manifest.modified.file_id)).toMatchObject({ deleted_flag: true, owner_timestamp: 1_790_000_001 });
	});

	it('takes the row + 1 when the clock is not newer (a row written in milliseconds)', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann, Date.now() + 60_000);
		const { file, mutation } = buildFileDeletion(ann, manifest);
		expect(file.owner_timestamp).toBe(Number(manifest.modified.owner_timestamp) + 1);
		expect((await server.transport.ingest([mutation], ann.sign)).kind).toBe('written');
	});

	it('refuses a timestamp that is not newer, and the service refuses one too', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann);
		const same = Number(manifest.modified.owner_timestamp);
		expect(() => buildFileDeletion(ann, manifest, { ownerTimestamp: same })).toThrow(/not newer/);

		// Built against a stale copy that claims an older timestamp.
		const { mutation } = buildFileDeletion(ann, { ...manifest.modified, owner_timestamp: same - 1 }, { ownerTimestamp: same });
		const outcome = await server.transport.ingest([mutation], ann.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 422 });
		expect(storedFile(server, manifest.modified.file_id).deleted_flag).toBe(false);
	});

	it('only the uploader deletes', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const bob = await identityOn(server, 'Bob');
		const manifest = await committedFile(server, ann);
		expect(() => buildFileDeletion(bob, manifest)).toThrow(/another uploader/);

		const { mutation } = buildFileDeletion(ann, manifest);
		// Ann's mutation, Bob's key proof: original names Ann, so the proof fails.
		expect(await server.transport.ingest([mutation], bob.sign)).toMatchObject({ kind: 'rejected', status: 400 });

		// Bob signs Ann's row and names himself in original: his proof holds, the row's signature is not Ann's.
		const { mutation: forged } = buildFileDeletion({ userHash: ann.userHash, signRow: bob.signRow.bind(bob) }, manifest);
		const outcome = await server.transport.ingest([{ ...forged, original: { ...(forged as Update).original, uploader_hash: bob.userHash } }], bob.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 422 });
		expect(storedFile(server, manifest.modified.file_id).deleted_flag).toBe(false);
	});

	it('the service applies only the deletion fields; the rest of the row stays signed as stored', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann);
		const resized = ann.signRow('files', { ...manifest.modified, total_size: 99, chunk_sign_hashes: [], deleted_flag: true, owner_timestamp: 1_790_000_005 });
		const outcome = await server.transport.ingest([rowMutation('files', resized, 'update')], ann.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 422 });
	});

	it('refuses a file deleted already', async () => {
		const server = createFakePqServer();
		const ann = await identityOn(server, 'Ann');
		const manifest = await committedFile(server, ann);
		const { file } = buildFileDeletion(ann, manifest);
		expect(() => buildFileDeletion(ann, file)).toThrow(/deleted already/);
	});
});
