import { describe, it, expect } from 'vitest';
import type { IdentityHandle } from '@buckitup/pq-client/identity';
import { buildFileDeletion } from '@buckitup/pq-client/fileUpload';
import { newFileId } from '@buckitup/pq-client/fileCrypto';
import { rowMutation, verifyRow, type RowMutation } from '@buckitup/pq-client/rows';
import { createFakePqServer, identityOn, type FakePqServer } from './helpers/fakePqServer';

type Update = Extract<RowMutation, { type: 'update' }>;

const T0 = 1_790_000_000;

// Every test commits one file on a server of its own.
const FILE_ID = newFileId('0192dddd-0000-7000-8000-000000000001');

/** A committed manifest's row, as uploadFileChunks returns it in manifest.modified and the application sends it. */
const committedFile = async (server: FakePqServer, uploader: IdentityHandle, ownerTimestamp = T0) => {
	const manifest = rowMutation('files', uploader.signRow('files', {
		file_id: FILE_ID,
		uploader_hash: uploader.userHash,
		total_size: 10,
		chunk_size: 4_194_304,
		chunk_count: 1,
		chunk_sign_hashes: ['q80='],
		owner_timestamp: ownerTimestamp,
		deleted_flag: false,
	}));
	expect((await server.transport.ingest([manifest], uploader.sign)).kind).toBe('written');
	return (manifest as Extract<RowMutation, { type: 'insert' }>).modified;
};

const storedFile = (server: FakePqServer, fileId: unknown) => server.tables.get('files')!.get(String(fileId))!;

const setup = async (ownerTimestamp = T0) => {
	const server = createFakePqServer();
	const ann = await identityOn(server, 'Ann');
	return { server, ann, row: await committedFile(server, ann, ownerTimestamp) };
};

describe('buildFileDeletion', () => {
	it('marks the file deleted through ingest: original carries file_id and uploader_hash', async () => {
		const { server, ann, row } = await setup();

		const { file, mutation } = buildFileDeletion(ann, row, T0 + 1);
		expect((mutation as Update).original).toEqual({ file_id: row.file_id, uploader_hash: ann.userHash });
		expect(await server.transport.ingest([mutation], ann.sign)).toMatchObject({ kind: 'written' });

		const stored = storedFile(server, row.file_id);
		expect(stored).toMatchObject({ deleted_flag: true, chunk_sign_hashes: [], total_size: 10, chunk_count: 1, uploader_hash: ann.userHash, owner_timestamp: T0 + 1 });
		expect(file.sign_b64).toBe(stored.sign_b64);
		expect(verifyRow('files', stored, ann.signPkey)).toEqual({ status: 'ok' });
	});

	// The regression: MUTATION_KEYS.files = ['file_id'] left uploader_hash out of
	// `original`, and chat's file_allowed answers 400 "Invalid operation".
	it('an update whose original lacks uploader_hash is refused, as chat refuses it', async () => {
		const { server, ann, row } = await setup();
		const { mutation } = buildFileDeletion(ann, row, T0 + 1);
		const { uploader_hash: _dropped, ...fileIdOnly } = (mutation as Update).original;

		const outcome = await server.transport.ingest([{ ...mutation, original: fileIdOnly }], ann.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 400, rejection: { error: 'Invalid operation' } });
		expect(storedFile(server, row.file_id).deleted_flag).toBe(false);
	});

	it('deletes from the row as the files shape serves it (strings, t/f)', async () => {
		const { server, ann, row } = await setup();
		const read = await server.transport.readShapeOnce<Record<string, unknown>>('files', `file_id = '${row.file_id}'`);
		if (read.kind !== 'rows') throw new Error(read.kind);
		expect(read.rows[0]).toMatchObject({ deleted_flag: 'f', owner_timestamp: String(T0) });

		const { mutation } = buildFileDeletion(ann, read.rows[0], T0 + 1);
		expect((await server.transport.ingest([mutation], ann.sign)).kind).toBe('written');
		expect(storedFile(server, row.file_id)).toMatchObject({ deleted_flag: true, owner_timestamp: T0 + 1 });
	});

	it('the documented timestamp works for a row written in milliseconds', async () => {
		const { server, ann, row } = await setup(Date.now() + 60_000);
		const nowSeconds = Math.floor(Date.now() / 1000);
		const { file, mutation } = buildFileDeletion(ann, row, Math.max(nowSeconds, Number(row.owner_timestamp) + 1));
		expect(file.owner_timestamp).toBe(Number(row.owner_timestamp) + 1);
		expect((await server.transport.ingest([mutation], ann.sign)).kind).toBe('written');
	});

	it('refuses a timestamp that is not newer, and the service refuses one too', async () => {
		const { server, ann, row } = await setup();
		expect(() => buildFileDeletion(ann, row, T0)).toThrow(/not newer/);

		// Built against a stale copy: an older version of the row, signed by Ann.
		const stale = ann.signRow('files', { ...row, owner_timestamp: T0 - 1 });
		const { mutation } = buildFileDeletion(ann, stale, T0);
		const outcome = await server.transport.ingest([mutation], ann.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 422 });
		expect(storedFile(server, row.file_id).deleted_flag).toBe(false);
	});

	it('only the uploader deletes', async () => {
		const { server, ann, row } = await setup();
		const bob = await identityOn(server, 'Bob');
		expect(() => buildFileDeletion(bob, row, T0 + 1)).toThrow(/another uploader/);

		const { mutation } = buildFileDeletion(ann, row, T0 + 1);
		// Ann's mutation, Bob's key proof: original names Ann, so the proof fails.
		expect(await server.transport.ingest([mutation], bob.sign)).toMatchObject({ kind: 'rejected', status: 400 });

		// Bob signs Ann's row and names himself in original: his proof holds, the row's signature is not Ann's.
		const { mutation: forged } = buildFileDeletion({ userHash: ann.userHash, signPkey: ann.signPkey, signRow: bob.signRow.bind(bob) }, row, T0 + 1);
		const outcome = await server.transport.ingest([{ ...forged, original: { ...(forged as Update).original, uploader_hash: bob.userHash } }], bob.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 422 });
		expect(storedFile(server, row.file_id).deleted_flag).toBe(false);
	});

	it('the service applies only the deletion fields; the rest of the row stays signed as stored', async () => {
		const { server, ann, row } = await setup();
		const resized = ann.signRow('files', { ...row, total_size: 99, chunk_sign_hashes: [], deleted_flag: true, owner_timestamp: T0 + 5 });
		const outcome = await server.transport.ingest([rowMutation('files', resized, 'update')], ann.sign);
		expect(outcome).toMatchObject({ kind: 'rejected', status: 422 });
	});

	it('refuses a file deleted already and a row missing a signed column', async () => {
		const { server, ann, row } = await setup();
		const { file } = buildFileDeletion(ann, row, T0 + 1);
		expect(() => buildFileDeletion(ann, file, T0 + 2)).toThrow(/deleted already/);
		const { chunk_count: _gone, ...partial } = row;
		expect(() => buildFileDeletion(ann, partial, T0 + 1)).toThrow(/lacks signable field\(s\): chunk_count/);
	});

	it('refuses a row whose sign_b64 does not verify under the uploader\'s key, before the service would answer 422', async () => {
		const { server, ann, row } = await setup();
		const bob = await identityOn(server, 'Bob');
		// A copy altered after signing: the stored signature no longer covers it.
		expect(() => buildFileDeletion(ann, { ...row, owner_timestamp: T0 - 1 }, T0)).toThrow(/does not verify under the uploader's key/);
		// Ann's row signed by Bob's key.
		expect(() => buildFileDeletion(ann, bob.signRow('files', row), T0 + 1)).toThrow(/does not verify under the uploader's key/);
		// A row without sign_b64 is not checked here: the service verifies the signature it gets.
		const { sign_b64: _unsigned, ...unsigned } = row;
		expect(buildFileDeletion(ann, unsigned, T0 + 1).file.deleted_flag).toBe(true);
	});

	// chat's shape plug leaves an empty bytea[] as Postgres's text "{}".
	it('a deleted row as the shape serves it verifies: chunk_sign_hashes "{}"', async () => {
		const { server, ann, row } = await setup();
		const { mutation } = buildFileDeletion(ann, row, T0 + 1);
		expect((await server.transport.ingest([mutation], ann.sign)).kind).toBe('written');
		const served = { ...storedFile(server, row.file_id), chunk_sign_hashes: '{}', deleted_flag: 't', owner_timestamp: String(T0 + 1) };
		expect(verifyRow('files', served, ann.signPkey)).toEqual({ status: 'ok' });
		expect(() => buildFileDeletion(ann, served, T0 + 2)).toThrow(/deleted already/);
	});

	it('refuses a row without a numeric owner_timestamp', async () => {
		const { ann, row } = await setup();
		const { sign_b64: _unsigned, ...unsigned } = row;
		expect(() => buildFileDeletion(ann, { ...unsigned, owner_timestamp: null }, T0 + 1)).toThrow(/not newer/);
		expect(() => buildFileDeletion(ann, { ...unsigned, owner_timestamp: 'x' }, T0 + 1)).toThrow(/not newer/);
	});
});
