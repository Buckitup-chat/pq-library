# File upload

`@buckitup/pq-client/fileUpload` uploads a file's encrypted chunks to a device
and returns the signed `files` manifest that commits them;
`buildFileDeletion` marks a committed file deleted
(§ [Deleting a file](#deleting-a-file)). The upload's wire protocol is
the service's file storage specification,
[`pq_files.done.md` §2 and §4](https://github.com/Buckitup-chat/chat/blob/b1a11dd01c06d07ac7ed0132b02509fe36efd43d/docs/pq/reqs/files/pq_files.done.md),
answered by
[`FileChunkController.create/2`](https://github.com/Buckitup-chat/chat/blob/b1a11dd01c06d07ac7ed0132b02509fe36efd43d/lib/chat_web/controllers/file_chunk_controller.ex)
and
[`UploadOwner`](https://github.com/Buckitup-chat/chat/blob/b1a11dd01c06d07ac7ed0132b02509fe36efd43d/lib/chat/data/file/upload_owner.ex).

## What the SDK does and what the application keeps

`uploadFileChunks` encrypts each 4 MiB chunk under the file's secret, signs its
`file_chunks` row, PUTs the bytes with the signed row in the headers, and signs
the `files` manifest over the chunk signatures the device holds.

The application keeps:

- `file_id` and `enc_secret`, minted together and stored durably before the
  first PUT (§4.1), so an interrupted upload resumes with the same pair;
- the file's bytes, its queue, progress display and cancellation;
- reading the device's `file_chunks` rows (`readChunkRows`);
- its chunk cache (`onChunkStored`);
- what to do after `FileIdTakenError` or `NoWriteRightsError`;
- committing the manifest. The SDK returns it as a mutation and does not send
  it: an HTTP answer to one request is not the application's durable delivery
  or the device's acceptance of the file.

## API

```ts
uploadFileChunks(opts): Promise<{ fileId, encSecretB64, size, chunkCount, manifest }>
```

| Option | Meaning |
| --- | --- |
| `apiUrl` | The server's `/electric/v1` base; chunks go to `PUT {apiUrl}/file_chunk/{file_id}/{index}` |
| `fetch` | Optional; the global `fetch` otherwise |
| `bytes` | The whole file; an empty file is one sealed chunk |
| `uploaderHash`, `signSkey`, `signPkey` | The uploading identity: its `user_hash`, the key that signs chunk rows and the manifest, and the key stored rows are verified under |
| `fileId`, `encSecretB64` | The pair the application keeps |
| `readChunkRows(fileId, signal?)` | The device's `file_chunks` rows of the file by index, as the shape serves them (§ Stored rows); pass the signal to the underlying read |
| `resuming` | Chunks may already be on the device: read them first and skip the ones that verify |
| `onProgress({ fileId, done, total })` | After each chunk is on the device, in chunks |
| `onChunkStored(fileId, index, encrypted, dataHash)` | Only for a chunk the device accepted from this call; not awaited |
| `signal` | Aborts the PUT in flight, any wait, and every later step |

`manifest` is the `files` insert mutation (`rowMutation`), signed with
`signSkey`; `chunk_sign_hashes[i]` is base64 SHA3-512 of the raw signature bytes
of the chunk the device holds at index `i`.

## Answers

| Device answer | Result |
| --- | --- |
| 200 | The chunk is stored |
| 409 `chunk exists` | The device holds another signed chunk at that index and never replaces it: the stored row is bound (§ Stored rows) |
| 403 `uploader mismatch` | `FileIdTakenError`: another uploader holds `fileId`. Only a new `file_id` and `enc_secret` can upload the file; the SDK does not mint them |
| 403 `not_in_trust_chain` | `NoWriteRightsError`: the device's write gate refuses this identity |
| 429 | Waited out as `Retry-After` says (whole seconds, at most 10 s; 1 s when missing, negative or not a number), up to 8 times per chunk |
| Anything else | `Error` with `chunk {index} rejected: HTTP {status} {error}` |

Neither 403 is retried: another PUT gets the same answer. A body that is not
JSON or has no `error` is read as text, so the message still names the status.

## Stored rows, 409 and resume

After a 409 the manifest must bind the stored chunk's signature, never the one
just refused, and the refused bytes are not passed to `onChunkStored`.

`readChunkRows` should read a fresh snapshot of the `file_chunks` shape
(`file_id='…'`). Binary columns may be unpadded base64, `\x` hex or bytes;
integers may be strings. A read that fails counts as no rows, except cancellation,
which rejects the upload with the signal's reason. Cancellation ends the upload's
wait even if the reader ignores the signal; such an underlying read can still run
until it settles. A row missing
after a 409 is read again, three reads two seconds apart, and the upload then
fails with `chunk {i} of {file} is held on the device, but its row has not
arrived`.

A stored row is bound only when it names this `file_id` and index, this
uploader, the size this chunk has when sealed, and its signature verifies under
`signPkey`. `uploader_hash` alone proves nothing, since anyone can write it into
a row. After a 409 a row that fails ends the upload with `chunk {i} of {file}
is held by another upload`. On resume a row that fails is not bound; the chunk
is sent and the device's answer decides, so resume is never weaker than the 409
path.

A verified row proves that this identity signed a chunk of this size for this
`file_id` and index. It does not prove that the chunk was sealed under
`encSecretB64`: the SDK does not download stored ciphertext. That rests on the
application's pairing rule: a `file_id` is minted with its `enc_secret`, kept
with it before the first PUT, and never used with another secret. A reader of
the file detects a chunk sealed under another secret when it does not decrypt.

## Example

```ts
import { generateEncSecret, newFileId } from '@buckitup/pq-client/fileCrypto';
import { toBase64 } from '@buckitup/pq-client/signature';
import { FileIdTakenError, uploadFileChunks } from '@buckitup/pq-client/fileUpload';

const fileId = newFileId(uuidV7());
const encSecretB64 = toBase64(generateEncSecret());
await keepDurably({ fileId, encSecretB64 });

const { manifest } = await uploadFileChunks({
	apiUrl: 'https://device.example/electric/v1',
	bytes,
	uploaderHash: identity.userHash,
	signSkey,
	signPkey: identity.signPkey,
	fileId,
	encSecretB64,
	readChunkRows: async (id, signal) => {
		const read = await server.readShapeOnce<Record<string, unknown>>('file_chunks', `file_id='${id}'`, { signal });
		if (read.kind !== 'rows') throw new Error(`file_chunks read: ${read.kind}`);
		return new Map(read.rows.map((row) => [Number(row.chunk_index), row]));
	},
	signal,
});
await commitDurably(manifest);
```

`keepDurably` and `commitDurably` are the application's. On access mode
`trust`, read the shape with a read session's bearer token.

## Deleting a file

```ts
buildFileDeletion(uploader, row, ownerTimestamp): { file, mutation }
```

`buildFileDeletion` marks the uploader's file deleted. It re-signs the `files`
row with `deleted_flag = true`, an empty `chunk_sign_hashes` and
`ownerTimestamp`, and returns the signed row and the `files` update.
The update's `original` carries `file_id` and `uploader_hash`: the service
finds the row by `file_id` and takes the uploader whose key proof it checks
from `original.uploader_hash`
([`File.Validation.file_allowed`](https://github.com/Buckitup-chat/chat/blob/a2727f38a591560cda740b56758219a1767ed703/lib/chat/data/file/validation.ex)).
Without `uploader_hash` the update is refused with 400 `Invalid operation`;
pq-client up to 1.8.0 built `files` updates that way.

| Argument | Meaning |
| --- | --- |
| `uploader` | The uploading identity (`userHash`, `signPkey`, `signRow`); another identity's file throws `TypeError` |
| `row` | The stored `files` row as the shape serves it (integers may be strings, booleans `t`/`f`), or `manifest.modified` of the manifest `uploadFileChunks` returned (an insert: `manifest.type === 'insert'` narrows the type). A row missing a signed column throws `TypeError` naming the columns; a row whose `sign_b64` does not verify under `uploader.signPkey` throws `TypeError` |
| `ownerTimestamp` | Must be newer than the row's `owner_timestamp`, or it throws `TypeError` |

A row that is deleted already throws `TypeError`. The SDK reads no clock and
does not send the mutation. Take the current Unix second, or the row's
timestamp + 1 when that is not newer (a row written in milliseconds), and send
the mutation with the uploader's key proof:

```ts
const nowSeconds = Math.floor(Date.now() / 1000);
const row = storedRow; // or manifest.modified
const { mutation } = buildFileDeletion(identity, row, Math.max(nowSeconds, Number(row.owner_timestamp) + 1));
const outcome = await transport.ingest([mutation], identity.sign);
```

There is no `deleteFile(ctx, fileId)`: this module reads no `files` rows. Keep
the manifest `uploadFileChunks` returned, or read the row from the `files`
shape (`file_id='…'`; on access mode `trust` with a read session for `file`).

The service's delete changeset sets `deleted_flag`, `chunk_sign_hashes`,
`owner_timestamp` and `sign_b64`; the other columns stay as stored. It
verifies the signature over the whole row under the stored uploader's key, so
only the uploader can delete. A row that carries `sign_b64` must verify under
the uploader's key before `buildFileDeletion` signs anything: an altered copy
throws `TypeError` here rather than coming back as 422. An older version of
the row that the uploader did sign passes this check, and the service answers
422 because its stored row is newer: read the row again and rebuild.

| Service answer | Meaning |
| --- | --- |
| 200 `{txid}` | The file is marked deleted |
| 400 `Invalid operation` | The key proof is not by the uploader `original` names, or the server has no card for it |
| 422 `validation_failed` | The signature is not the stored uploader's, or `owner_timestamp` is not newer than the stored row's |
| 403 `not_in_trust_chain` | On a gated server: the owner's chain does not reach the uploader for `device.<id>.storage.write.file` |

An update needs the stored row on the server it is sent to. A deletion built
from `manifest.modified` before the manifest insert committed, or sent to a
server the row has not synced to (one account may live on several servers),
is refused; it is not a key-proof problem.

On `{ kind: 'unknown' }` (sent, no answer) read the row back before retrying:
if the deletion landed, a retry with the same `ownerTimestamp` answers 422.

### After deletion

- The `files` row stays as a tombstone: uploader, sizes and timestamps, with
  `chunk_sign_hashes` empty. A peer-sync upsert with a newer
  `owner_timestamp` rewrites every column but `file_id` and
  `uploader_hash`.
- The server removes the chunks on its hourly collection while it runs
  ([`File.GC`](https://github.com/Buckitup-chat/chat/blob/a2727f38a591560cda740b56758219a1767ed703/lib/chat/data/file/gc.ex)):
  the first run is one hour after the server starts, and each run schedules
  the next. A server restarted more often than hourly may never collect.
- Until the collection has run, `GET /file_chunk/{file_id}/{index}` answers
  200 with the chunk; afterwards 404. A GET never answers 410: 410
  `file deleted` is the answer to a chunk PUT for a deleted file.
- Each server removes only its own copy; a peer does so after the deleted row
  has synced to it and its own collection has run. Copies in clients' caches
  are out of the server's reach.

The SDK's tests run the deletion against a fake server that models this
contract (primary key and uploader in `original`, the uploader's proof and
signature, a newer timestamp). They are not a check against a running service.
