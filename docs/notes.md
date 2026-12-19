# Notes to self

Implementation: [`notes`](../src/notes.ts) (identities and derivations),
[`notesList`](../src/notesList.ts) (the list in User Storage) and
[`noteDialog`](../src/noteDialog.ts) (a note's dialog). API examples are in the
[SDK README](../README.md#notes-list). The service contract is
[`pq_notes_to_self.proposed.md`](https://github.com/Buckitup-chat/chat/blob/249b03f25065cb38056e4f53290b839ad2b59896/docs/pq/reqs/pq_notes_to_self.proposed.md)
(service repository, revision `249b03f`).

A note is an ordinary dialog between the account's notes identity and a note
peer derived from it and the note's id. The notes list adds no new derivation,
wire format or table: names live in the account's `notes` User Storage slot,
messages in the note's dialog.

## SDK and application boundary

| SDK | Application |
| --- | --- |
| Notes and peer derivations, dialog hashes, message keys | Holding one `AccountNotes` per session and wiping it on lock, logout or account switch |
| The `notes` slot schema, validation and change plans | Reads of the slot, durable intents, outbox delivery and retries |
| Note row builders and `checkNoteWrite` (signer, allowed rows) | Signing with the notes identity, proving ingest as it, one identity per request |
| Deletion phases and their preconditions (`planNoteDeletion`) | Gathering verified, complete state; executing each phase durably |
| Directory of named and recovered dialogs (`noteDialogDirectory`) | Reading the notes identity's `dialog_keys` rows; showing unnamed dialogs |
| Direct path through `UserStorage` (`createNotesList`) | Choosing it or its own storage pipeline |

The SDK has no offline engine, outbox, session store or UI state for notes.

## The notes list

The slot value is `{ notes: { [note_id]: { name, created_at } } }`.

- `note_id`: 16 random bytes as 32 lowercase hex characters, generated once
  per creation request (`newNoteCreation`).
- `name`: NFC, trimmed, one line, 1–128 Unicode code points when written.
  Reading accepts any non-empty string, so another client's name is shown.
- `created_at`: whole Unix seconds, 0 to `NOTE_TIMESTAMP_MAX`
  (99 999 999 999); a millisecond value is refused.
- Order: oldest first, ties by id.
- Fields this version does not know are kept on rename.

Plans take a `NotesSlotState`: `absent` (no slot, or its row is a tombstone)
or `found` with the stored value. Only `absent` is an empty list. A stored
value that is not a slot object — JSON `null` included — is `malformed`, and
no plan writes over it. Entries that are not valid metadata are reported in
`invalid` and kept.

Every change is a patch of one entry, merged by entry (`NOTES_MERGE`; in the
frontend's storage pipeline, `$keyed: ['notes']`).

| Operation | Entry present | Entry absent | Slot malformed |
| --- | --- | --- | --- |
| Create | `unchanged`, stored entry kept (renamed or not) | patch adding it | `malformed` |
| Rename | patch with the whole stored entry and the new name; `unchanged` for the same name | `unknown_note` | `malformed` |
| Remove | patch removing it, valid or not | `unchanged` | `malformed` |

## Application adapter responsibilities

### List writes

- Store the operation in a durable intent — the creation request, the id and
  new name, the id to remove — never a computed patch. Plan it again against
  the latest verified slot state on every dispatch and reconciliation. A
  replayed rename patch brings back a note removed since; a replayed create
  patch overwrites a later rename. Only a removal patch is safe to replay.
- Report a stored JSON `null` as `found`, not as an absent slot.
- Settle a creation request on a `written` or `unchanged` outcome, or on a
  verified read where `isNoteCreationApplied` is true (valid metadata under its
  id), then discard it. Before queueing a removal, settle or cancel a pending
  creation of the same note on the same device.
- Show an unavailable, unverified, undecryptable or malformed slot as such,
  never as an empty list, and do not initialize over it.

### Note dialogs

- Sign note rows with the notes identity (`openNotesAuthor`, closed after the
  operation) and the peer card with the peer (`peerCard`); route every write
  through `checkNoteWrite` and record its `signer` with the pending write.
- Never send receipts, reactions or anything else signed by the account into a
  note dialog. Subscribe to note shapes as the notes identity, not with the
  account's read-session token.
- Publish the notes identity's card, the note peer's card and the dialog key
  lazily, with the first message, after checking that the server holds no valid
  card already. Hold the cards on a server without an owner.
- Supply the dialog's current reference map to message and retraction
  builders, as for any dialog.
- Upload a note's attachments as the notes identity, over the ordinary file
  protocol (`fileUpload`): chunks signed by it, the manifest proven by it, and
  the notes identity's card on the server before the first chunk, since the
  server checks each chunk's signature against the uploader's card.
  `checkNoteWrite` takes `files` and `file_chunks` rows whose `uploader_hash`
  is the notes identity. These rows carry no dialog hash: a note's message
  that carries the file ties it to the note, and a reader holds the manifest
  and chunks to that message's sender, as in any dialog. Read them as the
  notes identity, never with the account's read session.
- Wipe `AccountNotes` when the session ends: every context of the session then
  refuses to derive keys.

### Deletion

`planNoteDeletion` returns one phase at a time: retract every message, then
mark the dialog key deleted, then remove the list entry. It verifies each row's
signature against the notes identity's key and refuses rows of another dialog
or author and repeated message tips (`invalid`). It returns `blocked` while any
evidence is unknown. Completeness itself is the adapter's statement:

- `messages: { status: 'complete', tips }` only from a read of the server's
  `dialog_messages` rows for the dialog that has caught up, holding the current
  tip of every message; `incomplete` otherwise.
- Server rows only: a retraction still in the outbox leaves its message live,
  and the next plan retracts it again from the same tip — dedupe it against the
  pending intent.
- The dialog key as `found`, `absent` (a caught-up read without a row) or
  `unknown`; the list entry from a verified read of the slot, `unknown` when the
  slot cannot be read.
- Read the state again before each phase, and keep the deletion visible until
  `done`.

### Recovered dialogs

`noteDialogDirectory` lists each named note with its dialog key `present`,
`none` or `deleted` (a deletion stopped before removing the entry), then every
dialog with a live key and no entry as `recovered`. Only signed rows of the
notes identity whose peer hash `recoveredNoteDialogContext` accepts are used;
the others are returned in `ignored`.

A recovered dialog has no note id: it cannot be derived from a peer hash, and
a new entry would mint a new id, which is another dialog. It stays unnamed. Its
context reads and deletes only: `checkNoteWrite` accepts only rows with
`deleted_flag` set, and no cards or file chunks.

## Integration limitations

These are not established by the SDK's tests, which run against a fake server.

- **Concurrent slot writes.** The service has no atomic stale-base rejection
  for User Storage ([service compatibility](backend-dependencies.md)). Keyed
  patches and re-planning reduce lost updates; they do not guarantee them away
  across devices.
- **Create after delete across devices.** A device whose create has an unknown
  outcome retries it; if another device removed the note in between, the retry
  adds it again. The slot records no removed ids, so the retrying device cannot
  tell that removal from its own lost write.
- **Deletion window.** A message written on another device between the state
  read and the dialog key's deletion is not in that plan; the next plan finds it.
- **Dialog key deletion.** The deletion row keeps the stored wrapped-key
  columns and sets `deleted_flag` with a newer `owner_timestamp`, under the
  service's last-write-wins rule for `dialog_keys`. Acceptance by a live
  service is not verified here.
- **Access modes.** `guarded` and `trust` need the account's vouch for the notes
  identity and read sessions as it; an account at the owner's maximum chain
  depth cannot keep notes on that server. Not exercised by the SDK.
- **Server owner.** A derived card must never make a server its owner; holding
  card publication on an ownerless server is the application's.
Multi-device, live-service and access-mode acceptance belongs to the
application's integration testing.
