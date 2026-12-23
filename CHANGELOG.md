# Changelog

Semver. A change of the wire protocol or of a derivation is a major version
and is announced to partners. Prereleases carry `-rc.N` and the `next`
dist-tag.

## [Unreleased]

### Added

- `fileUpload`: `buildFileDeletion(uploader, row, ownerTimestamp)` marks the
  uploader's file deleted: the `files` row re-signed with
  `deleted_flag = true`, empty `chunk_sign_hashes` and `ownerTimestamp`,
  which must be newer than the row's, returned as `{ file, mutation }`.
  `row` is the stored row as the shape serves it or `manifest.modified` of
  the manifest `uploadFileChunks` returned; a row that carries `sign_b64`
  must verify under the uploader's key. The server removes the chunks on its
  hourly collection while it runs; until then a chunk GET answers 200, then
  404, never 410. See
  [Deleting a file](docs/file-upload.md#deleting-a-file).
- `types` and `rows`: `FileRow`.

### Fixed

- `rows`: a `files` update's `original` carries `uploader_hash` next to
  `file_id`. The service reads the uploader from `original`, so every `files`
  update `rowMutation` built was refused with 400 `Invalid operation`.
- `schema`: an empty `bytea[]` as the shape serves it (`"{}"`, which chat's
  shape plug leaves as Postgres text) reads as an empty list, so a deleted
  `files` row verifies.

## [1.8.0] - 2026-12-23

### Added

- `reviews`: contacts-only reviews: write, edit, delete, the review list
  key in User Storage, its delivery and rotation, reading a contact's
  reviews. A contact review is a `contact_review` row (`crv_` hash) with its
  `contact_review_list` row; public reviews are not read. See
  [Reviews](docs/reviews.md). An optional `cards` card cache in
  the context. In a venue with `review_access = invite_only`,
  `writeContactsReview` and `publishContactsReview` take `{ nonce }`, the
  nonce of a review write token bound to the author, and send it with the
  review insert only. A refused review insert is checked against the stored
  review (one by the author under its review_hash, in any revision, counts
  as written), so a resend after a lost answer or a failed list step
  finishes. `inviteRefusalOf` and `INVITE_REFUSALS` classify the gate's
  refusals (`nonce_required`, `not_invited`, `nonce_rejected`).
- `transport`: `ingest(mutations, sign, { nonce })` sends `auth.nonce` next
  to the key proof; `isWriteNonce` and `assertWriteNonce` check its format
  (24 bytes, base64url without padding). `ingestEach`,
  `ingestEachResponse` and `publishUserCard` take `IngestEachOptions`,
  which refuses a nonce at the type level.
- `origins`: `ensureOriginSetting` (a default that keeps an explicit value or removal), `readOriginSetting`.
- `content`: the `review_list_key` message part.
- `rows` and `schema`: the `contact_review` and `contact_review_list`
  relations (sign hashes `crvs_`, `crvls_`), as chat PR #1059 merged them;
  `ContactReviewRow` and `ContactReviewListRow` in `types`.

- `deviceAccounts`: the device's list of accounts as a standard of the
  library, in the format BuckitUp's app keeps (`pq-vaults-registry` and
  `pq-vault-owner-<vaultId>` in the vault storage), so every BuckitUp
  frontend of an origin sees the same accounts. `readDeviceAccounts`,
  `rememberDeviceAccount`, `forgetDeviceAccount` and `renameDeviceAccount`
  change the list under BuckitUp's app's Web Lock `pq-restore`
  (`DEVICE_ACCOUNTS_LOCK`; not reentrant) and keep fields they do not know;
  `withDeviceAccountsLock` runs several steps under it with a bounded wait
  (`DeviceAccountsBusyError`), inside which changes pass `locking: 'held'`.
  `readDeviceAccounts(storage, { visible: true })` reads the list as the app
  shows it: a failed restore replaced by the entry it replaced, or left out
  (`shownDeviceAccount`). See
  [Accounts on this device](README.md#accounts-on-this-device).
- `vault`: `readIdentityKeysWhole` (the keys and whether the vault holds a
  seed, in one read) and `prfVaultStored` (whether a vault's entries are on
  the device, without opening it).


- `reviews`: photos. `photos` in `ReviewContentInput`, `ReviewContent` and
  `OpenedReview` (`[]` when absent): message `image` parts (`ReviewPhoto`),
  uploaded with `uploadFileChunks` as for a message, written after the place
  as one `{"image": [...]}` element each. This module from 1.8.0 on still
  reads rating, text and place of such a review, and the chat server's
  LiveView reader reads its rating and text without the photos.
  A malformed photo is skipped on read and refused on write, before
  `writeContactsReview` makes a list key; an opened photo carries the author
  as `uploaderHash`. `editReview` keeps the photos it reads when `photos` is
  left out and removes them on `[]`; a place left out is removed, as before.
  An editor without photo support drops the photos on any edit: upgrade every device that
  edits. See [Reviews](docs/reviews.md#photos).
- `content`: `isFileId` (a file id as the server admits it),
  `isImageFileRef` (an image part with a valid file id, key, size, layout and
  a JSON tail) and `imagePartFromWire` (one `{"image": [...]}` element held
  to that, nothing coerced). Message decoding is unchanged.

### Changed

- `messaging`: `prfVaultSource` lists the account it makes on the device's
  list, so BuckitUp's app on the same site signs in to it, and opens only
  accounts it made itself (a source with nothing under `storageKey` has
  nothing, whatever the list holds). It keeps JSON
  `{"vault_id":…,"user_hash":…}` (`"keys_only":true` for `save()`'s keys)
  under `storageKey`; a bare vault id (1.7.0) is read as before. `create()`
  lists the account it makes (waiting at most 10 s for the list's lock;
  when it cannot, `onDeviceListError`, and a later `load()` lists it);
  `save(keys)` (keys only) never lists. `load()` opens the vault the list
  shows for the account now (after a passkey change in the app, the new
  one, which `vault_id` then remembers; never a vault it cannot open
  here), else the remembered vault if it is still there; it lists a whole
  account the list does not have unless its vault has an owner record (one
  this library listed and the list no longer has). `clear()` first lists
  such an account it would let go of (one prompt, best effort); `save()`
  and `create()` leave it unlisted. When the account cannot be opened here, `load()` fails with
  `DeviceAccountUnavailableError` (with a `reason`, described by
  `describeIdentityError`), `has()` stays true and nothing is opened, made,
  listed or dropped in its place. Only `save()`'s keys-only vault is ever
  dropped by default, and only while the list has no entry for it;
  `clear()` forgets the pointer and `save()` / `create()` make their vault
  beside a kept one. `clear({ deleteAccount: true })`, under the list's
  lock (bounded wait), drops a listed account's vault and entry only when
  the vault's owner record names the account (or there is none and the
  vault is the source's own), and fails unless the entry is gone; an
  account the list does not have loses the source's own vault of it; the
  vault the pointer remembers goes too; a vault gone already leaves only
  the entry to remove. For the user's explicit decision only.
  `IdentitySource.create`
  takes an optional `{ name }`, which `startIdentity` passes, and
  `IdentitySource.clear` an optional `{ deleteAccount }`.
- BuckitUp's app (chat-frontend) still writes the list from its own copy;
  to change there: read the list again under `withRestoreLock` before
  writing it, and keep it through `@buckitup/pq-client/deviceAccounts`.
  Opening an account another frontend made (one account per browser across
  frontends) is a later step after that change.


- `reviews`: `editReview` with `photos` left out now opens the current
  version and returns `undecryptable` when it does not open under the review
  key. Passing `photos` skips this.
  `writeContactsReview` checks the whole input (origin, timestamp, content)
  before it makes a list key.

### Fixed

- `messaging`: `send` remembers the dialog key it saw or wrote for a pair
  of identities, as an open chat does, and no longer reads `dialog_keys`
  before every message. A note sent as several messages (words, then each
  photo) made one extra read per message.

## [1.7.0] - 2026-12-19

### Added

- `messaging`: two-party messaging for a UI, as BuckitUp's partner sites
  use it between a guest and a venue. `createMessagingClient` starts an
  identity from a source and publishes its card (`startIdentity`), renames
  the card (`renameCard`), sends a note without a session (`send`), and
  opens a live chat (`openChat`), a venue's inbox of guests
  (`openVenueInbox`) and an owner's venues (`openOwner`). Sessions are
  observable stores. `prfVaultSource` keeps the identity in a passkey
  vault; its `create()` stores a whole account with its seed
  (`writeAccountKeys`). See [Messaging](README.md#messaging).
- `cardCache` reads a user's card verified (`readVerifiedCard`) and caches
  found cards. `dialogSend.sendMessage` writes one message, with the
  sender's `dialog_keys` row first when the server has none, and refuses
  content over `MESSAGE_CONTENT_MAX` before writing anything.
  `dialogReader` opens a dialog's rows for one identity, with the opened
  parts. `chat`, `venueInbox`, `venueOwner`, `identitySource` and `store`
  are the modules `messaging` gathers.
- `checkNoteWrite` accepts attachment manifests and chunks whose
  `uploader_hash` is the notes identity. It rejects a different uploader
  with `wrong_author`. A recovered note can retract a file. The wire
  format and upload protocol are unchanged.

## [1.6.0] - 2026-12-18

### Added

- `accountSeed` derives all five account keys from a random 32-byte seed and
  encodes the seed as a 24-word BIP-39 English recovery phrase. Use
  `generateAccount` to create an account and `accountSeedFromPhrase` with
  `seededAccount` to recover it. The
  [account seed contract](README.md#account-seed-and-recovery-phrase) documents
  the derivation and encoding. The word list comes from `@scure/bip39` 1.6.0.
- `personas` adds [persona/v2](README.md#personas-v2). Each v2 persona has its
  own seed and recovery phrase. Both versions share an index space, and
  `scanPersonaCardsByVersion` can recover both identities when verified v1
  and v2 cards exist at the same index.
- `accountBackup` adds `matchPublishedCard` to check a caller-verified,
  undeleted card against the keys of a recovered account or derived persona.
  It keeps the published certificates and returns the account's backup
  fields when the card and keys match.
- `vault` adds `writeAccountKeys` and `readAccountSeed` to store and read an
  account with its seed. A write can be retried after interruption.
  `VaultOccupiedError` protects a vault that holds another account or the
  same account's seedless keys.
- `keyring` records persona lineage and v1 migration markers alongside the
  stored keys. `personaMigrationPatch` adds entries with insert-only guards
  so a retry preserves an existing entry and does not repeat a recorded v1
  migration.
- `keyring` records detach timestamps in `detached` while keeping the
  `null` entry used by 1.5.0 readers. `planKeyringCopyRestore` retains
  surviving tombstones and migration markers without restoring over a
  detach. `planKeyringSnapshotRestore` can restore over a detach only when
  its tombstone predates the snapshot. Consumers can use `insertGuardBlocks`
  to enforce the patch guards on the revision they write against.
- `identitySet` adds `listAccountPersonas` to reconcile the legacy persona
  slot and validated keyring entries. It lists identities by account ID
  separately from reserved indexes. The caller chooses which listing to use
  until a v1 move is recorded.

### Changed

- `accountBackup`, `keyring` and `vault` accept an optional `account_seed`.
  When present, it must be well-formed and match all five stored keys
  including the guardian meta seed. A v2 persona's keyring entry requires
  its seed. Existing seedless accounts and v1 personas still open, and the
  v1 persona and notes derivations are unchanged.
- `identitySet` opens validated keyring personas with their stored keys and
  walks their own keyrings. It reports mismatched lineage as damaged, and
  a legacy listing cannot restore a persona whose recorded move has ended.

### Fixed

- `accountBackup` no longer coerces non-string fields to text during
  extraction.
- `vault` discards cached values after a failed PRF vault write or clear.
  Key and seed reads wait for a concurrent account write in the same
  JavaScript realm to settle.

### Tests

- Golden vectors for account/v1 and persona/v2, recovery phrase validation,
  and checks for malformed seeds, key mismatches and interrupted vault writes.
- Coverage for v1/v2 index collisions, persona migration and lineage, keyring
  restore guards and published-card matching.

## [1.5.0] - 2026-12-11

### Added

- `accountBackup`: signer binding for early recovery checks and full account
  backup inspection for keyring imports, with typed faults and field pickers.
  The existing wire payload and key derivations are unchanged.
- `personas`: slot parsing and patching, free-index selection and recovery
  scanning from caller-provided card reads.
- `keyring`: slot format, patching and admission of only inspected account
  entries, with damage descriptions supplied by the consumer.
- `identitySet`: bounded traversal of personas and added accounts, including
  cycle handling, incomplete reads and wiping keys opened during the walk.

## [1.4.0] - 2026-12-01

### Added

- `notesList`: the account's list of notes to self in the `notes` User Storage
  slot, `{ notes: { [note_id]: { name, created_at } } }`. Name and timestamp
  validation (`normalizeNoteName`, `isNoteTimestamp`, `newNoteCreation` with an
  id generated once per request); `parseNotesSlot`, `notesListFromRead` and
  `notesSlotStateOf` tell an absent slot from a malformed one, a stored JSON
  `null` included; pure keyed change plans `planCreateNote`, `planRenameNote`,
  `planRemoveNote`, `applyNotesPatch` and `isNoteCreationApplied`;
  `createNotesList` applies them through `UserStorage`, planning again on every
  write attempt.
- `noteDialog`: a note's dialog between the notes identity and the note peer.
  `noteDialogContext`, `recoveredNoteDialogContext`, `openNotesAuthor`,
  `notesAuthorCard`; row builders for the dialog key, messages, edits,
  retractions and the dialog key's deletion, and `openNoteMessage`;
  `checkNoteWrite` for the signer and the rows a note allows; `planNoteDeletion`
  over verified, complete state; `noteDialogDirectory` for named and recovered
  dialogs. Built on the existing notes and dialog derivations: no new
  cryptography or wire format.
- `storage`: an update's change function receives `{ found }` as a second
  argument, telling a stored JSON `null` from an absent row
  (`StorageChange`). Existing one-argument change functions are unaffected.
- [Notes to self](docs/notes.md): the SDK and application boundary, adapter
  responsibilities and integration limits.

### Tests

- Notes list: validation, absent and malformed slots, repeated and concurrent
  operations through the fake server, rename racing a removal, re-planning
  against the latest state.
- Note dialogs: deterministic contexts, rows built and opened across devices,
  write rules for named and recovered dialogs, deletion phases and their
  preconditions, the directory's verification of `dialog_keys` rows.
- The packed-consumer check imports and exercises `derivedIdentity`, `notes`,
  `notesList` and `noteDialog`.

## [1.3.1] - 2026-11-27

### Fixed

- `fileUpload`: cancellation ends pending stored-row reads, including readers
  that ignore the forwarded signal, and is checked after chunk PUTs and before
  signing the manifest. An aborted upload rejects with the signal's reason
  instead of returning a manifest or treating cancellation as missing rows.

## [1.3.0] - 2026-11-27

### Added

- `fileUpload`: `uploadFileChunks` encrypts and signs a file's chunks, PUTs
  them to `{apiUrl}/file_chunk/{file_id}/{index}` and returns the signed
  `files` manifest as a mutation for the application to commit. 403
  `uploader mismatch` throws `FileIdTakenError`, 403 `not_in_trust_chain`
  throws `NoWriteRightsError`, neither retried; 429 is waited out as
  `Retry-After` says, bounded and abortable. After 409, and on resume, a stored
  chunk is bound only when its row names this file, index, uploader and sealed
  size and its signature verifies under the uploader's `signPkey`; the manifest
  then binds that stored signature.

## [1.2.0] - 2026-11-26

### Added

- `personas`: identities an account derives from its own keys and an index
  (HKDF-SHA3-256, salt `buckitup/persona/v1`, info I2OSP(index, 4) || label,
  labels `sign`, `crypt`, `contact`, `evm`, `meta`). `derivePersona`,
  `accountPersonas` (several indexes from one extract, `userHash` alone),
  `personaPrefix`, `isPersonaIndex`, `wipePersona`; indexes 0 to 2³² − 1.
- `derivedIdentity`: `DerivedAccount`, `IdentityFamily.account`,
  `deriveAccount` and `wipeAccount` give every key an account holds, the EVM
  key and meta seed included. Existing derivations and the notes identities
  are unchanged.
- `deviceLink`: an invite may name its server, `<room>.<fingerprint>@<origin>`
  (`LinkInvite.origin`, `isInviteOrigin`). The origin must be a serialized
  HTTPS origin, or HTTP for `localhost`. Codes without an origin encode and
  parse as in 1.1.0; the session derivation does not change.

### Tests

- Persona golden vectors for a fixed account at indexes 0, 258 and 2³² − 1,
  checked against a reference HKDF; index bounds; parent keys left unchanged.
- Invite codes with and without an origin, refused schemes, hosts and URL
  forms, damaged rooms and fingerprints.

## [1.1.0] - 2026-11-19

### Added

- `contactAccess`: a contact's device-storage access as a service over
  application adapters. `initialAccessDecision` grants after a verified QR
  confirmation only over a contacts list known to hold no confirmation of the
  key; `classifySlotPrior` and `contactsPriorOf` tell a readable list, a new
  slot and an unknown one apart; a list, record or entry of any other
  shape is unknown and grants nothing. `createContactAccess` stores explicit grants
  and revokes as durable requests queued per issuer, device and contact,
  binds a request without a device before signing, sends through the
  application's outbox, and resolves a request only when both verified rows
  show it. `contactAccessView` derives the confirmed state, the request in
  flight and whether the switch may be used.

### Tests

- Behavior of contact access against the fake server: initial and repeated
  confirmation, revoke and regrant, prior list states including malformed
  ones, partial outcomes,
  retries across a reload, confirmation through rows, device isolation.

## [1.0.1] - 2026-11-18

### Changed

- Clarify SDK ownership, handshake implementation status and service
  compatibility limits; update standalone-package paths and commands.

### Tests

- Complete migrated handshake, PRF vault lifecycle, identity, row mutation
  and vouch payload coverage.

## [1.0.0] - 2026-11-16

First public release.

### Added

- `identity`: key generation, restoring keys from secret keys with keypair
  checks, `user_cards` rows, identity handles (sign, decapsulate, dialog keys)
  and a multi-identity session; `publishUserCard`.
- `vault`: secret keys at rest under a passkey's WebAuthn PRF output
  (`createPrfVault`, `openPrfVault`, `writeIdentityKeys`, `openVaultIdentity`)
  with typed errors.
- `rows`: `signRow`, `verifyRow`, `rowMutation`, schemas of every relation
  including `origins` and `origin_settings`.
- `transport`: `ingest`, typed write rejections, `TransportError.kind`,
  `readShapeChunk`, complete snapshots, `subscribeShape`, `createReadSessions`.
- `dialogs`: row builders for `dialog_keys`, messages and revisions, refs,
  `openMessageRow` (a tombstone's `deleted_flag` in every wire form);
  `ensureDialogKey` writes an identity's own `dialog_keys` row only when none
  is stored; `openPeerDialogKey` and `openDialogMessage` open a peer's key and
  a message only for the dialog, peer and author the caller names, with the
  author's card verified.
- `storage`: User Storage slots, merge, the `origins` slot. A write takes its
  parent's `owner_timestamp` + 1, so a write on a replaced base is refused and
  made again on the newer one; a write sent without an answer is `unknown`.
- `vouch`: issue and retract, scopes.
- `origins`: venue creation, resume, update and settings. A keys write sent
  without an answer returns `incomplete` with V's `originHash` and reason
  `unknown`; `resumeOrigin` reloads V from the `origins` slot and checks its
  keys; reads use the owner's read sessions (`OriginContext.sessions`) in
  access mode `trust`.
- `./package.json` is exported.

### Changed

- `transport.ingestEach` returns `{ kind: 'results', status, results, rows }`
  or `{ kind: 'rejected', status, rejection }` instead of `{ status, results }`.
- `readShapeOnce` follows the shape until it is up to date and fails with a
  `malformed` `TransportError` when the server does not say so.
- `verifyDialogRow` requires `sign_hash` on message rows
  (`missing_sign_hash`).
- `derivedIdentity.signedUserCard` signs through `rows`; same rows as before.

### Requirements

- Node 22.14 or newer; TypeScript 5.7 or newer for the declarations.
- ES2022 output for code that imports `vault` (top-level await in its
  `@lo-fi/*` dependencies).

## [0.1.0]

Workspace-only; never published. Canonical payloads and signatures, card and
dialog row verification, content encoding, key derivations, the vault
envelope, device link, the optical handshake, derived identities, and the
HTTP transport (`ingest_each`, read-session requests, one-shot reads).
