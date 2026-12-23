# @buckitup/pq-client

The BuckitUp post-quantum protocol as a library, without a UI framework:
identities and their `user_cards`, secret keys at rest under a passkey,
canonical signed rows, the HTTP transport (key proofs, writes, snapshot and
live reads, read sessions), two-person dialogs, User Storage slots, vouches
and venues (origins).

Use the SDK from browser or Node applications with any UI framework. Local
cryptographic operations work independently of a server. Network operations
use the documented [service protocol](https://github.com/Buckitup-chat/pq-library/blob/main/docs/protocol.md); consumers can supply
a server URL and a fetch implementation, or implement the Transport interface
for a compatible service.

## Requirements

| Where | Needs |
|---|---|
| Node | 22.14 or newer, ESM |
| Browser | WebCrypto, IndexedDB and, for the vault, WebAuthn with the PRF extension |
| TypeScript | 5.7 or newer (the declarations use `Uint8Array<ArrayBuffer>`). DOM types are also required by declarations using WebCrypto types, including `vault`, `storage` and `origins` |
| Vault | libsodium available as the global `sodium` before the first vault call (§ Vault in the browser) |
| Bundler | ES2022 output for code that imports `vault`: its `@lo-fi/*` dependencies use top-level await. In Vite set both `build.target` and `optimizeDeps.esbuildOptions.target` to `'es2022'`; with Vite's defaults the dev server fails to pre-bundle them |

## Install

The public package is available on npm. Development and CI use Node 22.23.1
(`.nvmrc`). Pin the release used by your application and run its integration
checks when upgrading.

```sh
npm install --save-exact @buckitup/pq-client@1.0.0  # the first public release
npm install --save-exact @buckitup/pq-client@next   # when a prerelease is published
```

Each module is its own entry point, `@buckitup/pq-client/<module>`, an ES2022
module. Importing a module makes no network request, opens no passkey prompt
and touches no browser storage.

| Module | Contents |
|---|---|
| `identity` | key generation, restoring keys from secret keys (checked), `user_cards` row and certificates, `user_hash`, identity handles, a multi-identity session |
| `accountSeed` | new accounts: every key derived from one 32-byte seed, its 24-word recovery phrase, checking stored keys against a seed |
| `vault` | secret keys at rest under a passkey's WebAuthn PRF output |
| `deviceAccounts` | the device's list of accounts and their vaults, shared with BuckitUp's app |
| `rows` | canonical payload, `signRow` / `verifyRow`, `sign_hash`, the signable schema of every relation, base64 padding rules, mutations |
| `transport` | challenge and key proof, `ingest` / `ingest_each` with typed rejections, device identity, read sessions, complete snapshots, live subscriptions |
| `dialogs` | `dialog_hash`, `sender_msg_key`, key wrap and unwrap, content encryption, row builders, publishing one's own `dialog_keys` row once, opening a peer's key and messages against the expected dialog and authors |
| `storage` | User Storage slots: addressing, encryption, JSON merge, signed writes that a newer base refuses and that are then re-applied on it, the `origins` slot of venue keys |
| `vouch` | `vouch_tokens` issue and retract, scopes |
| `contactAccess` | a contact's device-storage access: initial grant after a verified QR confirmation, explicit grant and revoke as durable requests, confirmation through verified rows, the state a client shows |
| `origins` | venue creation, resume and update, `origin_settings` (set, ensure a default, read) |
| `personas` | identities an account derives from its own keys and an index: v2 with a seed of their own, v1 for existing personas |
| `messaging` | two-party messaging on top of `dialogs`: identities kept in a passkey vault, verified cards, a live chat, a venue's inbox of guests, the owner's venues; sessions are observable stores for any UI |
| `reviews` | contacts-only reviews: the author's review and list rows (with a write token's nonce in an invite_only venue), edit and delete, the review list key in User Storage, its delivery and rotation, reading a contact's reviews verified and grouped by place; photos as file references |
| `fileUpload` | a file's chunks uploaded to a device: signed chunk PUTs, the device's refusals as typed errors, bounded `429` waits, stored chunks bound after verification, the signed `files` manifest, the uploader's deletion of a file |

Lower-level modules the eight build on (`signature`, `schema`, `verifyCard`,
`vaultLock`, `content`, `hkdf`, …) are entry points too.

## Concepts

- **Row signature and request proof are separate.** `identity.signRow` signs a
  row as one identity; the `sign` passed to the transport proves the request
  as an identity. Usually both are the author of the rows; an origin update is
  signed by the owner or the venue and always proved by the owner.
- **One request, one prover.** A new identity's card goes in a request of its
  own, proved by that identity, before anything else of it.
- **Accepted is not visible.** `ingest` answers when the server committed a
  row; the row reaches a live subscription later. `readShapeOnce` reads a
  fresh snapshot (it asks for a shape nobody else uses); server read-model
  propagation can still lag behind a commit; a subscription's first up-to-date answer is not a freshness
  guarantee (§ Reads).
- **Timestamps grow.** An update must carry an `owner_timestamp` strictly
  above the stored one; the builders take a timestamp and refuse one that is
  not newer than the base.
- **Binary columns arrive unpadded.** `/shapes` serves `bytea` columns
  (`sign_b64`, `*_pkey`, `*_cert`, `*_b64`) as base64 without `=` padding;
  rows built and signed locally carry padding. Every verify and decode
  function takes either form. Compare two binary values by their bytes
  (`toBytes`) or after `padBase64`, never as raw strings; `sign_hash`,
  `user_hash` and `dialog_hash` are hex text and compare as strings.
- **Keys stay inside handles.** An `IdentityHandle` signs, decapsulates and
  derives dialog keys without exposing secret keys; `exportKeys()` returns a
  copy when keys must be stored, and `close()` wipes the handle's copy.

## Examples

### Identity and card

```ts
import { generateAccount, wipeSeededAccount } from '@buckitup/pq-client/accountSeed';
import { openIdentity, publishUserCard } from '@buckitup/pq-client/identity';
import { createTransport } from '@buckitup/pq-client/transport';

const server = createTransport({ baseUrl: 'https://chat.example/electric/v1' });

const account = generateAccount(); // a random account seed and every key derived from it
const alice = openIdentity(account);
const card = alice.userCard({ name: 'Alice', ownerTimestamp: Math.floor(Date.now() / 1000) });
const outcome = await publishUserCard(server, alice, card);
// outcome.kind === 'results' → outcome.rows[0].kind is 'written' or 'rejected'
wipeSeededAccount(account); // once the keys are in the vault (§ Vault)
```

`generateIdentityKeys()` draws an identity's keys at random, without a seed.
It is for identities that have no recovery phrase, such as venues; an account
is made with `generateAccount()`.

### Account seed and recovery phrase

```ts
import {
	accountSeedFromPhrase, accountSeedToPhrase, seededAccount,
} from '@buckitup/pq-client/accountSeed';

const words = accountSeedToPhrase(account.accountSeed); // 24 English words
const restored = seededAccount(accountSeedFromPhrase(words)); // the same keys again
```

An account made by `generateAccount()` has a random 32-byte `account_seed`,
and every key of it derives from that seed with HKDF-SHA3-256:
IKM = the seed, salt `buckitup/account/v1`, info = the label alone, with the
labels and lengths of the persona table (§ Personas). `accountFromSeed(seed)`
derives the keys, `seededAccount(seed)` adds a copy of the seed to them, and
`wipeSeededAccount` zeroes the seed and every secret key.

The recovery phrase is BIP-39 with the English list: 24 words encoding exactly
the 32 seed bytes and an 8-bit SHA-256 checksum. There is no PBKDF2 step and no
passphrase: the words are the seed. `accountSeedFromPhrase` accepts any case
and whitespace, and throws `RecoveryPhraseError` with reason `length`, `word`
or `checksum` otherwise.

Wherever the keys are kept, the seed is kept beside them as 64 hex digits,
`account_seed`, and is checked against them when read: a seeded account has
all five keys, and each must equal the derived one (`accountSeedMismatch` names
the first that does not). `accountSeedField(value)` reads a stored field as
`absent` (undefined), `seed` or `malformed` (anything else, `null` and `""`
included). An account created before seeds has no field; it is valid and keeps
its keys, but has no recovery phrase, and none can be added to it. Golden vectors computed
outside the SDK are in `tests/accountSeed.test.ts`.

`identityKeysFromSecrets({ signSkey, cryptSkey, contactSkey }, { userHash })`
rebuilds the keys of a known identity, checks the expected public identity and
runs keypair consistency checks, and throws `IdentityKeysError` on failure.
The ML-DSA signing probe does not detect every possible corruption of a secret
key; it is not a complete structural validation of all ML-DSA components.

`inspectBackupSigner({ identity, keys })` from `accountBackup` checks the
required backup keys, the signing public key's `user_hash`, and the secret
signer's binding. It deliberately does not require the other public keys, so
recovery can reject a wrong account before a full restore. For adding an
account to a keyring, `inspectAccountBackup({ identity, keys })` also checks
the signing, encryption and contact keypairs, both card certificates, the EVM
private key and the optional guardian seed. A valid verdict contains only the
account card and exportable keys. Consumers should inspect raw backup data
before using the field pickers `backupAccountCardOf` and `backupAccountKeysOf`.

The payload's `keys` may carry `account_seed`. Without the field the account
predates seeds and is checked as before. With it, the account is seeded:
`inspectAccountBackup` and `inspectBackupSigner` both derive every key from the
seed and refuse the payload unless the signing, encryption, contact and EVM
keys and the guardian seed are all present and all the seed's
(`account_seed_mismatch`, naming the key; `missing` for an absent `meta_seed`).
A field that is present but not 64 hex digits, `null` and `""` included, is
fault `account_seed`; it never reads as a seedless account.

For an account derived on the device (from a recovery phrase, or a persona of
an open account), `matchPublishedCard(account, { row, verified })` says
whether the server's card is that account's: live (`deleted` otherwise),
verified by the caller, carrying exactly its public keys and both
certificates (`publishedIdentityOf`), and its derived keys a healthy backup
(`mismatch` otherwise). It returns the card's identity and the keys' backup
encoding; the account's secret keys stay the caller's to wipe.
`backupAccountKeysOf` keeps a present seed field as it is, and
`backupAccountKeysFrom(account)` writes the `keys` of a derived or seeded
account: ML-DSA and ML-KEM keys in padded base64, the others and the seed in
lowercase hex. A keyring entry is inspected the same way, so an entry whose
seed does not match is listed as damaged.

`personas` owns the `personas` slot format, index selection and recovery scan
rules as well as deterministic key derivation. Personas v1 and v2 share one
index space: index selection and the card scan check the cards of both
versions, and a keyring entry's lineage names its version (`version: 2`; none
for v1). The client supplies card reads;
an unavailable read never counts as an absent card. `keyring` parses the
`keyring` slot and admits only accounts whose full card and secrets pass
`inspectAccountBackup`. A consumer supplies the text for damaged entries;
given the owner's persona hash (`personaHash`), it also lists an entry whose
persona index does not derive its user_hash as damaged. The persona
migration writes moved entries with `personaMigrationPatch`, whose
`$insertOnly` directive the consumer's patch merge applies against every
base the write is built on. A detach writes its entry as null and a `{ detached_at }`
tombstone in the record's `detached` map (`readKeyringDetached`); an
intentional add clears the tombstone. `keyringRestorePatch` writes entries of a
device's copy of the keyring back only where the base holds nothing of them
and no tombstone (and, for a v1 persona, no recorded migration of its index); deciding that the record is proven to lack them, and keeping
the copy, stay with the client. With `overDetached: { [user_hash]: detached_at }`
an entry is written over a detach instead (`OVER_DETACHED` guard), only while
the base holds no live entry under it and its tombstone still reads that
`detached_at`; the tombstone is left as it is. Which detaches predate a backup
is the client's decision. `planKeyringCopyRestore(record, copy, copyEntries)`
decides a device copy's write-back to the server's record: the entries it
holds nothing of, and the copy's tombstones and v1 move records it lacks,
each guarded again on every base. `planKeyringSnapshotRestore(record,
snapshot, checked, owner)` decides a backup snapshot's merge: entries kept,
restored, written over a detach older than `taken_at`, or skipped with a
reason; a snapshot carries no tombstone. `insertGuardBlocks(base, map, id,
guard)` is the INSERT_ONLY / OVER_DETACHED check a client's patch merge
applies on each base. Reading, verifying and writing the record stay with
the client. A v1 persona whose move the record shows and whose
entry is gone since (`movedPersonaEnded`) is no longer listed from the legacy
slot. `identitySet` walks the accounts and personas
reachable from a master with caller-supplied slot reads and key opening,
through moved personas' keyrings too, leaving out legacy personas whose
move each account's own keyring record ended; it reports incomplete reads,
deduplicates identities, never opens an entry with a false persona lineage,
and wipes keys it opened except a requested persona's owner.
`listAccountPersonas` is the reading of one account's legacy slot and
keyring the walk uses, for a client's own persona list too: every persona
identity by user_hash, one user_hash per index where a v1 and a v2 persona
share it, and the indexes the keyring reserves. A move written but not yet
recorded is listed from the legacy slot or from its entry, as the caller asks
(`unrecordedMove`). Server transport, local vaults, session changes and UI stay with the
client.

### Vault (browser)

```ts
import { generateAccount, wipeSeededAccount } from '@buckitup/pq-client/accountSeed';
import { createPrfVault, openPrfVault, prfLockOf, writeAccountKeys, openVaultIdentity, readAccountSeed } from '@buckitup/pq-client/vault';

const account = generateAccount();
const { vault } = await createPrfVault({ name: 'Alice', credentials: navigator.credentials, rpId: location.hostname });
await writeAccountKeys(vault, account);
wipeSeededAccount(account);
vault.lock();

// later, or on another visit
const lock = await prfLockOf(vault.id);
const reopened = await openPrfVault(vault.id, lock!, { credentials: navigator.credentials });
const alice = await openVaultIdentity(reopened);
const seed = await readAccountSeed(reopened); // null for an account created before seeds
```

`writeAccountKeys` stores `sign_skey` and `crypt_skey` as bytes and
`contact_skey`, `evm_skey`, `meta_seed` and `account_seed` as lowercase hex;
`writeIdentityKeys` stores the first three only. When the vault has an
`account_seed` entry, `readIdentityKeys`, `openVaultIdentity` and
`readAccountSeed` require it to be 64 hex digits and the EVM key and meta seed
to be present, check all five keys against it, and otherwise throw
`IdentityKeysError` with reason `account_seed`. A vault without the entry opens
as before. `readAccountSeed` returns the very seed that read checked, never a
second read of the entry.

`writeAccountKeys` copies the account when it is called, before anything
awaits, so the caller may wipe its own copy as soon as the call returns; the
writer wipes its copies when done, and storage keeps copies of its own. It
writes nothing unless that copy is consistent: its keypairs match, its
`user_hash` is its signing key's, the EVM key is a secp256k1 secret key, the
meta seed is 32 bytes, and a seed derives all five keys. It writes into a
vault with no account entries, or one holding only what a failed attempt at
this same account left, so a failed write is completed by calling it again.
The seed is written first and the signing key last: a write that stops part
way leaves no identity to open, and account entries without a seed are always
a seedless account. A vault holding any entry of another account, or the same
keys without the seed this write adds (or with one it lacks), is refused with
`VaultOccupiedError` before anything is written; an account is never replaced
or upgraded in place, it gets a new vault.

Calls of `writeAccountKeys` for one vault (one `id`; a handle without an `id`
on its own) run one at a time within a JS realm, so of two accounts written to
one vault at once exactly one is installed and the other gets
`VaultOccupiedError`. `readIdentityKeys`, `readAccountSeed` and
`openVaultIdentity` wait behind such a write, so through any handle in that
realm they see the account once storage has committed it, or what storage kept
if the write failed, never keys of a write still under way. Writers in other tabs or workers, and direct `set`
calls, are not coordinated: the PRF vault keeps a per-realm copy of its
entries and stores the whole record on each write, so create and fill a vault
in one tab. When a PRF vault's `set` or `clear` fails, the handle drops that
per-realm copy and rethrows the storage error unchanged: every handle's next
read, and a retry, starts from what IndexedDB kept.

Keep `vault.id` (and the user's `user_hash`) somewhere your app can find it;
the vault itself is an encrypted IndexedDB record. An account's vault goes on
the device's list (below), so every BuckitUp frontend of the origin finds it.

### Accounts on this device

```ts
import { readDeviceAccounts, rememberDeviceAccount, forgetDeviceAccount, renameDeviceAccount } from '@buckitup/pq-client/deviceAccounts';

await rememberDeviceAccount({ card: cardKeyFields(account), vaultId: vault.id, vaultLock: 'prf', name: 'Alice' });
const accounts = await readDeviceAccounts(); // what a sign-in screen lists
await renameDeviceAccount(accounts[0].user_hash, 'Alice B.');
await forgetDeviceAccount({ vaultId: vault.id, userHash: accounts[0].user_hash }); // after the vault is dropped
```

The aim is one BuckitUp account per browser, other identities being
personas of it; frontends sharing the account is a later step (below).
The accounts of a device are listed in the vault storage (`vaultStorage()`,
IndexedDB of the origin), the list BuckitUp's app keeps and signs in from.
Any frontend of the origin that makes, drops or renames an account vault
keeps the list in this format:

- `pq-vaults-registry` (`DEVICE_ACCOUNTS_KEY`): an array of entries, one per
  account, in the order they were added:

  | Field | Value |
  |---|---|
  | `user_hash` | the account's `user_hash` |
  | `vaultId` | the id of the vault that holds its keys |
  | `vaultLock` | `'prf'` (a PRF passkey vault) or `'legacy'` (local-data-lock's passkey, older accounts); may be absent in old entries |
  | `name` | the name a sign-in screen shows |
  | `sign_pkey`, `crypt_pkey`, `crypt_cert`, `contact_pkey`, `contact_cert` | the card's key fields (`cardKeyFields` without `user_hash`) |
  | `userStorage` | `{}` in a new entry; the app's own |

  An entry is an object with a string `user_hash` and `vaultId`; anything
  else in the array is skipped on read and kept on write. An app may add
  fields; a change keeps the fields it does not know. A list that is not an
  array reads as empty.
- `pq-vault-owner-<vaultId>` (`vaultOwnerKey`): the `user_hash` the vault was
  made for.
- `pq-restore-leftover-<vaultId>` and `pq-restore-pending-<vaultId>`: BuckitUp's app's
  marks of a restore into that vault, `{ userHash, replacedCard, failed? }`.
  An entry whose vault has a leftover mark, or a pending mark with `failed`,
  naming the entry's `user_hash` is a failed restore: the app shows the
  mark's `replacedCard` in its place, or nothing (`shownDeviceAccount`). A
  mark that cannot be read counts as none.

`rememberDeviceAccount` adds an account's entry (its card fields from `card`,
or derived from `keys`) and the owner record when absent. An entry of the
same account and vault is only renamed (unless `rename: false`); one of the
same account in another vault is left as it is and returned as
`other_vault`. With `replaces: vaultId` it also takes the entries of the vault
the new one replaces off the list in the same write, and that vault's owner
record after. `forgetDeviceAccount` removes the entries that point to the
vault (of `userHash` only, when given) and the vault's owner record.
`readDeviceAccounts` returns the valid entries and never writes; with
`{ visible: true }` it returns the list as BuckitUp's app shows it: a failed
restore replaced by its `replacedCard`, or left out. A change that alters
the list is made again on the list read under the Web Lock `pq-restore`
(`DEVICE_ACCOUNTS_LOCK`) where the browser has Web Locks; one that alters
nothing writes and locks nothing. That is the lock BuckitUp's app holds
while it changes accounts (`withRestoreLock`: a restore, a passkey change, a
master change, passkey prompts and network calls included), so a change
made here waits for those. `withDeviceAccountsLock(run, { timeoutMs })`
runs several steps under the lock, waiting at most `timeoutMs` (10 s by
default); when the wait runs out it throws `DeviceAccountsBusyError` and
`run` is not called. Inside, pass `locking: 'held'`. The lock is not
reentrant: code that holds it must not call these functions without
`locking: 'held'`, or both wait forever. The app's own list writes do not
yet read the list again under the lock: it writes from its own copy, so it
can drop an entry another frontend added meanwhile (a chat-frontend fix;
see below). Each function
takes the storage as an optional argument (`get`, `set`, `remove`); the
default, the vault storage, needs libsodium as `globalThis.sodium` like
every vault call.

Still to change in BuckitUp's app (chat-frontend), so the list stays one
record every frontend can trust: read the list again under `withRestoreLock`
before writing it, rather than writing its own copy; keep the list through
`@buckitup/pq-client/deviceAccounts`. Until then `prfVaultSource` only adds
its own account to the list and opens no account it did not make; opening
the device's account from another frontend comes after that change.

Known limits until then: the app can still drop entries from its stale copy
(`prfVaultSource` then opens its remembered vault and does not list it
again). `prfVaultSource.save()` or `create()` over a whole account whose
listing failed, with no `load()` since, leave that vault unlisted on the
device (only `clear()` lists it first). And where a failed restore's mark shows the entry it replaced,
`prfVaultSource.load()` opens the replaced entry's vault, while
`clear({ deleteAccount: true })` deletes the vault of the entry as stored
(the restore's), not the replaced one.

### A dialog

```ts
import { buildMessageRow, dialogHash, ensureDialogKey, openDialogMessage, openPeerDialogKey } from '@buckitup/pq-client/dialogs';
import { rowMutation } from '@buckitup/pq-client/rows';

const now = () => Math.floor(Date.now() / 1000);

// Alice writes to Bob. bobCard: Bob's user_cards row as read from the server.
const key = await ensureDialogKey({ transport: server, identity: alice, peerHash: bob.userHash, peerCard: bobCard });
if (key.kind !== 'written' && key.kind !== 'present') {
	// For 'unknown', read/retry the same operation before sending.
	throw new Error(`Dialog key is not ready: ${key.kind}`);
}
const message = alice.signRow('dialog_messages', await buildMessageRow(alice.senderMsgKey(bob.userHash), {
	senderHash: alice.userHash, dialogHash: dialogHash(alice.userHash, bob.userHash),
	parts: [{ kind: 'text', text: 'Hello' }], refs: {}, ownerTimestamp: now(),
}));
await server.ingest([rowMutation('dialog_messages', message)], alice.sign);

// Bob reads the dialog with Alice. Bob says whom he expects; nothing is taken from the rows.
const peerKey = await openPeerDialogKey(bob, keyRowFromShape, { peerHash: alice.userHash, peerCard: aliceCard });
if (peerKey.status === 'ok') {
	const opened = await openDialogMessage(messageFromShape, {
		me: bob.userHash, peerHash: alice.userHash, senderCard: aliceCard, senderMsgKey: peerKey.senderMsgKey,
	});
	// opened.status: 'ok' (parts, refs, deleted) | 'invalid' (reason) | 'undecryptable'
}
```

`ensureDialogKey` reads the identity's own `dialog_keys` row first and writes
only when there is none. Any device of the identity derives the same
`sender_msg_key`, so a verified own row written elsewhere serves every device;
a second insert would be refused as `exists` with `conflicted: true`, because
each wrapping is randomised. An own row that is a tombstone is reported as
`deleted` and left as it is. In access mode `trust` pass the identity's read
sessions as `sessions`.

`openPeerDialogKey` uses a key row only when the peer's card verifies and
belongs to `peerHash`, the row is that peer's (`sender_hash`), addressed to the
reader (`peer_hash`), in their dialog (`dialog_hash`), signed by the peer, and
not a tombstone. `openDialogMessage` opens a message only when it is in the
dialog of `me` and `peerHash`, its author is one of the two, and the card given
for the author verifies and is the author's. The backend verifies row signatures and request proofs, but does not enforce
the caller's expected participant-to-dialog binding: a vouched identity can
write a correctly signed row naming another dialog. The lower-level `IdentityHandle.unwrapPeerKey` and `openMessageRow`
check only what their names say — a decapsulation, and a signature against the
key passed in.

`refs` are the caller's: the tails of what the author has seen in the dialog,
as `pq_dialogs` § References defines them. `{}` is accepted by every reader.

An edit or a deletion is `buildRevisionRow(key, tip, { parts | deleted, refs,
ownerTimestamp })`, written as an update: its parent is the tip's `sign_hash`.
`withEditedText(parts, text)` (from `content`) replaces the text and keeps
quotes and attachments. Build a revision on the freshest tip: the server
accepts a revision whose timestamp is newer than the stored one even when its
parent is an older revision, and then stores its own tip as the parent, so the
row no longer matches its signature (§ Concurrent writers).

### User Storage

```ts
import { createUserStorage } from '@buckitup/pq-client/storage';

const storage = createUserStorage({ transport: server, owner: alice });
await storage.patchSlot('settings', { theme: 'dark' });
const read = await storage.readSlot<{ theme: string }>('settings');
// read.kind: 'found' | 'absent' | 'unavailable' | 'unverified' | 'undecryptable'
```

A write reads the current row first and signs the new one with that row as
its parent and `owner_timestamp` = the parent's + 1. A write built on a base
another device has already replaced therefore carries a timestamp that is not
newer than the stored one; the server refuses it as `stale_timestamp`, and the
write is made again on the newer base (at most four attempts). Nothing is
written over a base that is unavailable, does not verify or does not decrypt.
A write sent without an answer is `unknown`: it may have been committed, and
the next read tells.

Removing an entry (`patchSlot(name, { key: null })`, `removeOriginKeys`)
writes a new revision without it. The server keeps every earlier revision in
`user_storage_versions`, encrypted as before, so a removed value stays
readable to whoever holds the owner's keys; erasing it is an operator's step
on the server.

#### Concurrent writers

The server does not compare a write's parent with the stored row: it refuses
only a timestamp that is not newer, and after checking the signature it
replaces `parent_sign_hash` with the stored row's `sign_hash`
(`chat/lib/chat/data/versioning.ex`, `compare_timestamps`). Parent + 1 rejects
a stale SDK write once a newer base is visible to validation. It does not
protect against:

- a writer that does not derive the timestamp from the parent (another
  client) writes on a stale base; or
- two writes from the same base reach the server at the same moment: it reads
  the stored row and updates it in separate statements.

Depending on the interleaving, a write can overwrite a concurrent change or
be stored with a parent it did not sign. An altered parent makes the row fail
verification: reads report `unverified`, and the SDK refuses to write over it
until it is repaired. A guaranteed merge needs an atomic stale-base rejection
that preserves signed fields and lets the client re-read and re-apply its
change. Preserving the signed parent alone does not prevent lost updates.
The same backend limitation affects revisions of `dialog_messages`.

### Notes list

```ts
import { createNotesList, newNoteCreation, planRenameNote, NOTES_SLOT } from '@buckitup/pq-client/notesList';

const notes = createNotesList(storage);
const request = newNoteCreation('Groceries'); // keep with the pending write; retry with the same request
await notes.create(request);
await notes.rename(request.id, 'Shopping');
const list = await notes.read();
// list.kind: 'listed' | 'malformed' | 'unavailable' | 'unverified' | 'undecryptable'
```

The account's `notes` slot holds `{ notes: { [note_id]: { name, created_at } } }`.
Messages stay in the note's dialog, so removing an entry is not a complete
note deletion. Plans read a `NotesSlotState` (`absent` or `found`); only
`absent` is an empty list, and nothing is written over a slot that is
unavailable, unverified, undecryptable or malformed (a stored JSON `null`
included). Each change is a patch of one entry (`NOTES_MERGE`, or
`$keyed: ['notes']` in an application pipeline). An application writing
through its own durable storage stores the operation and plans it again
(`planCreateNote`, `planRenameNote`, `planRemoveNote`) against the latest
verified state on every dispatch; it never replays a computed patch. See
[notes to self](docs/notes.md) for validation, retry and settlement rules,
adapter responsibilities and limitations.

### Note dialogs

```ts
import { accountNotes } from '@buckitup/pq-client/notes';
import {
	buildNoteMessageRow, checkNoteWrite, noteDialogContext, noteDialogDirectory,
	openNoteMessage, openNotesAuthor, planNoteDeletion,
} from '@buckitup/pq-client/noteDialog';

const notes = accountNotes(account);            // one per session; notes.wipe() on close
const note = noteDialogContext(notes, noteId);  // authorHash, peerHash, dialogHash
const author = openNotesAuthor(notes);          // signs and proves note rows; close() it
const row = author.signRow('dialog_messages', await buildNoteMessageRow(note, { parts, refs, ownerTimestamp }));
checkNoteWrite(note, 'dialog_messages', row);   // { ok: true, signer: note.authorHash }
const opened = await openNoteMessage(note, row, authorCard);
```

A note is an ordinary dialog: the notes identity writes, and the note peer
only has a card. The context binds the existing derivations to one note —
`dialogHash` of the two identities and the `sender_msg_key` of the notes
identity for the peer — and the row builders (`buildNoteDialogKeyRow`,
`buildNoteMessageRow`, `buildNoteEditRow`, `buildNoteRetractionRow`,
`buildNoteDialogKeyDeletion`) produce the dialog protocol's unsigned rows,
refusing rows of another dialog or author. The application signs them with the
notes identity, sends them through its own outbox and retries them.

The context keeps no key material: it reads the session's `AccountNotes`, and
`senderMsgKey()` returns a copy the caller wipes. After `notes.wipe()` every
context of that session throws.

`checkNoteWrite` names the identity that signs and proves a row, or refuses
it: cards are signed by their own identity, everything else by the notes
identity; receipts, rows of the account, other dialogs and other relations
(files included) are refused. `planNoteDeletion` plans one phase at a time —
retract every message, delete the dialog key, remove the list entry — from
verified, complete state, and is `blocked` while any of it is unknown.
`noteDialogDirectory` adds dialogs found through the notes identity's
`dialog_keys` rows without a list entry as unnamed `recovered` dialogs, which
read and delete only. See [notes to self](docs/notes.md) for the adapter's
responsibilities and the integration limits.

### Vouches

```ts
import { issueVouch, retractVouch, storageScope } from '@buckitup/pq-client/vouch';

const { device_id } = await server.deviceIdentity();
const scope = storageScope(device_id, 'write', 'dialog_messages', codeId);
await issueVouch({ transport: server, issuer: bot }, scope, guestHash);
await retractVouch({ transport: server, issuer: bot }, scope, guestHash);
```

A vouch for `device.<id>.storage.write.<shape>.<suffix>` grants the whole
shape: the suffix only makes the row distinct. Whether a write is admitted is
decided by the server's trust chain.

### Contact access

```ts
import { contactAccessView, createContactAccess, initialAccessDecision, verifyContactConfirmation } from '@buckitup/pq-client/contactAccess';

const access = createContactAccess(adapters);
const decision = initialAccessDecision({ confirmation: verifyContactConfirmation(card, peerHash, shownKey), prior, subjectHash: peerHash, contactPkey: shownKey });
if (decision.grant) await access.request(session, peerHash, true);
await access.request(session, peerHash, false, deviceId);
const view = contactAccessView(await access.snapshot(me.userHash, peerHash));
```

The service owns the rules; the application supplies durable intents, its
outbox, row verification, shape reads and the device identity as adapters.
Withdrawing an issuer's grant does not remove access another issuer gave. See
[contact access](docs/contact-access.md).

### Personas

```ts
import { accountPersonas, derivePersona, wipePersona } from '@buckitup/pq-client/personas';
import { openIdentity } from '@buckitup/pq-client/identity';

const persona = derivePersona({ signSkey, cryptSkey }, 0); // the account's secret keys, read and not changed
const card = openIdentity(persona).userCard({ name: 'Work', ownerTimestamp }); // the name the person chose
wipePersona(persona);

const personas = accountPersonas({ signSkey, cryptSkey }); // several indexes from one HKDF extract
const hash = personas.userHash(1); // the signing key alone: enough to look a card up
personas.wipe();
```

A persona is an identity an account derives from its own keys and an index,
so every device holding the account derives it again and none of its secret
keys is stored. Each key comes from HKDF-SHA3-256 with
IKM = `sign_skey || crypt_skey` of the account, salt `buckitup/persona/v1` and
info = I2OSP(index, 4) (big-endian) followed by the label:

| Label | Bytes | Key |
|---|---|---|
| `sign` | 32 | ML-DSA-87 key generation seed |
| `crypt` | 64 | ML-KEM-1024 key generation seed |
| `contact` | 48 | secp256k1 secret key, (value mod (n − 1)) + 1 |
| `evm` | 48 | secp256k1 secret key, as `contact` |
| `meta` | 32 | the meta seed itself |

The index is an integer from 0 to 2³² − 1 (`MAX_PERSONA_INDEX`); anything
else throws a `RangeError` before anything is derived. A persona carries every
key a backup of an account holds (`DerivedAccount`: the identity's keys,
`evmSkey`, `metaSeed`) and its index; its card name is the one the person
chooses. The derivation has golden vectors in `tests/personas.test.ts`. The SDK
owns the `personas` slot format, choosing the next free index and scanning
verified cards to recover personas. The application reads cards from its
server and supplies the results to the SDK.

#### Personas v2

```ts
import { accountPersonasV2, derivePersonaV2, wipePersonaV2 } from '@buckitup/pq-client/personas';

const persona = derivePersonaV2({ signSkey, cryptSkey }, 0); // persona.accountSeed is its own seed
wipePersonaV2(persona);
```

A v2 persona has a seed of its own, and its keys are the account keys of that
seed (§ Account seed):

```
persona_seed(P, i) = HKDF-SHA3-256(IKM = P.sign_skey || P.crypt_skey,
                                   salt = "buckitup/persona/v2",
                                   info = I2OSP(i, 4) || "seed", L = 32)
```

The seed, and the recovery phrase it makes, restore that persona as a
standalone account together with its own personas and notes; HKDF does not run
backwards, so it reveals neither the parent nor a sibling. `accountPersonasV2`
derives several indexes from one extract; its `seed(i)` returns a fresh copy
the caller wipes. Golden vectors for indexes 0, 1, 258 and 2³² − 1 and a nested
persona are in `tests/personasV2.test.ts`. The v1 functions above stay until
every v1 persona has a keyring entry; new personas are v2.

### Device-link invite

```ts
import { createOffer, encodeInvite, parseInvite } from '@buckitup/pq-client/deviceLink';

const offer = createOffer();
const code = encodeInvite({ ...offer, origin: 'https://chat.example.org' }); // or encodeInvite(offer)
const invite = parseInvite(code); // { room, fingerprint, origin? }
```

The code is `<room>.<fingerprint>`, followed by `@<origin>` when it names the
server whose relay room the showing app waits in. A code without `@` means the
joining app's own server, and an invite without an origin encodes to that
two-part code. The origin
must be a URL origin in its serialized form: HTTPS, or HTTP for the host
`localhost` only. See [device link](docs/device-link.md#the-code).

### Venues

```ts
import { createOrigin, resumeOrigin, openOrigin, readOrigin, updateOrigin, setOriginSetting, ensureOriginSetting, readOriginSetting } from '@buckitup/pq-client/origins';
import { createUserStorage, ORIGINS_SLOT } from '@buckitup/pq-client/storage';

const ctx = { transport: server, owner, storage: createUserStorage({ transport: server, owner }) };
const created = await createOrigin(ctx, { name: 'Cafe', moderationMode: 'post' });
if (created.kind === 'incomplete' && created.originHash) {
	// keep created.originHash; later, or after a reload:
	await resumeOrigin(ctx, created.originHash, { name: 'Cafe' });
}

// another device of the same owner
const venue = await openOrigin(ctxOnThatDevice, originHash); // venue.kind === 'found' → venue.identity acts as V
await updateOrigin(ctx, originHash, { name: 'Cafe & Bar' });
await setOriginSetting(ctx, originHash, 'review_access', 'invite_only');
await ensureOriginSetting(ctx, originHash, 'review_token_ttl_days', '7'); // a default that keeps an explicit choice
venue.kind === 'found' && venue.identity.close();
```

`createOrigin` generates V and stores V's keys in the owner's `origins` slot
before anything is published. It then reads them back from the slot and, as
V, publishes V's card and the `origins` row, each in a request of its own
proved by V. The requests are not one transaction. An `incomplete` result
names the step that failed and why:

| `failed` | `originHash` | What it means | What to do |
|---|---|---|---|
| `keys`, reason `unknown` | V's hash | The keys were sent and no answer came: they may be stored | `resumeOrigin`: it continues V if the keys are in the slot, and returns `keys` / `absent` if they are not |
| `keys`, any other reason | `null` | Nothing was stored, nothing published; V is discarded | Call `createOrigin` again |
| `keys`, reason `absent` (from `resumeOrigin`) | V's hash | V's keys are not currently in the slot; this does not prove V was never published | Check the server and local operation state before creating another V |
| `card` or `origin` | V's hash | Keys stored; the step's write was refused, unanswered (`unknown`) or its read failed | `resumeOrigin` |

`resumeOrigin` always reloads V from the slot and checks that the keys belong
to V; it never makes another V, and it skips a step whose verified row is
already on the server. A caller that lost `originHash` (a crash before the
result) finds an unpublished V as an entry of the `origins` slot for which
`readOrigin` is `absent`. A V whose answer was lost before the write reached
the server is not in the slot; if that write was still committed later, the
slot keeps an entry for a V that was never published.

The handle in a `created` result and in `openOrigin` belongs to the caller,
who closes it. `updateOrigin` signs as the owner by default; with
`signer: 'venue'` it loads V and closes that handle when finished.
`setOriginSetting` loads V and closes that handle when finished.
`ensureOriginSetting` writes an absent setting as V, else answers `unchanged`
or `kept` (another value or a removal, unless `keepExplicit: false`); `readOriginSetting` reads one verified.
The context's `storage` and `sessions` must belong to `owner`; anything else
throws `TypeError`. In access mode `trust` pass the owner's read sessions as
`sessions` (for `origins` and `origin_settings`) and to `createUserStorage`
(for `user_storage`); `user_cards` and `vouch_tokens` are not gated.

### Messaging

```ts
import { createMessagingClient, prfVaultSource } from '@buckitup/pq-client/messaging';

const client = createMessagingClient({ serverUrl: '/electric/v1' });
const source = prfVaultSource({
	storageKey: 'shop:buckitup', passkeyName: 'Shop',
	sodium: () => import('libsodium-wrappers').then((m) => m.default),
});

// On a click: a passkey prompt needs a user gesture. This opens the account the
// source made before, or creates and lists one.
const { identity, card, created } = await client.startIdentity(source, { name: 'Anna' });
const chat = client.openChat(identity, venueHash);
const stop = chat.subscribe(() => render(chat.getSnapshot())); // peer, connection, messages, sending, error
await chat.send('Is the terrace open?');
await chat.send([{ kind: 'text', text: 'Table 4' }, photo]); // photo: an inline_image part
stop();
chat.dispose();
await client.send(identity, venueHash, 'One more thing'); // no session: a note from a form

// The venue's side, on the owner's device.
const owner = client.openOwner(ownerIdentity);
const venue = await owner.openVenue(originHash); // the venue's identity from the origins slot
const inbox = client.openVenueInbox(venue!); // threads: guestHash, guestName, last, messageCount
const thread = client.openChat(venue!, guestHash);
```

- **Sessions are stores.** A chat, an inbox and an owner session each have
  `getSnapshot` and `subscribe`, the shape React's `useSyncExternalStore`
  takes; a snapshot is replaced, never changed. Dispose each session.
- **`startIdentity`** opens the keys the source holds, or creates and saves
  new ones, then publishes the identity's card unless the server has a
  verified one. The identity is open whatever happened to the card
  (`card.kind`). `renameCard` changes the card's name. Cards are public: the
  name is seen by everyone who reads the card.
- **Sources.** `prfVaultSource` keeps the keys in a passkey vault, as
  BuckitUp's app does. It lists the account it makes on the device's list
  of accounts ([Accounts on this device](#accounts-on-this-device)), so
  BuckitUp's app on the same site signs in to it too, and opens only
  accounts it made: with nothing under `storageKey`, `has()` is false and
  `load()` returns null whatever the list holds, and `startIdentity`
  creates an account. Opening an account another frontend made (so a guest
  and an owner on one site share one) is a later step, once BuckitUp's app
  reads the list again under its lock before writing it (above).
  `create({ name })` makes a whole account with its seed
  (`writeAccountKeys`), keeps it under `storageKey` as JSON
  `{"vault_id":…,"user_hash":…}` and lists it under `name` (`startIdentity`
  passes the card's name), waiting at most 10 s for the list's lock; when
  it cannot (`onDeviceListError`: `DeviceAccountsBusyError` or a storage
  error), a later `load()` lists it. `save(keys)` keeps the given keys only
  (`"keys_only":true`) and never lists them (BuckitUp's app could not back
  such an account up). The source reads the list as BuckitUp's app shows it
  and never repairs it. `load()` opens the vault the list shows for the
  account now, so it follows a passkey change made in BuckitUp's app, and
  remembers that vault as `vault_id`; it never points to a vault it cannot
  open here and keeps the one that opened instead. When the list does not
  show the account (removed, or hidden as a failed restore), or its vault
  cannot be opened here, `load()` opens the remembered vault if it is still
  there (its keys must be the account's).
  It then lists a whole account the list does not have, unless its vault
  has an owner record: this library listed it before and BuckitUp's app
  removed it, so it is not listed again. A bare vault id (1.7.0) is opened
  the same way, and the account followed or listed. When the account
  cannot be opened here, `load()` fails with `DeviceAccountUnavailableError`:
  `not_listed` (not shown, and the remembered vault gone), `legacy_lock`,
  `no_vault`, `other_site` or `other_account` (the listed vault locked the
  older way, gone, another site's, or holding another account). Then
  `has()` stays true and nothing is opened, made, listed or dropped in its
  place; `clear()` lets the source start over. Before `clear()` lets go of
  a whole account the list does not have and never had (no owner record),
  it lists it: one prompt to open its vault, best effort (failures go to
  `onDeviceListError`); `save()` and `create()` do not (see the limits
  under [Accounts on this device](#accounts-on-this-device)). Only `save()`'s keys-only
  vault is ever dropped, and only while the list has no entry for it: by
  `clear()`, and when `save()` or `create()` replace it. Every other vault
  stays: `clear()` forgets only the pointer, and `save` and `create` make
  their new vault beside it. `clear({ deleteAccount: true })` deletes the
  source's account from this device, BuckitUp's app included, so call it
  only on the user's explicit decision. Under the list's lock (at most
  10 s, then `DeviceAccountsBusyError`), a listed account loses its vault
  and entry only when the vault's owner record names the account, or there
  is none and the vault is the source's own (else `other_account`), and
  the call fails unless the entry is gone after; an account the list does
  not have loses the source's own vault of it, unless that vault's owner
  record names another account. A vault that is gone already leaves only
  the entry to remove. The vault the pointer remembers goes too when it is
  another one (unless its owner record names another account). It works
  on the stored entry (see the limits under
  [Accounts on this device](#accounts-on-this-device)). `has()` reads `storageKey` only; the other calls need
  libsodium like every vault call.
  `renameCard` changes the card only; `renameDeviceAccount` changes the name
  on the list. `memorySource` lives in memory. `devLocalSource`
  keeps secret keys in plain localStorage and is for development only.
- **Messages.** A `ChatMessage` has the opened `parts` and their one-line
  `text` (`previewText`). A peer's message is `waiting_key` until the peer's
  card and `dialog_keys` row are read; the chat reads them again a few times
  while one waits. A message this client wrote is `local` until the live
  shape brings it. An inbox's `last` carries the text alone (`parts` empty),
  so a photo's bytes do not stay in memory for the list.
- **Size.** `send` and `sendMessage` seal the content before writing
  anything and refuse more than `MESSAGE_CONTENT_MAX` (1 MB of
  `content_b64`) as `invalid` / `too_large`. Keep an inline image's base64
  within `INLINE_OBJECT_SOFT_MAX` (500 KB): scale it down before sending.
- **Connections.** A chat holds one long-poll (`dialog_messages` of its
  dialog). An inbox holds two: `dialog_keys` addressed to the venue, and
  `dialog_messages` of every guest's dialog, subscribed again when a guest
  arrives. The second where-clause grows with the guests; a venue with
  thousands of guests needs paging or a server-side view.
- **Access mode `open` only.** The sessions take no read sessions yet: under
  `trust` a chat's connection is `failed` with "the server requires a read
  session".

### File upload

```ts
import { uploadFileChunks } from '@buckitup/pq-client/fileUpload';

const { manifest } = await uploadFileChunks({ apiUrl, bytes, uploaderHash, signSkey, signPkey, fileId, encSecretB64, readChunkRows, signal });
await commitDurably(manifest);
```

The application keeps `fileId` with `encSecretB64` before the first PUT, reads
the device's `file_chunks` rows for `readChunkRows`, and commits the returned
manifest through its own write path; see
[File upload](https://github.com/Buckitup-chat/pq-library/blob/main/docs/file-upload.md).

```ts
import { buildFileDeletion } from '@buckitup/pq-client/fileUpload';

// row: the stored files row, or manifest.modified
const ownerTimestamp = Math.max(Math.floor(Date.now() / 1000), Number(row.owner_timestamp) + 1);
const { mutation } = buildFileDeletion(identity, row, ownerTimestamp);
await server.ingest([mutation], identity.sign);
```

Only the uploader deletes. The server keeps the `files` row as a tombstone and
removes the chunks on its hourly collection while it runs; until then a chunk
GET answers 200, then 404, never 410. See
[Deleting a file](https://github.com/Buckitup-chat/pq-library/blob/main/docs/file-upload.md#deleting-a-file).

### Reads

```ts
import { subscribeShape } from '@buckitup/pq-client/transport';

const snapshot = await server.readShapeOnce('dialog_messages', `dialog_hash = '${hash}'`);
const sub = subscribeShape(server, { table: 'dialog_messages', where: `dialog_hash = '${hash}'`, onChange: (u) => render(u.rows) });
await sub.ready;
sub.dispose();
```

`readShapeOnce` is the read to take a decision on: it salts the where clause,
so the server builds a new snapshot and no HTTP cache holds an answer for it.
`subscribeShape` follows a shape live; its first request is the plain
`offset=-1` snapshot, which a browser may answer from its HTTP cache when the
server sends cacheable headers. Its first up-to-date update can
therefore be old; the live requests after it bring the changes since. Do not
use a subscription's first up-to-date as a fresh one-shot read.

In access mode `trust`, `createReadSessions({ transport: server, identity: {
userHash, sign } })` keeps one identity's read sessions on one server; pass it
to `subscribeShape` as `sessions`, and for `readShapeOnce` pass
`sessions.bearer(table)` as `authorization` and reopen on
`read_session_required`.

## Errors

| Situation | What you get |
|---|---|
| Write refused | `{ kind: 'rejected', rejection }`; `rejection.kind`: `gate` (`not_in_trust_chain`: keep the write until the identity is vouched for), `stale_timestamp`, `missing_parent` (only `user_storage`'s parent foreign key), `exists` (with `conflicted`), `unique_conflict`, `pub_key_taken`, `validation`, `proof_rejected` (the challenge), `bad_request`, `rejected` (the server's text: `Invalid operation` for a proof by another identity than the row needs or an identity without a card, `dialog_key required before posting to dialog`, a self-reaction, pending moderation, the origin gate's refusals of a review: `reviews.inviteRefusalOf`) |
| No answer, timeout, abort, 5xx, not the API's answer | `TransportError` with `kind` `network`, `timeout`, `aborted`, `http` (with `retryAfter`; a cross-origin page cannot read the header, so it is `null` there), `malformed` |
| A write of `storage`, `origins`, `dialogs.ensureDialogKey` sent without an answer | `{ kind: 'unknown' }`: the write may have been committed; read before writing again |
| Row read | `verifyRow` → `ok` or `invalid` with `missing_signature`, `missing_sign_hash`, `sign_hash_mismatch`, `missing_fields`, `bad_signature` |
| File upload | `FileIdTakenError` (403 `uploader mismatch`), `NoWriteRightsError` (403 `not_in_trust_chain`), `Error` naming the chunk and the HTTP status otherwise, or a stored chunk that does not verify or does not arrive after 409; `buildFileDeletion` throws `TypeError` for a row missing a signed column, another uploader's file, a row that does not verify under the uploader's key, a file deleted already or an `ownerTimestamp` that is not newer |
| Keys | `IdentityKeysError` (`reason` names the key), `IdentityClosedError` |
| Vault | `PrfUnsupportedError`, `PrfMissingError`, `PasskeyMismatchError`, `VaultLockedError`, `VaultMissingError` |

Nothing is retried behind the caller except the storage, vouch and origin
reconciliation on a stale base and a file upload's `429` waits and stored-row
reads, all bounded.

### Retries and unknown outcomes

- **HTTP 200 is a commit**, not visibility in a live subscription.
- **`/ingest` is one transaction.** A refusal does not say which mutation it
  was, and nothing of the batch was written — including when the answer is
  `exists`. `/ingest_each` answers per row; the rows before a refused one stay
  written.
- **No answer** (timeout, network failure, 5xx, a malformed answer) leaves the
  outcome unknown. Resend the same signed row, not a re-signed one:
  - on `user_cards`, `dialog_keys`, `vouch_tokens`, `origins`,
    `origin_settings`, reactions and receipts an exact repeat of an insert
    already committed is `exists` with `conflicted: false` — done;
    `conflicted: true` means another row with that key is stored: read it;
  - on `dialog_messages` and `user_storage` an exact repeat is
    `stale_timestamp` (the stored row's timestamp is not older than the
    repeat's): read the row and compare its `sign_hash` with yours before
    building anything new;
  - an update repeated after it was committed is `stale_timestamp` too.
- The library keeps nothing across a reload. A client that must not lose a
  write keeps the signed row (or, for a venue, `originHash`) in its own
  storage until the server's answer or a read settles it.

## Lifecycle

Create a transport → open identities (vault or keys) → work, subscribe →
`sub.dispose()`, `sessions.dispose()` → `identity.close()` /
`createIdentitySession().closeAll()`, `vault.lock()`. Locking a vault does not
close identities opened from it.

## Vault in the browser

- A passkey with the WebAuthn PRF extension is required; without it
  `createPrfVault` throws `PrfUnsupportedError`. There is no fallback.
- `credentials` and `rpId` are parameters of the vault; it reads neither
  `navigator` nor `location`. Two functions do read `location` when it
  exists: `forgetUnusablePasskey` (`vaultLock`) uses `location.hostname` as
  the default `rpId`, and a transport created with a relative `baseUrl`
  resolves `url()` on `location.origin`. The page must be a secure context.
- Entries are stored in IndexedDB through `@lo-fi/local-vault`, which expects
  libsodium as the global `sodium`:

  ```ts
  import sodium from 'libsodium-wrappers';
  await sodium.ready;
  globalThis.sodium = sodium;
  ```

  A Vite app can instead use the plugin of
  `@lo-fi/webauthn-local-client/bundlers/vite`, as `@lo-fi/local-vault`
  describes in its `BUNDLERS.md`.
- `libsodium-wrappers` 0.7.16's ESM file imports `./libsodium.mjs`, which
  lives in the sibling package `libsodium`; some bundlers (esbuild) need that
  import resolved to `libsodium/dist/modules-esm/libsodium.mjs`.
- `@lo-fi/*` are loaded on the first vault call, not on import, so the other
  modules work in Node without libsodium.

## Versioning

Semver. A change of the wire protocol or of a derivation is a major version
and is announced to partners. Prereleases are published under the `next`
dist-tag; see `CHANGELOG.md`.

## Documentation

Protocol design, API usage and release instructions are indexed in the [SDK documentation](https://github.com/Buckitup-chat/pq-library/blob/main/docs/README.md).

## Develop

The package has its own test suite in `tests`: protocol,
identity, vault, rows, transport, dialogs, storage, vouches, origins and the
versioned conformance vectors (`tests/vectors/pq-conformance.json`). It imports only the package sources (through a local
alias to `src`), its own helpers and its declared dependencies — no app code,
Vue or application configuration. Applications maintain their own integration
tests against the installed package.

```sh
npm test                            # the SDK suite (vitest, from this directory)
npm run typecheck                   # sources and tests, including type assertions
WRITE_VECTORS=1 npm test -- tests/conformance.test.ts   # regenerate vectors after a deliberate protocol change
npm run build                       # dist, then every module loads in Node
npm pack --pack-destination /tmp     # the tarball
npm run check:consumer -- /tmp/buckitup-pq-client-<version>.tgz [--browser]
```

`check:consumer` installs the tarball in a temporary project outside this
repository, type-checks it (NodeNext, Bundler, and a Node project without the
DOM lib), runs a functional smoke in Node and, with `--browser`, runs the
dialogs, storage and PRF vault in headless Chromium with a virtual WebAuthn
authenticator. Releasing: `docs/releasing.md` in this repository.

## Licence

GPL-3.0-only. See [LICENSE](LICENSE).
