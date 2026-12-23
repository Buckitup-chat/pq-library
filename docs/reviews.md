# Reviews

Implementation: [`reviews`](../src/reviews.ts); the `review_list_key` message
part is in [`content`](../src/content.ts). The service contract is
`docs/pq/reqs/reviews/pq_review_contacts_only.in_progress.md` and
`pq_review_contacts.done.md` in the service repository; the content array is
`pq_review_moderation.done.md#content-model`.

The module covers contact reviews (the `contact_review` and
`contact_review_list` tables): a review the author's contacts read and nobody
else, the origin included. It never enters moderation. Public reviews and the moderation pipeline
(candidates, rights, public passwords) are not in the SDK, nor is getting a
write token; writing with one is ([invite_only venues](#writing-in-an-invite_only-venue)).

## Rows

| Row | Signed by | Holds |
| --- | --- | --- |
| `contact_review` (`crv_` + 128 hex, sign hash `crvs_`) | the author | `content_b64`: the content sealed under the review's own key |
| `contact_review_list` (`user_hash`, `review_hash`; sign hash `crvls_`) | the author | `password_b64`: the review's key sealed under the author's review list key; no moderation proofs |

- Sealing is AES-256-GCM, `nonce(12) || ciphertext || tag(16)`, padded base64.
  Review keys and the list key are 32 random bytes; `review_hash` is
  `crv_` + hex of 64 random bytes.
- Every column but `sign_b64` and `sign_hash` is signed. The signature payload
  names no table, so the `crv_` prefix of the signed `review_hash` is what keeps
  a contact review from passing for a public `review`. `author_hash` and
  `origin_hash` never change: the service refuses an insert of a known
  `review_hash` with other ones (`cannot change`).
- The review is written before its list row: the service binds the list row
  to the review's author and origin. Each goes in a request of its own; a
  repeat of a committed write (answered `exists` or `timestamp not newer`)
  counts as written when the stored row carries the same `sign_hash`; a
  review insert refused in any words (the
  [origin gate](#writing-in-an-invite_only-venue) answers first) counts as
  written when a review by the author is stored under its `review_hash`.
- The service requires the origin to exist; admission (`review_access`, write
  tokens) is the same as for any review. Who may write where is the
  application's concern; the SDK sends the nonce it is given.

## Content

`[rating, padding, text, ...extensions]`:

- `rating`: an integer 1–5.
- `padding`: `''` when there is text; for a rating-only review 20–200 random
  bytes, base64url without padding, so its ciphertext is not visibly short.
- `text`: `''` for a rating-only review.
- The fourth element, when present, may be the place:
  `{"place": [google_place_id or "", app_place_id, name, address]}`.
- The photos follow, one element each, in order: the message `image` part
  (07 § image), `{"image": [width_aspect, height_aspect, thumb_hash_b64, name,
  size, mime_type, created_at, file_id, enc_secret_b64]}`. Without a place
  they start at the fourth element.

`parseReviewContent` reads the first three elements, the place and the
photos, and ignores anything else, as the contract asks of decoders. A rating
outside 1–5 or not an integer is a `ReviewContentError`. A photo element is
held to its wire form (`imagePartFromWire`, `isImageFileRef` in `content`):
one `image` key, file id `f_` + 32 hex, a 32-byte key, an integer size,
positive aspects, string name, MIME type and ThumbHash, nothing coerced as the
message decoder does. One that is not is skipped and the rest of the review
reads; the builders throw `TypeError` on the same photo.

Photos keep rating, padding, text and place at their positions, so a decoder
that reads those and ignores further elements, as the contract asks (this
module from 1.8.0 on), reads a review with photos as before. One that wants
exactly three elements does not read it, as it already does not read one with
a place: the chat server's own LiveView reader
(`ChatWeb.ElectricLive.ReviewContent.decode`) on its `main` does so, and
reads further elements on `feat/review-contacts-only`.

### Photos

A photo is a file like a message photo's. The author uploads it with
`uploadFileChunks` (`fileUpload`), commits the manifest, and passes the
`image` part (`ReviewPhoto`) in `photos`. A contact opens the review and
downloads the file with its `fileId` and `encSecretB64`; each opened photo
carries the author as `uploaderHash`, the uploader whose manifest to accept.

- The server has no access rule per file: in `trust` mode reading
  `files` and `file_chunk` takes read sessions for those shapes, as reading
  `review` takes one for `review`, and anyone with such a session and the
  file id gets the encrypted chunks. The key is only in the review content.
- The padding hides whether a review has text, not its photos: each photo
  adds a few hundred bytes to the ciphertext, and its `files` row names the
  author as uploader.
- A photo an edit or a deletion leaves out stays on the server; the review no
  longer names it.
- Photos and edits: `editReview` with `photos` left out opens the tip and
  keeps its photos, `[]` removes them; a place left out is removed, as
  before. Only the photos this build reads are kept: an `image` element it
  skips (a newer layout, say) is gone after the edit. A tip that opens but is
  not a review it reads (a rating or text of a newer build) keeps those photos
  too, and the edit goes through; content that is not a JSON array keeps none.
  A tip that does not open under the review key is `undecryptable` unless
  `photos` is given.
  `writeContactsReview`, `buildContactsReview` and `buildReviewEdit` write
  no photos when they are left out.
- An editor from before photos (1.8.0) rebuilds the content from rating, text
  and place and drops the photos on any edit: upgrade every device that edits
  reviews before writing photos.

## Context

The calls over a transport take a `ReviewContext`:

| Field | |
| --- | --- |
| `transport` | `readShapeOnce` and `ingest` |
| `identity` | the author, or the reader |
| `storage` | the identity's own User Storage (the review list key) |
| `sessions?` | read sessions of the identity, reopened on `read_session_required` |
| `cards?` | a `CardCache` (`createCardCache`, or messaging's `cards`) for reading contacts' cards, through the cache's own transport; without it each call reads the card from the server. Sending the key always reads fresh, so a deleted account gets none |
| `now?`, `maxAttempts?` | the clock in seconds; retries of a stale write and rotation passes (3) |

The reading calls (`readReviewListKey`, `readContactReviews`) need only
`transport`, `identity`, `sessions` and `cards`.

## Writing, editing, deleting

| Call | Writes |
| --- | --- |
| `writeContactsReview(ctx, { originHash, rating, text, place?, photos? }, { nonce? })` | the whole input is checked first, origin, timestamp (`now`) and content (`TypeError`), then the list key when the author has none (`listKeyCreated`), then the review and its list row; photos left out are none |
| `editReview(ctx, reviewHash, { rating, text, place?, photos? })` | a new revision under the same review key: the content it is given, except that `photos` left out keeps the tip's photos (read again on a retry; see [Photos](#photos)) and `[]` removes them; a place left out is removed, unchanged; `parent_sign_hash` = the tip's `sign_hash`, a newer `owner_timestamp`; a stale base (refused as `timestamp not newer`, or on `parent_sign_hash` when another device's edit has an older timestamp than ours) is re-read and retried |
| `deleteReview(ctx, reviewHash)` | the review with `deleted_flag`, then the list row with `deleted_flag`; calling it again finishes an incomplete deletion |

A deleted revision keeps its `content_b64` and the list row its `password_b64`:
the service requires both on every update. Whoever held the keys has read the
review already.

The builders (`buildContactsReview`, `buildReviewEdit`, `buildReviewDeletion`,
`buildListKeyRotation`) sign rows and return mutations without a transport;
`publishContactsReview` writes a built review.

## Writing in an invite_only venue

A venue with the origin setting `review_access = invite_only` admits a new
review only from an author it invited (the service's `Review.OriginGate`):
a direct vouch from the venue for review writing, or a review write token
the venue's bot bound to the author. A token-bound author writes with the
token's nonce:

```ts
const result = await writeContactsReview(ctx, { originHash, rating: 5, text: 'Great' }, { nonce });
// or, with built rows: publishContactsReview(ctx, built, { nonce })
```

- The nonce is the one the bot's bind answered: 24 bytes, base64url without
  padding. Anything else throws `TypeError` before a write (`isWriteNonce` in
  `transport` tells). Do not send the `/r/<nonce>` link's nonce as is: a
  reusable token binds a copy with a fresh nonce for each reviewer
  (`TokenBinder.mint_copy`), and only that one is bound to the author.
- It goes as `auth.nonce` with the review insert only, never with the list
  row (`transport.ingest(mutations, sign, { nonce })`). The server links the
  token to the review in the insert's transaction, so a nonce admits one
  review.
- The server checks a nonce that is sent in every access mode, so a stale one
  fails even where none is needed (an open venue, an author with a direct
  invitation). On `nonce_rejected` drop it and get a fresh one from the bot,
  or resend without a nonce if the venue is open.
- Edits and deletions are updates: the gate does not apply, no nonce.

**Retries.** The gate checks an insert before anything else, so the repeat of
a review insert that was committed (its answer lost, or a resend of the
`incomplete` result's rows after the list step failed) is refused by the gate:
`token already used` with the spent nonce, `nonce required` without one.
On any refusal of a review insert the SDK reads the stored review back. Its
`review_hash` is the author's random id, so a stored review under it by the
same author is the insert, committed, in any revision (another device may
have edited it since): that counts as written. Resending `built` with or
without the nonce therefore finishes the write; a refusal of a review that is
not on the server, or stored by another author, stays a refusal.

**Refusals.** `inviteRefusalOf(reason)` maps an incomplete write's `reason`
to the gate's answer, or `null` for any other failure. `INVITE_REFUSALS` is
the list, the service's exact strings:

| Server text (HTTP 400) | `inviteRefusalOf` | What it means |
| --- | --- | --- |
| `nonce required` | `nonce_required` | the author holds only token vouches: send the bound nonce |
| `not invited` | `not_invited` | no invitation (or a bind chain from the venue that no longer holds) |
| `token already used`, `token expired`, `token not found`, `token mismatch`, `no bind vouch` | `nonce_rejected` | the nonce is spent, expired, unknown, bound to another author or venue, or its bind vouch is gone: get a new token |

## The review list key

The author's list key lives in User Storage, slot `review_list_key`
([storage slots](storage-slots.md)): `{ key_b64, created_at, previous_key_b64 }`,
the keys padded base64 of 32 bytes, `created_at` in seconds.
`previous_key_b64` is set while a rotation is unfinished and null otherwise.
`ensureReviewListKey` makes and stores one when the slot is absent, keeps a key
another device stored meanwhile, and never writes over a slot it cannot read
or read as a key.

The key reaches a contact as a dialog message `{"review_list_key": ["<key>"]}`
(base64 without padding), sent with `sendReviewListKey(ctx, key, accountHashes)`
through the ordinary dialog sending of `dialogSend`. Which accounts are the
author's contacts is the application's decision.

`listKeyCreated` (on a published and on an incomplete `writeContactsReview`)
is a hint, not the record: a stored key whose answer was lost reads as found
next time and is never reported created. The application keeps which
contacts have received the current key and sends it to every contact that has
not, after each write and each rotation.

A reader takes the newest
such message from the author (`latestReviewListKey`, or `readReviewListKey`
over a transport): a rotation sends a new key, and the old one stops opening
the list rows.

### Rotation

`rotateReviewListKey(ctx, accountHashes)` leaves out the contacts not in
`accountHashes`:

1. A new key is stored with the old one as `previous_key_b64`.
2. Every own live `contact_review_list` row is re-sealed under the new key in one
   `/ingest`. A deleted row (it keeps its `password_b64`), one that does not
   verify, and one no old key opens are left as they are and reported in
   `skipped`.
3. The rows are read again, and rows another device wrote under the old key
   meanwhile are re-sealed, until a read finds none (within `maxAttempts`;
   otherwise the rotation stays unfinished). Then `previous_key_b64` is
   cleared.
4. The new key is sent to `accountHashes`.

**Known limit (not covered by the fake server's guarantees).** The service
keeps no list key, so nothing orders another device's write against the
rotation. A device that loaded the old key before step 1 and writes a review
after the last read of step 3 lands a list row under the old key: the new
key's holders cannot open it (`readContactReviews` rejects the list row as
`undecryptable`), a removed contact who kept the old key can, a later
rotation skips it as `undecryptable`, and the author cannot edit it. Rotate
while the author's other devices are not writing reviews.

An interrupted rotation is finished by calling it again: it resumes with the
stored new key, which nobody has been sent yet. A removed contact keeps what it
has read already; the service keeps no contact list, so this is the only
revocation there is.

## Reading

`readContactReviews(ctx, contactHash, listKey, { card })` reads
`contact_review_list where user_hash = '<contact>'`, then
`contact_review where origin_hash = '<origin>'` for each origin the list
names, and opens them with `openContactReviews`. It reads contact reviews
only: a contact's public reviews (`review`, `review_list`) are not read, even
though the same list key opens them, and every result has `contactsOnly: true`.

- every row must verify against the contact's verified card;
- a list row of another user, a review of another author, and a review at
  another origin than its list row names are returned in `rejected`;
- the newest revision of each review counts; deleted reviews and deleted list
  rows are left out; review rows no list row names are ignored.

The reads that depend only on the contact's hash go out together: the card
and `dialog_keys` in `readReviewListKey` (`dialog_messages` only once the row
opened a key); the card and `contact_review_list` in `readContactReviews`. When
several fail, the one reported is the first in that order, the same as
reading them one by one.

`readReviewListKey` returns the contact's verified card with the key; pass it
on and the card is not read again (a `cards` cache in the context does the same):

```ts
const found = await readReviewListKey(ctx, contactHash);
if (found.kind === 'found') await readContactReviews(ctx, contactHash, found.key, { card: found.card });
```

An `OpenedReview` carries `rating`, `text`, `place`, `photos` (`[]` for none), `authorHash`,
`originHash`, `ownerTimestamp` (the last revision), `edited` and
`contactsOnly`. `groupReviewsByPlace` groups them by Google place id, else the
application's place id, else the origin.

## Limits and costs

- Rotation cuts a removed contact off future reviews and future list keys, but
  a review it already opened keeps its review key, so it can still read later
  edits of that review; deleting and re-writing the review cuts it off.
- `readReviewListKey` reads the contact's whole dialog history and opens
  messages newest first until the first key part: its cost grows with the
  history.
- `readContactReviews` reads every review at each origin the contact
  reviewed (the scope of the service's reference reader), then keeps the
  contact's rows.
