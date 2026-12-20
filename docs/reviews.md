# Reviews

Implementation: [`reviews`](../src/reviews.ts); the `review_list_key` message
part is in [`content`](../src/content.ts). The service contract is
`docs/pq/reqs/reviews/pq_review_contacts_only.in_progress.md` and
`pq_review_contacts.done.md` in the service repository; the content array is
`pq_review_moderation.done.md#content-model`.

The module covers contacts-only reviews (`review.contacts_only_flag`): a
review the author's contacts read and nobody else, the origin included. It
never enters moderation. Public reviews and the moderation pipeline
(candidates, rights, public passwords, write tokens) are not in the SDK.

## Rows

| Row | Signed by | Holds |
| --- | --- | --- |
| `review` (`rv_` + 128 hex, sign hash `rvs_`) | the author | `content_b64`: the content sealed under the review's own key; `contacts_only_flag` true |
| `review_list` (`user_hash`, `review_hash`; sign hash `rvls_`) | the author | `password_b64`: the review's key sealed under the author's review list key; the three proof hashes null |

- Sealing is AES-256-GCM, `nonce(12) || ciphertext || tag(16)`, padded base64.
  Review keys and the list key are 32 random bytes; `review_hash` is
  `rv_` + hex of 64 random bytes.
- `contacts_only_flag` is set at insert and never changes. The canonical
  payload carries it only when it is true (`SIGNED_WHEN_TRUE` in `schema`), so a
  review signed without it verifies whether the server serves the column as
  `f` or not at all.
- The review is written before its list row: the service binds the list row
  to the review's author and origin. Each goes in a request of its own; a
  repeat of a committed write (answered `exists` or `timestamp not newer`)
  counts as written when the stored row carries the same `sign_hash`.
- The service requires the origin to exist; admission (`review_access`, write
  tokens) is the same as for any review and is the application's concern.

## Content

`[rating, padding, text, ...extensions]`:

- `rating`: an integer 1–5.
- `padding`: `''` when there is text; for a rating-only review 20–200 random
  bytes, base64url without padding, so its ciphertext is not visibly short.
- `text`: `''` for a rating-only review.
- The fourth element, when present, may be the place:
  `{"place": [google_place_id or "", app_place_id, name, address]}`.

`parseReviewContent` reads the first three elements and the place, and ignores
anything else, as the contract asks of decoders. A rating outside 1–5 or not
an integer is a `ReviewContentError`.

## Writing, editing, deleting

| Call | Writes |
| --- | --- |
| `writeContactsReview(ctx, { originHash, rating, text, place? })` | the list key first when the author has none (`listKeyCreated`), then the review and its list row |
| `editReview(ctx, reviewHash, { rating, text, place? })` | a new revision: new content under the same review key, `parent_sign_hash` = the tip's `sign_hash`, a newer `owner_timestamp`; a stale base is re-read and retried |
| `deleteReview(ctx, reviewHash)` | the review with `deleted_flag`, then the list row with `deleted_flag`; calling it again finishes an incomplete deletion |

A deleted revision keeps its `content_b64` and the list row its `password_b64`:
the service requires both on every update. Whoever held the keys has read the
review already.

The builders (`buildContactsReview`, `buildReviewEdit`, `buildReviewDeletion`,
`buildListKeyRotation`) sign rows and return mutations without a transport;
`publishContactsReview` writes a built review.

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
author's contacts is the application's decision. A reader takes the newest
such message from the author (`latestReviewListKey`, or `readReviewListKey`
over a transport): a rotation sends a new key, and the old one stops opening
the list rows.

### Rotation

`rotateReviewListKey(ctx, accountHashes)` leaves out the contacts not in
`accountHashes`:

1. A new key is stored with the old one as `previous_key_b64`.
2. Every own `review_list` row, deleted ones included, is re-sealed under the
   new key in one `/ingest`. A row that does not verify or that no old key
   opens is left as it is and reported in `skipped`.
3. `previous_key_b64` is cleared.
4. The new key is sent to `accountHashes`.

An interrupted rotation is finished by calling it again: it resumes with the
stored new key, which nobody has been sent yet. A removed contact keeps what it
has read already; the service keeps no contact list, so this is the only
revocation there is.

## Reading

`readContactReviews(ctx, contactHash, listKey, { card })` reads
`review_list where user_hash = '<contact>'`, then `review where origin_hash = '<origin>'`
for each origin the list names, and opens them with `openContactReviews`:

- every row must verify against the contact's verified card;
- a list row of another user, a review of another author, and a review at
  another origin than its list row names are returned in `rejected`;
- the newest revision of each review counts; deleted reviews and deleted list
  rows are left out; review rows no list row names are ignored.

`readReviewListKey` returns the contact's verified card with the key; pass it
on and the card is not read again:

```ts
const found = await readReviewListKey(ctx, contactHash);
if (found.kind === 'found') await readContactReviews(ctx, contactHash, found.key, { card: found.card });
```

An `OpenedReview` carries `rating`, `text`, `place`, `authorHash`,
`originHash`, `ownerTimestamp` (the last revision), `edited` and
`contactsOnly`. `groupReviewsByPlace` groups them by Google place id, else the
application's place id, else the origin.
