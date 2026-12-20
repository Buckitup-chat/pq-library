// Signable field lists, mirroring the server's Signable protocol.
//
// The payload must be built from the columns the server signs — named
// explicitly, with their types — not from whatever keys a row object happens
// to carry. A row reaches the verifier through several layers (shape JSON,
// TanStack collection, wa-sqlite persistence), and each is free to add
// bookkeeping keys, drop nulls, or round-trip a boolean as 0/1. Any of those
// silently changes a payload built by enumeration, and the row then fails
// verification for a reason that looks like forgery.
//
// The released lists live in schema.generated.ts. scripts/gen-pq-schema.mjs
// imports Ecto service schemas for compatibility checks; generated changes
// must be reviewed against the SDK's versioned contract before release.

import {
	SIGNABLE,
	ENUM_VALUES,
	SIGNED_WHEN_TRUE,
	SIGN_HASH_PREFIX,
	type FieldType,
	type SignableSchema,
} from './schema.generated.js';

export { SIGNABLE, ENUM_VALUES, SIGNED_WHEN_TRUE, SIGN_HASH_PREFIX, type FieldType, type SignableSchema };

/**
 * What a Postgres boolean means after a trip through the wire.
 *
 * SQLite has no boolean, so a persisted `deleted_flag` returns as 0/1, and the
 * shape endpoint hands back Postgres's own `'t'`. Any reader that accepts a
 * narrower set than this one reads a tombstone as a live row.
 */
export const wireBool = (value: unknown): boolean =>
	typeof value === 'boolean' ? value : value === 1 || value === '1' || value === 't' || value === 'true';

/**
 * Coerces a value back to what the column means.
 *
 * A boolean encoded as "0" where the signer wrote "false" is the
 * single-character difference that makes an honest row look forged.
 */
const coerce = (value: unknown, type: FieldType): unknown => {
	if (value === null || value === undefined) return null;
	switch (type) {
		case 'bool':
			return wireBool(value);
		case 'int':
			return typeof value === 'number' ? value : Number(value);
		default:
			return value;
	}
};

/** A column the payload carries only when it is true (SIGNED_WHEN_TRUE). */
export const isSignedWhenTrue = (relation: string, field: string): boolean => SIGNED_WHEN_TRUE[relation]?.includes(field) ?? false;

/** The signed columns a row lacks, in schema order; a SIGNED_WHEN_TRUE column may be absent. */
export const missingSignableFields = (relation: string, row: Record<string, unknown>): string[] =>
	Object.keys(SIGNABLE[relation] ?? {}).filter((field) => !(field in row) && !isSignedWhenTrue(relation, field));

/**
 * The exact signable fields of a row, typed and normalized. Returns null when
 * a signed column is absent: a payload missing a field the signer included
 * cannot verify, and guessing at it would turn a data-shape bug into a
 * spurious "bad signature".
 *
 * A SIGNED_WHEN_TRUE column is the exception: the server signs it only when it
 * is true, so that rows signed before the column existed keep verifying. It
 * goes in as `true` or not at all, and its absence means false.
 */
export const signableFields = (
	relation: keyof typeof SIGNABLE | string,
	row: Record<string, unknown>,
): Record<string, unknown> | null => {
	const schema = SIGNABLE[relation];
	if (!schema) return null;
	const out: Record<string, unknown> = {};
	for (const [field, type] of Object.entries(schema)) {
		if (isSignedWhenTrue(relation, field)) {
			if (wireBool(row[field])) out[field] = true;
			continue;
		}
		if (!(field in row)) return null;
		out[field] = coerce(row[field], type);
	}
	return out;
};
