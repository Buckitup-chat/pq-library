// Guards the generated signable-field table against drift from the backend.
//
// Tooling check: runs the real generator (scripts/gen-pq-schema.mjs) against
// a backend checkout (CHAT_REPO or ../chat) and asserts the committed
// schema.generated.ts is its exact output. Skipped when no checkout is
// present — the SDK suite still pins the table through the conformance
// vectors and the relation checks in tests/schema.test.ts;
// this test adds the backend comparison on machines that have both repos.
import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import { generateSchema, findChatRepo, parseSchema, OUTPUT_PATH } from '../scripts/gen-pq-schema.mjs';

const chatRepo = findChatRepo();

describe('schema.generated.ts', () => {
	it.skipIf(!chatRepo)('is exactly what the backend schemas generate', () => {
		expect(fs.readFileSync(OUTPUT_PATH, 'utf8')).toBe(generateSchema(chatRepo!));
	});
});

describe('parseSchema', () => {
	// The shape of chat's review.ex, cut down to what the parser reads.
	const source = (dropUnlessTrue: string) => `
  @primary_key {:review_hash, ReviewHash, []}
  schema "review" do
    field(:author_hash, UserHash)
    field(:contacts_only_flag, :boolean, default: false)
    field(:deleted_flag, :boolean, default: false)
    field(:sign_b64, :binary)
  end

  defimpl Chat.Data.Integrity.Signable do
    def signable_fields(row), do: row |> Map.from_struct() |> Integrity.drop_unless_true(${dropUnlessTrue})
  end
`;

	it('reads Integrity.drop_unless_true([...]) as the relation\'s SIGNED_WHEN_TRUE columns, still signable', () => {
		const parsed = parseSchema(source('[:contacts_only_flag]'), 'review.ex');
		expect(parsed.whenTrue).toEqual(['contacts_only_flag']);
		expect(parsed.fields).toContainEqual(['contacts_only_flag', 'bool']);
	});

	it('unions the columns of every drop_unless_true call, each once', () => {
		const parsed = parseSchema(source('[:contacts_only_flag]) |> Integrity.drop_unless_true([:deleted_flag, :contacts_only_flag]'), 'review.ex');
		expect(parsed.whenTrue).toEqual(['contacts_only_flag', 'deleted_flag']);
	});

	it('refuses a drop_unless_true column that is not a boolean', () => {
		expect(() => parseSchema(source('[:author_hash]'), 'review.ex')).toThrow(/author_hash, which is not a boolean column/);
	});
});
