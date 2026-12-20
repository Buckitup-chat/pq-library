// Generates src/schema.generated.ts from the backend Ecto schemas.
//
// Optional service-compatibility tooling. The service's signable fields live
// in chat/lib/chat/data/schemas/*.ex. Check them against the released SDK
// table; review changes against docs/protocol.md before regenerating:
//
//   node scripts/gen-pq-schema.mjs            # rewrites schema.generated.ts
//   node scripts/gen-pq-schema.mjs --check    # exits 1 if the file is stale
//
// The backend checkout is found via CHAT_REPO, falling back to ../chat.
// tests/schemaGenerator.test.ts runs the --check comparison when a checkout is
// present, so a stale file fails the suite on any machine that has both repos.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const OUTPUT_PATH = path.join(HERE, '..', 'src', 'schema.generated.ts');

export const findChatRepo = () => {
	const candidates = [
		process.env.CHAT_REPO,
		path.join(HERE, '..', '..', 'chat'),
	].filter(Boolean);
	for (const c of candidates) {
		if (fs.existsSync(path.join(c, 'lib', 'chat', 'data', 'schemas'))) return c;
	}
	return null;
};

// The relations this client signs or verifies. Backend-only schemas (the
// moderation pipeline's candidates, rights and public passwords, write tokens,
// upload bookkeeping) are deliberately absent; `review` and `review_list` are
// here for the contacts-only reviews of src/reviews.ts.
const SCHEMA_FILES = [
	'user_card.ex',
	'user_storage.ex',
	'dialog_key.ex',
	'dialog_message.ex',
	'dialog_message_version.ex',
	'dialog_message_reaction.ex',
	'dialog_message_receipt.ex',
	'file.ex',
	'file_chunk.ex',
	'vouch_token.ex',
	'origin.ex',
	'origin_setting.ex',
	'review.ex',
	'review_list.ex',
];

const TYPE_MAP = {
	':binary': 'binary',
	':string': 'text',
	':integer': 'int',
	':boolean': 'bool',
	'{:array, :binary}': 'binary[]',
	'Ecto.UUID': 'text',
};

const mapType = (ectoType, field, file) => {
	if (ectoType in TYPE_MAP) return TYPE_MAP[ectoType];
	if (ectoType === 'Ecto.Enum') return 'text';
	// Everything else is a custom Ecto type module (UserHash, DialogHash,
	// *SignHash, *Id, FileId, …) whose runtime form is a prefixed string.
	if (/^[A-Z][\w.]*$/.test(ectoType)) return 'text';
	throw new Error(`${file}: cannot map Ecto type ${ectoType} of field ${field}`);
};

export const parseSchema = (source, file) => {
	const table = source.match(/^\s*schema "([\w]+)" do/m)?.[1];
	if (!table) throw new Error(`${file}: no schema block found`);

	const fields = [];
	// @primary_key {:name, Type, opts} — a column like any other, declared apart
	const pk = source.match(/@primary_key\s*\{:(\w+),\s*([\w.]+)/);
	if (pk) fields.push([pk[1], mapType(pk[2], pk[1], file)]);

	// field(:name, Type[, opts]) — Type is an atom, a module, or {:array, :atom}
	for (const m of source.matchAll(/field\(:(\w+),\s*(\{[^}]*\}|[^,)\s]+)/g)) {
		fields.push([m[1], mapType(m[2], m[1], file)]);
	}

	// sign_b64/sign_hash are never signable; the Signable impl's Map.drop may
	// name more (assoc fields like parent_version are not columns and are
	// already absent). dialog_messages_versions has no Signable impl — its rows
	// are archived dialog_messages revisions and keep that relation's rules.
	const dropped = new Set(['sign_b64', 'sign_hash']);
	const drop = source.match(/Map\.drop\(\[([^\]]+)\]\)/);
	if (drop) {
		for (const name of drop[1].split(',')) dropped.add(name.trim().replace(/^:/, ''));
	}

	// Integrity.drop_unless_true([...]) leaves a boolean out of the payload
	// unless it is true: a column added to a table that already holds signed
	// rows, which were signed without it and keep verifying.
	// Every call counts: their names are unioned.
	const whenTrue = [];
	for (const unlessTrue of source.matchAll(/drop_unless_true\(\[([^\]]+)\]\)/g)) {
		for (const name of unlessTrue[1].split(',')) {
			const field = name.trim().replace(/^:/, '');
			if (fields.find(([f]) => f === field)?.[1] !== 'bool') {
				throw new Error(`${file}: drop_unless_true names ${field}, which is not a boolean column`);
			}
			if (!whenTrue.includes(field)) whenTrue.push(field);
		}
	}

	const enums = {};
	for (const m of source.matchAll(/field\(:(\w+),\s*Ecto\.Enum,\s*values:\s*\[([^\]]*)\]/g)) {
		enums[m[1]] = m[2].split(',').map((v) => v.trim().replace(/^:/, ''));
	}

	const signHashType = source.match(/field\(:sign_hash,\s*([\w.]+)/)?.[1] ?? null;

	return { table, fields: fields.filter(([name]) => !dropped.has(name)), whenTrue, enums, signHashType };
};

const resolveSignHashPrefix = (chatRepo, typeModule, file) => {
	const typesDir = path.join(chatRepo, 'lib', 'chat', 'data', 'types');
	const name = typeModule.split('.').pop();
	const typeFile = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase() + '.ex';
	const typeSource = fs.readFileSync(path.join(typesDir, typeFile), 'utf8');
	const constName = typeSource.match(/prefix:\s*[\w.]*Consts\.(\w+)\(\)/)?.[1];
	if (!constName) throw new Error(`${file}: no Consts prefix in ${typeFile}`);
	const consts = fs.readFileSync(path.join(typesDir, 'consts.ex'), 'utf8');
	const prefix = consts.match(new RegExp(`def ${constName}, do: "([^"]+)"`))?.[1];
	if (!prefix) throw new Error(`${file}: Consts.${constName} not found`);
	return prefix;
};

export const generateSchema = (chatRepo) => {
	const dir = path.join(chatRepo, 'lib', 'chat', 'data', 'schemas');
	const relations = SCHEMA_FILES.map((f) => {
		const parsed = parseSchema(fs.readFileSync(path.join(dir, f), 'utf8'), f);
		const signHashPrefix = parsed.signHashType ? resolveSignHashPrefix(chatRepo, parsed.signHashType, f) : null;
		return { ...parsed, signHashPrefix };
	});

	const lines = [];
	lines.push('// GENERATED by scripts/gen-pq-schema.mjs from the backend Ecto schemas —');
	lines.push('// do not edit. Regenerate only after reviewing service-schema compatibility:');
	lines.push('//   node scripts/gen-pq-schema.mjs');
	lines.push('');
	lines.push("export type FieldType = 'text' | 'int' | 'bool' | 'binary' | 'binary[]';");
	lines.push('');
	lines.push('/** Column name → type. sign_b64 and sign_hash are never signable. */');
	lines.push('export type SignableSchema = Record<string, FieldType>;');
	lines.push('');
	lines.push('export const SIGNABLE: Record<string, SignableSchema> = {');
	for (const { table, fields } of relations) {
		lines.push(`\t${table}: {`);
		for (const [name, type] of fields) lines.push(`\t\t${name}: '${type}',`);
		lines.push('\t},');
	}
	lines.push('};');
	lines.push('');
	lines.push('export const ENUM_VALUES: Record<string, Record<string, readonly string[]>> = {');
	for (const { table, enums } of relations) {
		const entries = Object.entries(enums);
		if (!entries.length) continue;
		lines.push(`\t${table}: {`);
		for (const [name, values] of entries) lines.push(`\t\t${name}: [${values.map((v) => `'${v}'`).join(', ')}],`);
		lines.push('\t},');
	}
	lines.push('};');
	lines.push('');
	lines.push('/** Boolean columns signed only when true: false or absent, the payload leaves them out. */');
	lines.push('export const SIGNED_WHEN_TRUE: Record<string, readonly string[]> = {');
	for (const { table, whenTrue } of relations) {
		if (whenTrue.length) lines.push(`\t${table}: [${whenTrue.map((f) => `'${f}'`).join(', ')}],`);
	}
	lines.push('};');
	lines.push('');
	lines.push('export const SIGN_HASH_PREFIX: Record<string, string> = {');
	for (const { table, signHashPrefix } of relations) {
		if (signHashPrefix) lines.push(`\t${table}: '${signHashPrefix}',`);
	}
	lines.push('};');
	return lines.join('\n') + '\n';
};

const main = () => {
	const chatRepo = findChatRepo();
	if (!chatRepo) {
		console.error('backend checkout not found — set CHAT_REPO to a chat repo path');
		process.exit(2);
	}
	const generated = generateSchema(chatRepo);
	if (process.argv.includes('--check')) {
		const current = fs.existsSync(OUTPUT_PATH) ? fs.readFileSync(OUTPUT_PATH, 'utf8') : '';
		if (current !== generated) {
			console.error('src/schema.generated.ts is stale — run node scripts/gen-pq-schema.mjs');
			process.exit(1);
		}
		console.log('schema.generated.ts matches the backend schemas');
		return;
	}
	fs.writeFileSync(OUTPUT_PATH, generated);
	console.log(`wrote ${path.relative(process.cwd(), OUTPUT_PATH)} from ${chatRepo}`);
};

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	main();
}
