// Portable format and read rules for an account's encrypted keyring slot.
import {
	backupAccountCardOf, backupAccountKeysOf, inspectAccountBackup,
	type BackupAccountCard, type BackupAccountKeys, type BackupAccountFault,
} from './accountBackup.js';
import { isPersonaIndex, type PersonaVersion } from './personas.js';

export const KEYRING_SLOT = 'keyring';

/**
 * Lineage of an entry that is one of the keyring owner's own personas: its
 * index under the owner's keys, and whether the switcher hides it. Kept only
 * in the owner's keyring; an account payload (a backup, an export) never
 * carries it. Whether the index derives the entry's user_hash is the reader's
 * check (readKeyring's `personaHash`): it needs the owner's keys.
 */
export interface KeyringPersona {
	index: number;
	/** The derivation: 2 for persona/v2; absent (or 1 as written) for persona/v1. */
	version?: 2;
	hidden?: true;
}

/** The derivation an entry's lineage names: an unversioned one is v1. */
export const personaVersionOf = (persona: KeyringPersona): PersonaVersion => persona.version ?? 1;

export interface KeyringEntry {
	label: string;
	server: string;
	card: BackupAccountCard;
	keys: BackupAccountKeys;
	added_at: number;
	persona?: KeyringPersona;
}

export interface KeyringView {
	userHash: string;
	label: string;
	name: string;
	server: string;
	added_at: number;
	persona?: KeyringPersona;
	noGuardianKeys?: boolean;
	damaged?: string;
}

/**
 * `persona-lineage`: the entry names an index of the owner's personas that
 * does not derive its user_hash. Only a reader holding the owner's keys sees it.
 */
export type KeyringDamage = BackupAccountFault | { kind: 'stored-under-other-account' } | { kind: 'persona-lineage' };
export type KeyringDamageText = (damage: KeyringDamage) => string;

/**
 * The record's map of v1 personas moved from the legacy `personas` slot into
 * the keyring: persona index to user_hash. An index stays in it once recorded,
 * whatever later becomes of its entry, so a move is never made twice.
 */
export const PERSONA_MIGRATION = 'persona_migration';

/**
 * The record's map of detached entries: user_hash to `{ detached_at }`, the
 * Unix seconds of the detach. A detach still writes its entry as null, as
 * every release reads it; the tombstone stays when a later write drops that
 * null, so a device holding an older copy of the keyring does not bring the
 * entry back (keyringRestorePatch). An intentional add clears it (null).
 * Readers that know only `entries` ignore it.
 */
export const KEYRING_DETACHED = 'detached';

export interface KeyringTombstone {
	detached_at: number;
}

/**
 * Each named entry replaces the stored one; all other entries remain. Indexes
 * in `migrated` are added to the record's persona migration map in the same
 * write, and `detached` sets (a tombstone) or clears (null) entries' tombstones.
 */
export const keyringPatch = (
	entries: Record<string, KeyringEntry | null>,
	migrated: Record<number, string> = {},
	detached: Record<string, KeyringTombstone | null> = {},
) => {
	const maps = ['entries', ...(Object.keys(migrated).length ? [PERSONA_MIGRATION] : []), ...(Object.keys(detached).length ? [KEYRING_DETACHED] : [])];
	return {
		$keyed: maps, entries,
		...(Object.keys(migrated).length ? { [PERSONA_MIGRATION]: migrated } : {}),
		...(Object.keys(detached).length ? { [KEYRING_DETACHED]: detached } : {}),
	};
};

/** The record's detached entries: user_hash to the Unix seconds of the detach. */
export function readKeyringDetached(record: unknown): Map<string, number> {
	const map = (record as Record<string, unknown> | null)?.[KEYRING_DETACHED];
	const detached = new Map<string, number>();
	if (!map || typeof map !== 'object' || Array.isArray(map)) return detached;
	for (const [userHash, raw] of Object.entries(map as Record<string, unknown>)) {
		const at = (raw as { detached_at?: unknown } | null)?.detached_at;
		if (userHash && typeof at === 'number' && Number.isFinite(at)) detached.set(userHash, at);
	}
	return detached;
}

/**
 * A patch directive: `{ [map]: { [key]: { [otherMap]: otherKey } } }` writes
 * `map[key]` only where the base the write lands on holds no entry under that
 * key and none under `otherKey` in `otherMap`. It is checked against each base
 * the write is built on, a retried one included, and stripped before storing.
 */
export const INSERT_ONLY = '$insertOnly';

/**
 * In an INSERT_ONLY guard, `{ [OVER_DETACHED]: '<detached_at>' }` lets the
 * entry replace a detach: it is written where the base holds no live entry
 * under its key (none, or a detach's null) and its tombstone in `detached`
 * still reads exactly that `detached_at`. A newer detach, a removed or
 * changed tombstone, or a live entry blocks it; the tombstone itself is left
 * as it is (a live entry wins over it, as with any re-add that keeps it).
 */
export const OVER_DETACHED = '$overDetached';

/**
 * The write of persona entries new to the keyring, moved v1 ones and newly
 * created v2 ones alike: each one only where its base still has no entry for
 * it and has not recorded its index, so a newer entry, or a removal recorded
 * while the writer waited, stays.
 */
export const personaMigrationPatch = (entries: Record<string, KeyringEntry>) => {
	const guards: Record<string, Record<string, string>> = {};
	for (const [userHash, entry] of Object.entries(entries)) {
		if (!entry.persona || !isPersonaIndex(entry.persona.index)) throw new RangeError('a moved persona entry names its index');
		guards[userHash] = { [PERSONA_MIGRATION]: String(entry.persona.index) };
	}
	return { $keyed: ['entries'], [INSERT_ONLY]: { entries: guards }, entries };
};

/**
 * Entries of a keyring copy written back where the record holds nothing of
 * them: each only where the base it lands on has no entry under its
 * user_hash (a detached one's null included), no tombstone for it, and, for a
 * persona, has not recorded its index. The copy's persona migration records
 * and the tombstones in `detached` go with them. The caller checks the
 * entries (readKeyring, with the owner's personaHash) and that the record is
 * proven to hold none of them.
 */
export const keyringRestorePatch = (
	entries: Record<string, KeyringEntry>,
	{ migrated = {}, detached = {}, overDetached = {} }: {
		migrated?: Record<number, string>;
		detached?: Record<string, KeyringTombstone>;
		/** Entries restored over a tombstone, by user_hash: the `detached_at` that tombstone must still read (OVER_DETACHED). */
		overDetached?: Record<string, number>;
	} = {},
) => {
	const guards: Record<string, Record<string, string>> = {};
	for (const [userHash, entry] of Object.entries(entries)) {
		const over = overDetached[userHash];
		guards[userHash] = {
			...(typeof over === 'number' ? { [OVER_DETACHED]: String(over) } : { [KEYRING_DETACHED]: userHash }),
			// persona_migration records the v1 indexes moved into the keyring: it guards v1 entries only
			...(entry.persona && isPersonaIndex(entry.persona.index) && personaVersionOf(entry.persona) === 1
				? { [PERSONA_MIGRATION]: String(entry.persona.index) }
				: {}),
		};
	}
	return { ...keyringPatch(entries, migrated, detached), [INSERT_ONLY]: { entries: guards } };
};

const isObject = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
const entriesMapOf = (record: unknown): Record<string, unknown> => {
	const entries = (record as { entries?: unknown } | null)?.entries;
	return isObject(entries) ? entries : {};
};

/**
 * Whether an INSERT_ONLY `guard` keeps `map[id]` out of `base`, the revision
 * a guarded patch lands on: it is held back where `base` already holds
 * `map[id]` (a detach's null included), or anything the guard names in
 * another map (`{ [otherMap]: key }`). An OVER_DETACHED guard instead needs
 * no live entry under `id` and `detached[id]` reading exactly its
 * `detached_at`. Evaluated against every base a write is built on, a retried
 * write's and a pending patch it is coalesced with included.
 */
export function insertGuardBlocks(base: unknown, map: string, id: string, guard: Record<string, string>): boolean {
	const held = isObject(base) && isObject(base[map]) ? base[map][id] : undefined;
	if (OVER_DETACHED in guard) {
		const tombstone = isObject(base) && isObject(base[KEYRING_DETACHED]) ? base[KEYRING_DETACHED][id] : undefined;
		const same = isObject(tombstone) && String(tombstone.detached_at) === guard[OVER_DETACHED];
		if (!same || (held !== undefined && held !== null)) return true;
	} else if (held !== undefined) {
		return true;
	}
	return Object.entries(guard).some(([other, key]) => other !== OVER_DETACHED && isObject(base) && isObject(base[other]) && base[other][key] != null);
}

/** What a keyring write-back restores, and the patch that writes it: null when nothing is to be written. */
export interface KeyringCopyRestore {
	restore: Record<string, KeyringEntry>;
	detached: Record<string, KeyringTombstone>;
	migrated: Record<number, string>;
	patch: Record<string, unknown> | null;
}

/**
 * The write-back of a device's keyring copy to the record the server holds
 * (`record`, read and verified; null when the server holds none). `copy` is
 * the copy's record; `copyEntries` its entries checked under the owner's keys
 * (readKeyring with personaHash). An entry is restored only where the record
 * holds nothing of it — no entry (a detach's null included), no tombstone —
 * and, for a v1 persona, no recorded move of its index. The copy's tombstones
 * of accounts the record holds nothing of go back with their `detached_at`,
 * and its recorded v1 moves of indexes the record has not recorded. The patch
 * checks each again on every base it lands on: entries as keyringRestorePatch
 * does, a tombstone only where the base holds neither it nor an entry, a
 * migration record only where the base has none for its index.
 */
export function planKeyringCopyRestore(record: unknown, copy: unknown, copyEntries: Map<string, KeyringEntry>): KeyringCopyRestore {
	const present = entriesMapOf(record);
	const detached = readKeyringDetached(record);
	const migrated = readPersonaMigration(record);
	const restore: Record<string, KeyringEntry> = {};
	for (const [userHash, entry] of copyEntries) {
		if (present[userHash] !== undefined || detached.has(userHash)) continue;
		// persona_migration records v1 indexes: a v2 persona at a recorded index is not the moved one
		if (entry.persona && personaVersionOf(entry.persona) === 1 && migrated.has(entry.persona.index)) continue;
		restore[userHash] = entry;
	}
	const copyDetached = Object.fromEntries([...readKeyringDetached(copy)]
		.filter(([userHash]) => present[userHash] === undefined && !detached.has(userHash))
		.map(([userHash, at]) => [userHash, { detached_at: at }]));
	const copyMigrated: Record<number, string> = Object.fromEntries([...readPersonaMigration(copy)].filter(([index]) => !migrated.has(index)));
	if (!Object.keys(restore).length && !Object.keys(copyDetached).length && !Object.keys(copyMigrated).length) {
		return { restore, detached: copyDetached, migrated: copyMigrated, patch: null };
	}
	const patch = keyringRestorePatch(restore, { migrated: copyMigrated, detached: copyDetached });
	const tombstoneGuards = Object.fromEntries(Object.keys(copyDetached).map((userHash) => [userHash, { entries: userHash }]));
	const migrationGuards = Object.fromEntries(Object.keys(copyMigrated).map((index) => [index, {}]));
	return {
		restore, detached: copyDetached, migrated: copyMigrated,
		patch: { ...patch, [INSERT_ONLY]: { ...patch[INSERT_ONLY], [KEYRING_DETACHED]: tombstoneGuards, [PERSONA_MIGRATION]: migrationGuards } },
	};
}

export type KeyringSnapshotSkip = { userHash: string; reason: 'invalid' | 'detached' | 'recorded'; detail?: string };

/** What a backup file's keyring snapshot restores, keeps and skips, and the patch that writes it: null when nothing is to be written. */
export interface KeyringSnapshotRestore {
	/** The snapshot's entries to write, as the snapshot holds them. */
	restore: Record<string, unknown>;
	/** By user_hash, the `detached_at` of the tombstone each of `restore` is written over (OVER_DETACHED). */
	overDetached: Record<string, number>;
	/** The entries the record holds already, left as they are. */
	kept: string[];
	skipped: KeyringSnapshotSkip[];
	patch: Record<string, unknown> | null;
}

/**
 * The merge of a backup file's keyring snapshot (`{ entries, taken_at }`)
 * into the record the server holds (`record`, read and verified; null when
 * none). `checked`: the snapshot's entries read under the owner's keys
 * (readKeyring with personaHash), whose damaged views are skipped as
 * invalid, as is the owner itself. An entry the record holds is kept. A
 * detach whose tombstone reads earlier than `taken_at` was followed by an
 * add the snapshot saw: the entry is written over it (OVER_DETACHED); one at
 * `taken_at` or later, or a detach with no tombstone, stays. A v1 persona
 * whose index the record has recorded as moved is skipped. The rest is
 * written where nothing stands. Unlike a copy's write-back, no tombstone or
 * migration record goes with it: the snapshot holds none.
 */
export function planKeyringSnapshotRestore(
	record: unknown,
	snapshot: { entries: Record<string, unknown>; taken_at: number },
	checked: { entries: Map<string, KeyringEntry>; views: KeyringView[] },
	owner: string,
): KeyringSnapshotRestore {
	const present = entriesMapOf(record);
	const detached = readKeyringDetached(record);
	const migrated = readPersonaMigration(record);
	const restore: Record<string, unknown> = {};
	const overDetached: Record<string, number> = {};
	const kept: string[] = [];
	const skipped: KeyringSnapshotSkip[] = [];
	for (const view of checked.views) {
		if (!checked.entries.has(view.userHash)) skipped.push({ userHash: view.userHash, reason: 'invalid', ...(view.damaged ? { detail: view.damaged } : {}) });
	}
	for (const [userHash, entry] of checked.entries) {
		if (userHash === owner) {
			skipped.push({ userHash, reason: 'invalid', detail: 'It is this account itself.' });
			continue;
		}
		const held = present[userHash];
		if (held !== undefined && held !== null) {
			kept.push(userHash);
			continue;
		}
		const tombstone = detached.get(userHash);
		if (held === null || tombstone !== undefined) {
			if (tombstone === undefined || tombstone >= snapshot.taken_at) {
				skipped.push({ userHash, reason: 'detached' });
				continue;
			}
			overDetached[userHash] = tombstone;
		} else if (entry.persona && personaVersionOf(entry.persona) === 1 && migrated.has(entry.persona.index)) {
			skipped.push({ userHash, reason: 'recorded' });
			continue;
		}
		restore[userHash] = snapshot.entries[userHash];
	}
	const patch = Object.keys(restore).length ? keyringRestorePatch(restore as Record<string, KeyringEntry>, { overDetached }) : null;
	return { restore, overDetached, kept, skipped, patch };
}

/** The persona entry metadata, or undefined when it is absent or not well formed. */
const personaOf = (value: unknown): KeyringPersona | undefined => {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
	const { index, hidden, version } = value as { index?: unknown; hidden?: unknown; version?: unknown };
	if (!isPersonaIndex(index) || (hidden !== undefined && typeof hidden !== 'boolean')) return undefined;
	if (version !== undefined && version !== 1 && version !== 2) return undefined;
	return { index, ...(version === 2 ? { version: 2 as const } : {}), ...(hidden ? { hidden: true as const } : {}) };
};

/** The persona indexes the record says were moved into the keyring, with their user_hash. */
export function readPersonaMigration(record: unknown): Map<number, string> {
	const map = (record as Record<string, unknown> | null)?.[PERSONA_MIGRATION];
	const migrated = new Map<number, string>();
	if (!map || typeof map !== 'object' || Array.isArray(map)) return migrated;
	for (const [key, userHash] of Object.entries(map as Record<string, unknown>)) {
		const index = Number(key);
		if (String(index) === key && isPersonaIndex(index) && typeof userHash === 'string' && userHash) migrated.set(index, userHash);
	}
	return migrated;
}

/**
 * Whether the keyring `record` shows the end of v1 persona `index`'s move:
 * it records the index as moved to `v1UserHash` (the v1 user_hash the
 * record's owner derives for it), and holds no entry for it — none, a null
 * one, or a tombstone. A legacy `personas` slot's listing of that index then
 * lists nothing: the persona was removed or detached after its move. An
 * entry still there, though it does not check out, or a record naming
 * another user_hash, ends nothing. The index stays recorded, so it stays
 * taken.
 */
export function movedPersonaEnded(record: unknown, index: number, v1UserHash: string): boolean {
	if (readPersonaMigration(record).get(index) !== v1UserHash) return false;
	const entries = (record as { entries?: unknown }).entries;
	const held = entries && typeof entries === 'object' && !Array.isArray(entries) ? (entries as Record<string, unknown>)[v1UserHash] : undefined;
	return held === undefined || held === null || readKeyringDetached(record).has(v1UserHash);
}

export interface KeyringReadOptions {
	/**
	 * The user_hash of the keyring owner's persona `index` under derivation
	 * `version`. Given, an entry whose lineage does not derive its user_hash
	 * is damaged.
	 */
	personaHash?: (index: number, version: PersonaVersion) => string;
}

/** Validate every raw entry before admitting its keys. Null means detached. */
export function readKeyring(
	record: unknown,
	describeDamage: KeyringDamageText,
	{ personaHash }: KeyringReadOptions = {},
): { entries: Map<string, KeyringEntry>; views: KeyringView[] } {
	const map = (record as { entries?: unknown } | null)?.entries;
	const entries = new Map<string, KeyringEntry>();
	const views: KeyringView[] = [];
	if (!map || typeof map !== 'object' || Array.isArray(map)) return { entries, views };
	for (const [userHash, raw] of Object.entries(map as Record<string, unknown>)) {
		if (raw === null) continue;
		const e = (raw && typeof raw === 'object' ? raw : {}) as Partial<KeyringEntry>;
		const card = backupAccountCardOf(e.card ?? {});
		const persona = personaOf(e.persona);
		const view: KeyringView = {
			userHash,
			label: typeof e.label === 'string' ? e.label : '',
			name: card.name,
			server: typeof e.server === 'string' ? e.server : '',
			added_at: typeof e.added_at === 'number' ? e.added_at : 0,
			...(persona ? { persona } : {}),
		};
		const verdict = card.user_hash === userHash
			? inspectAccountBackup({ identity: e.card ?? {}, keys: e.keys ?? {} })
			: null;
		// A v2 persona's keys derive from its seed, so its entry carries it. v1
		// personas and accounts made before the seed have none.
		const seedless = persona?.version === 2 && (e.keys as { account_seed?: unknown } | undefined)?.account_seed === undefined;
		const damage: KeyringDamage | null = verdict === null
			? { kind: 'stored-under-other-account' }
			: !verdict.ok ? verdict.fault
				: persona && personaHash && personaHash(persona.index, personaVersionOf(persona)) !== userHash ? { kind: 'persona-lineage' }
					: seedless ? { kind: 'missing', field: 'account_seed' } : null;
		if (damage) {
			views.push({ ...view, damaged: describeDamage(damage) });
			continue;
		}
		entries.set(userHash, {
			label: view.label, server: view.server, card,
			keys: backupAccountKeysOf(e.keys ?? {}), added_at: view.added_at,
			...(persona ? { persona } : {}),
		});
		views.push(verdict?.ok && verdict.noGuardianKeys ? { ...view, noGuardianKeys: true } : view);
	}
	return { entries, views };
}
