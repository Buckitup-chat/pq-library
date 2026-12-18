import { concatBytes } from '@noble/hashes/utils';
import {
	ACCOUNT_SEED_BYTES, accountSeedUserHash, seededAccount, wipeSeededAccount, type SeededAccount,
} from './accountSeed.js';
import { deriveAccount, identityFamily, wipeAccount, type DerivedAccount, type ParentKeys } from './derivedIdentity.js';
import { hkdfExpand, hkdfExtract } from './hkdf.js';
import { wireBool } from './schema.js';
import type { UserCardRow } from './types.js';

export const PERSONA_SALT = 'buckitup/persona/v1';

export const MAX_PERSONA_INDEX = 0xffff_ffff;

/**
 * Persona derivations: v1 (salt `buckitup/persona/v1`) and v2 (a seed of its
 * own, salt `buckitup/persona/v2`). Both share one index space under a parent:
 * an index taken by either version is taken for both.
 */
export type PersonaVersion = 1 | 2;
export const PERSONA_VERSIONS: readonly PersonaVersion[] = [1, 2];
export const isPersonaVersion = (v: unknown): v is PersonaVersion => v === 1 || v === 2;

export interface Persona extends DerivedAccount {
	index: number;
}

export interface AccountPersonas {
	persona(index: number): Persona;
	userHash(index: number): string;
	wipe(): void;
}

export const isPersonaIndex = (v: unknown): v is number =>
	typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= MAX_PERSONA_INDEX;

export const personaPrefix = (index: number): Uint8Array => {
	if (!isPersonaIndex(index)) throw new RangeError(`persona index: an integer from 0 to ${MAX_PERSONA_INDEX}`);
	const prefix = new Uint8Array(4);
	new DataView(prefix.buffer).setUint32(0, index, false);
	return prefix;
};

export const accountPersonas = (account: ParentKeys): AccountPersonas => {
	const family = identityFamily(account, PERSONA_SALT);
	return {
		persona: (index) => ({ ...family.account(personaPrefix(index)), index }),
		userHash: (index) => family.userHash(personaPrefix(index)),
		wipe: () => family.wipe(),
	};
};

export const derivePersona = (account: ParentKeys, index: number): Persona => ({
	...deriveAccount(account, PERSONA_SALT, personaPrefix(index)),
	index,
});

export const wipePersona = (persona: Persona): void => wipeAccount(persona);

// ---- Personas v2 (pq_account_seed.proposed.md § Subaccounts) --------------
//
// A v2 persona has a seed of its own, and its keys are the account keys of
// that seed. The seed reveals the persona and what derives from it, never
// the parent or a sibling. v1 stays until every v1 persona has a keyring entry.

export const PERSONA_V2_SALT = 'buckitup/persona/v2';
const PERSONA_SEED_LABEL = new TextEncoder().encode('seed');

export interface PersonaV2 extends SeededAccount {
	index: number;
}

export interface AccountPersonasV2 {
	/** The persona's seed alone, a fresh copy the caller wipes. */
	seed(index: number): Uint8Array;
	persona(index: number): PersonaV2;
	userHash(index: number): string;
	wipe(): void;
}

/** persona_seed(P, i) = HKDF-SHA3-256(IKM = sign_skey || crypt_skey, salt `buckitup/persona/v2`, info = I2OSP(i, 4) || "seed", L = 32). */
export const accountPersonasV2 = (account: ParentKeys): AccountPersonasV2 => {
	const ikm = concatBytes(account.signSkey, account.cryptSkey);
	const prk = hkdfExtract(ikm, PERSONA_V2_SALT);
	ikm.fill(0);
	let wiped = false;
	const seed = (index: number): Uint8Array => {
		const prefix = personaPrefix(index);
		if (wiped) throw new Error('personas: wiped');
		return hkdfExpand(prk, concatBytes(prefix, PERSONA_SEED_LABEL), ACCOUNT_SEED_BYTES);
	};
	const withSeed = <T>(index: number, use: (s: Uint8Array) => T): T => {
		const s = seed(index);
		try {
			return use(s);
		} finally {
			s.fill(0);
		}
	};
	return {
		seed,
		persona: (index) => withSeed(index, (s) => ({ ...seededAccount(s), index })),
		userHash: (index) => withSeed(index, accountSeedUserHash),
		wipe() {
			wiped = true;
			prk.fill(0);
		},
	};
};

export const personaSeedV2 = (account: ParentKeys, index: number): Uint8Array => {
	const personas = accountPersonasV2(account);
	try {
		return personas.seed(index);
	} finally {
		personas.wipe();
	}
};

export const derivePersonaV2 = (account: ParentKeys, index: number): PersonaV2 => {
	const personas = accountPersonasV2(account);
	try {
		return personas.persona(index);
	} finally {
		personas.wipe();
	}
};

export const wipePersonaV2 = (persona: PersonaV2): void => wipeSeededAccount(persona);

/** Encrypted `personas` slot, edited by index with `$keyed`. */
export const PERSONAS_SLOT = 'personas';
export interface PersonaEntry {
	name: string;
	created_at: number;
	hidden?: boolean;
}
export type PersonaEntries = Record<string, PersonaEntry>;
export const personasPatch = (entries: PersonaEntries) => ({ $keyed: [PERSONAS_SLOT], personas: entries });

/** Ignore malformed slot entries without allocating an identity for them. */
export const personaEntriesOf = (record: unknown): Map<number, PersonaEntry> => {
	const map = (record as { personas?: unknown } | null)?.personas;
	const entries = new Map<number, PersonaEntry>();
	if (!map || typeof map !== 'object' || Array.isArray(map)) return entries;
	for (const [key, entry] of Object.entries(map as Record<string, unknown>)) {
		const index = Number(key);
		if (String(index) !== key || !isPersonaIndex(index)) continue;
		const e = entry as Partial<PersonaEntry> | null;
		if (!e || typeof e.name !== 'string' || typeof e.created_at !== 'number') continue;
		entries.set(index, { name: e.name, created_at: e.created_at, ...(e.hidden === true ? { hidden: true } : {}) });
	}
	return entries;
};

/** The result of a caller-owned card read. Only a proven absence frees an index. */
export type PersonaCardRead =
	| { kind: 'found'; row: UserCardRow; verified: boolean }
	| { kind: 'absent' }
	| { kind: 'unavailable'; error: unknown };

export class PersonaReadUnavailableError extends Error {
	constructor(what: string, cause?: unknown) {
		super(`Creating a persona needs the server: ${what} cannot be read now. Nothing was created.`, { cause });
		this.name = 'PersonaReadUnavailableError';
	}
}

/**
 * The lowest index not in `listed` whose cards are all proven absent.
 * `userHashOf` gives an index's user_hash, or one per version when the index
 * space is shared: the index is free only when no version of it has a card.
 */
export async function lowestFreePersonaIndex(
	listed: ReadonlySet<number>,
	userHashOf: (index: number) => string | readonly string[],
	readCard: (userHash: string) => Promise<PersonaCardRead>,
	from = 0,
): Promise<number> {
	next: for (let index = from; ; index++) {
		if (!isPersonaIndex(index)) throw new RangeError('no persona index is left');
		if (listed.has(index)) continue;
		const hashes = userHashOf(index);
		for (const userHash of typeof hashes === 'string' ? [hashes] : hashes) {
			const card = await readCard(userHash);
			if (card.kind === 'unavailable') throw new PersonaReadUnavailableError(`the card of persona ${index}`, card.error);
			if (card.kind === 'found') continue next;
		}
		return index;
	}
}

export const RECOVERY_STOP_AFTER = 5;
export interface PersonaRecoveryScan {
	found: Map<number, string>;
	complete: boolean;
}

/** Recover personas from verified cards, stopping after five confirmed absences. */
export async function scanPersonaCards(
	userHashOf: (index: number) => string,
	readCard: (userHash: string) => Promise<PersonaCardRead>,
): Promise<PersonaRecoveryScan> {
	const scan = await scanPersonaCardsByVersion((index) => userHashOf(index), readCard, [1]);
	return { found: new Map(scan.found.map(({ index, name }) => [index, name])), complete: scan.complete };
}

export interface PersonaVersionScan {
	/** One per verified card, by index and then in the order of `versions`. */
	found: Array<{ index: number; name: string; version: PersonaVersion }>;
	complete: boolean;
}

/**
 * Recover personas of `versions` from verified cards in the shared index
 * space. An index counts as absent only when no version of it has a card;
 * the scan stops after five such indexes in a row. Two versions of one index
 * are two personas, each with its own user_hash: an older client creating v1
 * personas can take an index a v2 persona holds. Both are found.
 */
export async function scanPersonaCardsByVersion(
	userHashOf: (index: number, version: PersonaVersion) => string,
	readCard: (userHash: string) => Promise<PersonaCardRead>,
	versions: readonly PersonaVersion[] = PERSONA_VERSIONS,
): Promise<PersonaVersionScan> {
	const found: PersonaVersionScan['found'] = [];
	let absentInARow = 0;
	for (let index = 0; absentInARow < RECOVERY_STOP_AFTER; index++) {
		if (!isPersonaIndex(index)) break;
		let any = false;
		for (const version of versions) {
			const card = await readCard(userHashOf(index, version));
			if (card.kind === 'unavailable') return { found, complete: false };
			if (card.kind === 'absent') continue;
			any = true;
			if (card.verified && !wireBool(card.row.deleted_flag)) {
				found.push({ index, name: typeof card.row.name === 'string' ? card.row.name : '', version });
			}
		}
		absentInARow = any ? 0 : absentInARow + 1;
	}
	return { found, complete: true };
}
