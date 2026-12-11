import { deriveAccount, identityFamily, wipeAccount, type DerivedAccount, type ParentKeys } from './derivedIdentity.js';
import { wireBool } from './schema.js';
import type { UserCardRow } from './types.js';

export const PERSONA_SALT = 'buckitup/persona/v1';

export const MAX_PERSONA_INDEX = 0xffff_ffff;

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

export async function lowestFreePersonaIndex(
	listed: ReadonlySet<number>,
	userHashOf: (index: number) => string,
	readCard: (userHash: string) => Promise<PersonaCardRead>,
	from = 0,
): Promise<number> {
	for (let index = from; ; index++) {
		if (!isPersonaIndex(index)) throw new RangeError('no persona index is left');
		if (listed.has(index)) continue;
		const card = await readCard(userHashOf(index));
		if (card.kind === 'unavailable') throw new PersonaReadUnavailableError(`the card of persona ${index}`, card.error);
		if (card.kind === 'absent') return index;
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
	const found = new Map<number, string>();
	let absentInARow = 0;
	for (let index = 0; absentInARow < RECOVERY_STOP_AFTER; index++) {
		if (!isPersonaIndex(index)) break;
		const card = await readCard(userHashOf(index));
		if (card.kind === 'unavailable') return { found, complete: false };
		if (card.kind === 'absent') {
			absentInARow++;
			continue;
		}
		absentInARow = 0;
		if (card.verified && !wireBool(card.row.deleted_flag)) found.set(index, typeof card.row.name === 'string' ? card.row.name : '');
	}
	return { found, complete: true };
}
