// The identities reachable from the master (task-subaccounts-client.md § The
// person's set): its personas and keyring, and for every account in that
// keyring, its own personas and keyring, and so on, each identity once.
//
// Reachability follows the keyring's direction. An account added to A is
// reachable from A; A is reachable from it only through a keyring path of its
// own. Nothing here infers a link backwards.
//
// The reads and the key handling are passed in, so the walk is the same
// whoever reads; the keys of every account met on the way stay inside the
// walk and are wiped when it ends, but those of the account it is asked to
// find (`target`), which go to the caller.
import type { PersonaEntry, PersonaVersion } from './personas.js';
import { movedPersonaEnded, personaVersionOf, readPersonaMigration, type KeyringDamageText, type KeyringEntry, type KeyringView } from './keyring.js';

/**
 * One persona of an account: from its keyring `entry`, or from the legacy
 * `personas` slot. `legacy` is the slot's listing when the name, hidden state
 * and creation time come from it; `entry` is its keyring entry whenever the
 * keyring holds one, its keys among them.
 */
export interface AccountPersona {
	index: number;
	version: PersonaVersion;
	userHash: string;
	name: string;
	created_at: number;
	hidden: boolean;
	entry: KeyringEntry | null;
	legacy: PersonaEntry | null;
}

export interface AccountPersonaList {
	/** Every persona identity, by user_hash: keyring entries in record order, then those only the legacy slot lists. */
	personas: Map<string, AccountPersona>;
	/**
	 * One user_hash per index, where two identities share one (a v1 and a v2
	 * persona): the one the legacy slot lists, else the keyring's last entry
	 * at that index. In the order the indexes were first met.
	 */
	byIndex: Map<number, string>;
	/** The indexes the keyring takes: its persona entries' and its recorded v1 moves', whatever they list. */
	reserved: Set<number>;
}

/**
 * An account's personas from its legacy `personas` slot and its keyring.
 * `entries`: the keyring's usable entries, their lineage already checked
 * under the account's keys. `record`: the keyring record as read and proven;
 * with it, a recorded v1 move whose entry is gone since ends that persona
 * (movedPersonaEnded), and its legacy listing is left out. Without it (null
 * or undefined) the legacy slot is listed as it lists them.
 *
 * A v1 persona in both: listed from the keyring once its move is recorded
 * (persona_migration names its user_hash at its index). A move written but
 * not recorded yet is listed from `unrecordedMove`: 'legacy' (the slot's
 * name, hidden state and creation time, the entry kept beside it) or
 * 'keyring' (the entry's).
 */
export function listAccountPersonas({
	legacy, entries, record, v1Hash, unrecordedMove,
}: {
	legacy: Map<number, PersonaEntry> | null;
	entries: Map<string, KeyringEntry>;
	record?: unknown;
	/** The user_hash of the account's v1 persona `index`. */
	v1Hash: (index: number) => string;
	unrecordedMove: 'legacy' | 'keyring';
}): AccountPersonaList {
	const personas = new Map<string, AccountPersona>();
	const byIndex = new Map<number, string>();
	const migrated = readPersonaMigration(record ?? null);
	const reserved = new Set(migrated.keys());
	for (const [userHash, entry] of entries) {
		if (!entry.persona) continue;
		const { index } = entry.persona;
		reserved.add(index);
		personas.set(userHash, {
			index, version: personaVersionOf(entry.persona), userHash, name: entry.label || entry.card.name, created_at: entry.added_at,
			hidden: !!entry.persona.hidden, entry, legacy: null,
		});
		byIndex.set(index, userHash);
	}
	for (const [index, listed] of legacy ?? new Map<number, PersonaEntry>()) {
		const userHash = v1Hash(index);
		const kept = personas.get(userHash);
		if (kept && (unrecordedMove === 'keyring' || migrated.get(index) === userHash)) {
			byIndex.set(index, userHash);
			continue;
		}
		if (record !== undefined && record !== null && movedPersonaEnded(record, index, userHash)) continue;
		personas.set(userHash, {
			index, version: 1, userHash, name: listed.name, created_at: listed.created_at, hidden: !!listed.hidden,
			entry: kept?.entry ?? null, legacy: listed,
		});
		byIndex.set(index, userHash);
	}
	return { personas, byIndex, reserved };
}

/** An account the walk reads as: its keys, which the walk wipes when it is done with them. */
export interface AccountSource {
	userHash: string;
	name: string;
	signSkey: Uint8Array;
	cryptSkey: Uint8Array;
	/** The account's public signing key, to verify its rows by. */
	signPkey: string;
}

/**
 * What one account's slots hold: null for a slot it has none of. `record`:
 * the keyring record as read, whose move records and tombstones say which
 * legacy personas ended (movedPersonaEnded); without it, the legacy slot's
 * personas are listed as it lists them.
 */
export type AccountSlots =
	| {
		kind: 'read';
		personas: Map<number, PersonaEntry> | null;
		keyring: { entries: Map<string, KeyringEntry>; views: KeyringView[]; record?: unknown } | null;
	}
	| { kind: 'unavailable'; reason: string };

/** An identity of the set as the switcher may hold it: never a key. `owner` is the account it was reached through. */
export type SetNode =
	| { kind: 'master'; userHash: string; name: string; depth: 0; unavailable?: string }
	| {
		kind: 'persona'; userHash: string; name: string; owner: string; index: number; version?: 2; hidden?: boolean; created_at: number; depth: number;
		unavailable?: string;
	}
	| {
		kind: 'account'; userHash: string; label: string; name: string; server: string; owner: string; added_at: number; depth: number;
		noGuardianKeys?: boolean; damaged?: string; unavailable?: string;
	};

/** Where the walk found the identity it was asked for, with what opens it. */
export type Found =
	| { kind: 'persona'; owner: AccountSource; index: number; name: string }
	| { kind: 'account'; entry: KeyringEntry };

export interface SetWalk {
	nodes: SetNode[];
	/** False when a branch could not be read: what lies past it is unknown. */
	complete: boolean;
	found: Found | null;
}

export interface WalkDeps {
	read: (account: AccountSource) => Promise<AccountSlots>;
	/** The user_hash of `account`'s persona `index` under `version` (v1 when not given). */
	personaHash: (account: AccountSource, index: number, version?: PersonaVersion) => string;
	/** The account a usable keyring entry opens: fresh key copies the walk owns. */
	open: (entry: KeyringEntry) => AccountSource;
	/** What a damaged node says when the walk finds the damage itself; the damage's kind when not given. */
	describeDamage?: KeyringDamageText;
}

/** No person's set is this big; a walk that reaches it stops, and says it is incomplete. */
export const MAX_SET_SIZE = 500;

export const wipeSource = (source: AccountSource): void => {
	source.signSkey.fill(0);
	source.cryptSkey.fill(0);
};

/**
 * Walks the set from `master`, breadth first: each identity is listed once,
 * where the shortest healthy path meets it; a keyring entry naming an
 * identity already met (a cycle, or a second path) adds nothing. A damaged
 * entry lists its account but settles nothing: a healthy entry for the same
 * account met later takes its node over, opens the account and walks on
 * from it. A branch that cannot be read is listed as unavailable, and the
 * rest is walked. `master`'s keys are the caller's and are not wiped.
 *
 * A persona moved into a keyring is opened with the keys stored there and
 * walked on from like an added account. An entry claiming a persona index
 * that does not derive its user_hash under its owner's keys is damaged.
 */
export async function walkSet(master: AccountSource, deps: WalkDeps, { target = null as string | null } = {}): Promise<SetWalk> {
	const nodes: SetNode[] = [{ kind: 'master', userHash: master.userHash, name: master.name, depth: 0 }];
	// Identities whose node is final: the master, personas, accounts opened.
	const seen = new Set<string>([master.userHash]);
	// Accounts listed only through damaged entries so far: their node, to be taken over by a healthy one.
	const damagedOnly = new Map<string, SetNode>();
	const opened: AccountSource[] = [];
	let found: Found | null = null;
	let complete = true;
	let queue: { source: AccountSource; node: SetNode }[] = [{ source: master, node: nodes[0] }];
	try {
		for (let depth = 1; queue.length; depth++) {
			const next: typeof queue = [];
			for (const { source, node } of queue) {
				const slots = await deps.read(source);
				if (slots.kind === 'unavailable') {
					(node as { unavailable?: string }).unavailable = slots.reason;
					complete = false;
					continue;
				}
				// The account's personas: those its keyring holds (moved there, with
				// their keys) and those only its legacy `personas` slot lists. A keyring
				// entry counts as a persona only when its index derives its user_hash
				// under this account's keys; it then stands for the persona, and the
				// legacy listing of it adds nothing. One whose index does not is damaged.
				const lineageDamage = deps.describeDamage?.({ kind: 'persona-lineage' }) ?? 'persona-lineage';
				const views = (slots.keyring?.views ?? []).map((view): KeyringView => {
					const persona = slots.keyring!.entries.get(view.userHash)?.persona;
					return persona && deps.personaHash(source, persona.index, personaVersionOf(persona)) !== view.userHash ? { ...view, damaged: lineageDamage } : view;
				});
				const usable = (view: KeyringView) => (view.damaged ? undefined : slots.keyring!.entries.get(view.userHash));
				const usableEntries = new Map<string, KeyringEntry>();
				for (const view of views) {
					const entry = usable(view);
					if (entry) usableEntries.set(view.userHash, entry);
				}
				// a move this account's own keyring records, whose entry is gone since: the persona ended
				const { personas } = listAccountPersonas({
					legacy: slots.personas, entries: usableEntries, record: slots.keyring?.record,
					v1Hash: (index) => deps.personaHash(source, index), unrecordedMove: 'keyring',
				});
				for (const item of [...personas.values()].sort((a, b) => a.index - b.index)) {
					const { index, userHash } = item;
					if (seen.has(userHash)) continue;
					const personaNode: SetNode = {
						kind: 'persona', userHash, name: item.name, owner: source.userHash, index, created_at: item.created_at, depth,
						...(item.version === 2 ? { version: 2 as const } : {}),
						...(item.hidden ? { hidden: true } : {}),
					};
					// a persona is a healthy path too: it takes the place of a damaged entry naming it
					const placeholder = damagedOnly.get(userHash);
					if (placeholder) {
						damagedOnly.delete(userHash);
						nodes[nodes.indexOf(placeholder)] = personaNode;
					} else {
						if (seen.size + damagedOnly.size >= MAX_SET_SIZE) return { nodes, complete: false, found };
						nodes.push(personaNode);
					}
					seen.add(userHash);
					// a persona in the keyring opens with the keys stored there, and its own keyring is walked
					if (userHash === target) found = item.entry ? { kind: 'account', entry: item.entry } : { kind: 'persona', owner: source, index, name: item.name };
					if (item.entry) {
						const persona = deps.open(item.entry);
						opened.push(persona);
						next.push({ source: persona, node: personaNode });
					}
				}
				for (const view of views) {
					if (seen.has(view.userHash)) continue;
					const entry = usable(view);
					const accountNode: SetNode = {
						kind: 'account', userHash: view.userHash, label: view.label, name: view.name, server: view.server,
						owner: source.userHash, added_at: view.added_at, depth,
						...(view.noGuardianKeys ? { noGuardianKeys: true } : {}),
						...(view.damaged ? { damaged: view.damaged } : {}),
					};
					// A damaged entry is listed, never opened, and nothing is reached through it;
					// it holds the account's place only until a healthy entry for it turns up.
					if (!entry) {
						if (damagedOnly.has(view.userHash)) continue;
						if (seen.size + damagedOnly.size >= MAX_SET_SIZE) return { nodes, complete: false, found };
						damagedOnly.set(view.userHash, accountNode);
						nodes.push(accountNode);
						continue;
					}
					const placeholder = damagedOnly.get(view.userHash);
					if (placeholder) {
						damagedOnly.delete(view.userHash);
						nodes[nodes.indexOf(placeholder)] = accountNode;
					} else {
						if (seen.size + damagedOnly.size >= MAX_SET_SIZE) return { nodes, complete: false, found };
						nodes.push(accountNode);
					}
					seen.add(view.userHash);
					if (view.userHash === target) found = { kind: 'account', entry };
					const account = deps.open(entry);
					opened.push(account);
					next.push({ source: account, node: accountNode });
				}
			}
			queue = next;
		}
		return { nodes, complete, found };
	} finally {
		// Every key the walk opened goes, but the persona owner's the caller asked for.
		const keep = found?.kind === 'persona' ? found.owner : null;
		for (const account of opened) if (account !== keep) wipeSource(account);
	}
}
