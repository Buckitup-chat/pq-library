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
import type { PersonaEntry } from './personas.js';
import type { KeyringEntry, KeyringView } from './keyring.js';

/** An account the walk reads as: its keys, which the walk wipes when it is done with them. */
export interface AccountSource {
	userHash: string;
	name: string;
	signSkey: Uint8Array;
	cryptSkey: Uint8Array;
	/** The account's public signing key, to verify its rows by. */
	signPkey: string;
}

/** What one account's slots hold: null for a slot it has none of. */
export type AccountSlots =
	| { kind: 'read'; personas: Map<number, PersonaEntry> | null; keyring: { entries: Map<string, KeyringEntry>; views: KeyringView[] } | null }
	| { kind: 'unavailable'; reason: string };

/** An identity of the set as the switcher may hold it: never a key. `owner` is the account it was reached through. */
export type SetNode =
	| { kind: 'master'; userHash: string; name: string; depth: 0; unavailable?: string }
	| { kind: 'persona'; userHash: string; name: string; owner: string; index: number; hidden?: boolean; created_at: number; depth: number }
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
	personaHash: (account: AccountSource, index: number) => string;
	/** The account a usable keyring entry opens: fresh key copies the walk owns. */
	open: (entry: KeyringEntry) => AccountSource;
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
				for (const [index, entry] of [...(slots.personas ?? new Map<number, PersonaEntry>())].sort(([a], [b]) => a - b)) {
					const userHash = deps.personaHash(source, index);
					if (seen.has(userHash)) continue;
					const personaNode: SetNode = {
						kind: 'persona', userHash, name: entry.name, owner: source.userHash, index, created_at: entry.created_at, depth,
						...(entry.hidden ? { hidden: true } : {}),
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
					if (userHash === target) found = { kind: 'persona', owner: source, index, name: entry.name };
				}
				for (const view of slots.keyring?.views ?? []) {
					if (seen.has(view.userHash)) continue;
					const entry = slots.keyring!.entries.get(view.userHash);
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
