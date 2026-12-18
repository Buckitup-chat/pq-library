// The SDK walk of the person's set: breadth first from the
// master, along the keyring's own direction, each identity once, with every
// key it opened wiped at the end. Accounts and their slots are scripted here.
import { describe, it, expect } from 'vitest';
import { walkSet, type AccountSource, type AccountSlots } from '@buckitup/pq-client/identitySet';
import type { KeyringEntry, KeyringView } from '@buckitup/pq-client/keyring';

type Script = Record<string, { personas?: string[]; keyring?: string[]; damaged?: string[]; unavailable?: boolean }>;

/** A world of accounts whose slots are `script`; keys are one byte per account, to see them wiped. */
const world = (script: Script) => {
	const reads: string[] = [];
	const sources: AccountSource[] = [];
	const source = (userHash: string): AccountSource => {
		const s = { userHash, name: userHash.toUpperCase(), signSkey: new Uint8Array([1, 2]), cryptSkey: new Uint8Array([3, 4]), signPkey: `pk-${userHash}` };
		sources.push(s);
		return s;
	};
	const entryOf = (userHash: string): KeyringEntry => ({
		label: userHash, server: 'https://here.example', added_at: 1,
		card: { user_hash: userHash, name: userHash.toUpperCase() } as KeyringEntry['card'],
		keys: { sign_skey: '', crypt_skey: '', evm_skey: '', contact_skey: '' },
	});
	const read = async (account: AccountSource): Promise<AccountSlots> => {
		reads.push(account.userHash);
		const s = script[account.userHash] ?? {};
		if (s.unavailable) return { kind: 'unavailable', reason: `${account.userHash} could not be read` };
		const views: KeyringView[] = [
			...(s.keyring ?? []).map((h) => ({ userHash: h, label: h, name: h.toUpperCase(), server: 'https://here.example', added_at: 1 })),
			...(s.damaged ?? []).map((h) => ({ userHash: h, label: h, name: h, server: '', added_at: 1, damaged: 'broken' })),
		];
		return {
			kind: 'read',
			personas: s.personas ? new Map(s.personas.map((name, i) => [i, { name, created_at: i }])) : null,
			keyring: { entries: new Map((s.keyring ?? []).map((h) => [h, entryOf(h)])), views },
		};
	};
	return {
		reads,
		sources,
		master: () => source('a'),
		deps: { read, personaHash: (account: AccountSource, i: number) => `${account.userHash}.p${i}`, open: (entry: KeyringEntry) => source(entry.card.user_hash) },
	};
};

const hashes = (nodes: { userHash: string }[]) => nodes.map((n) => n.userHash);

describe('the walk of the person\'s set', () => {
	it('lists the master, its personas and keyring, and each added account\'s own, breadth first', async () => {
		const w = world({ a: { personas: ['Work'], keyring: ['b'] }, b: { personas: ['Home'], keyring: ['c'] }, c: {} });
		const walk = await walkSet(w.master(), w.deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'a.p0', 'b', 'b.p0', 'c']);
		expect(walk.nodes.find((n) => n.userHash === 'b.p0')).toMatchObject({ kind: 'persona', owner: 'b', depth: 2, name: 'Home' });
		expect(walk.nodes.find((n) => n.userHash === 'c')).toMatchObject({ kind: 'account', owner: 'b', depth: 2 });
		expect(walk.complete).toBe(true);
	});

	it('lists an account reached by two paths once, where the shorter path meets it', async () => {
		const w = world({ a: { keyring: ['b', 'c'] }, b: { keyring: ['c'] }, c: { personas: ['P'] } });
		const walk = await walkSet(w.master(), w.deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'b', 'c', 'c.p0']);
		expect(walk.nodes.find((n) => n.userHash === 'c')).toMatchObject({ owner: 'a', depth: 1 });
		// c is read once
		expect(w.reads.filter((h) => h === 'c')).toHaveLength(1);
	});

	it('ends a cycle at the identity already met, the master included', async () => {
		const w = world({ a: { keyring: ['b'] }, b: { keyring: ['c'] }, c: { keyring: ['a', 'b'] } });
		const walk = await walkSet(w.master(), w.deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'b', 'c']);
		expect(w.reads).toEqual(['a', 'b', 'c']);
	});

	it('follows the keyring\'s direction only: an account with no path to the master does not list it', async () => {
		// a holds b; b holds nothing. From b, a is unreachable.
		const w = world({ a: { keyring: ['b'] }, b: { personas: ['Home'] } });
		const fromB = await walkSet({ ...w.master(), userHash: 'b', name: 'B' }, w.deps);
		expect(hashes(fromB.nodes)).toEqual(['b', 'b.p0']);
	});

	it('marks a branch that cannot be read, walks the rest, and says the set is incomplete', async () => {
		const w = world({ a: { keyring: ['b', 'c'] }, b: { unavailable: true }, c: { personas: ['P'] } });
		const walk = await walkSet(w.master(), w.deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'b', 'c', 'c.p0']);
		expect(walk.nodes.find((n) => n.userHash === 'b')).toMatchObject({ unavailable: 'b could not be read' });
		expect(walk.complete).toBe(false);
	});

	it('lists a damaged entry and reaches nothing through it', async () => {
		const w = world({ a: { damaged: ['x'] }, x: { personas: ['Never'] } });
		const walk = await walkSet(w.master(), w.deps);
		expect(walk.nodes.find((n) => n.userHash === 'x')).toMatchObject({ kind: 'account', damaged: 'broken' });
		expect(w.reads).toEqual(['a']);
	});

	it('opens an account through a healthy entry when an earlier one for it is damaged, and lists it once', async () => {
		// a holds a damaged entry for c and a good one for b; b holds a good one for c; c has a persona
		const w = world({ a: { damaged: ['c'], keyring: ['b'] }, b: { keyring: ['c'] }, c: { personas: ['P'] } });
		const walk = await walkSet(w.master(), w.deps, { target: 'c' });
		expect(walk.nodes.filter((n) => n.userHash === 'c')).toEqual([expect.objectContaining({ kind: 'account', owner: 'b', depth: 2 })]);
		expect(walk.nodes.find((n) => n.userHash === 'c')).not.toHaveProperty('damaged');
		expect(walk.nodes.find((n) => n.userHash === 'c.p0')).toMatchObject({ kind: 'persona', owner: 'c', depth: 3 });
		// selectable: the walk hands over what opens it
		expect(walk.found).toMatchObject({ kind: 'account', entry: { card: { user_hash: 'c' } } });
		expect(w.reads.filter((h) => h === 'c')).toHaveLength(1);
	});

	it('lists a persona once in place of a damaged entry naming it', async () => {
		// a holds a damaged entry for b's persona; b, a good entry of a, derives it
		const w = world({ a: { damaged: ['b.p0'], keyring: ['b'] }, b: { personas: ['Work'] } });
		const walk = await walkSet(w.master(), w.deps, { target: 'b.p0' });
		expect(walk.nodes.filter((n) => n.userHash === 'b.p0')).toEqual([expect.objectContaining({ kind: 'persona', owner: 'b' })]);
		expect(walk.found).toMatchObject({ kind: 'persona', index: 0 });
	});

	it('keeps an account damaged when no healthy entry for it is reached', async () => {
		const w = world({ a: { damaged: ['c'], keyring: ['b'] }, b: {} });
		const walk = await walkSet(w.master(), w.deps, { target: 'c' });
		expect(walk.nodes.filter((n) => n.userHash === 'c')).toEqual([expect.objectContaining({ damaged: 'broken', owner: 'a' })]);
		expect(walk.found).toBeNull();
	});

	it('wipes every key it opened, and none of the master\'s', async () => {
		const w = world({ a: { keyring: ['b'] }, b: { keyring: ['c'] }, c: {} });
		const master = w.master();
		await walkSet(master, w.deps);
		const opened = w.sources.filter((s) => s !== master);
		expect(opened.map((s) => s.userHash)).toEqual(['b', 'c']);
		for (const s of opened) expect([...s.signSkey, ...s.cryptSkey].every((b) => b === 0)).toBe(true);
		expect([...master.signSkey]).toEqual([1, 2]);
	});

	it('hands over what opens the identity asked for: a persona\'s owner unwiped, an account\'s entry', async () => {
		const w = world({ a: { keyring: ['b'] }, b: { personas: ['Home'], keyring: ['c'] }, c: {} });
		const persona = await walkSet(w.master(), w.deps, { target: 'b.p0' });
		expect(persona.found).toMatchObject({ kind: 'persona', index: 0, name: 'Home', owner: { userHash: 'b' } });
		const owner = (persona.found as { owner: AccountSource }).owner;
		expect([...owner.signSkey]).toEqual([1, 2]);
		const account = await walkSet(w.master(), w.deps, { target: 'c' });
		expect(account.found).toMatchObject({ kind: 'account', entry: { card: { user_hash: 'c' } } });
	});
});

describe('personas moved into the keyring', () => {
	// a's keyring holds its persona 0 (moved, hidden), its persona 1 (moved), a
	// forged "persona 2" whose index does not derive its hash, and account b; its
	// legacy slot still lists personas 0, 1 and 3.
	const moved = (userHash: string, persona: KeyringEntry['persona'], label = userHash): KeyringEntry => ({
		label, server: 'https://here.example', added_at: 7,
		card: { user_hash: userHash, name: userHash.toUpperCase() } as KeyringEntry['card'],
		keys: { sign_skey: '', crypt_skey: '', evm_skey: '', contact_skey: '' },
		...(persona ? { persona } : {}),
	});
	const setup = () => {
		const opened: string[] = [];
		const entries = new Map<string, KeyringEntry>([
			['a.p0', moved('a.p0', { index: 0, hidden: true }, 'Work')],
			['a.p1', moved('a.p1', { index: 1 }, 'Home')],
			['forged', moved('forged', { index: 2 })],
			['b', moved('b', undefined)],
		]);
		const views: KeyringView[] = [...entries.values()].map((e) => ({
			userHash: e.card.user_hash, label: e.label, name: e.card.name, server: e.server, added_at: e.added_at, ...(e.persona ? { persona: e.persona } : {}),
		}));
		const deps = {
			read: async (account: AccountSource): Promise<AccountSlots> => account.userHash === 'a'
				? { kind: 'read', personas: new Map([[0, { name: 'Old work', created_at: 1 }], [1, { name: 'Old home', created_at: 1 }], [3, { name: 'Later', created_at: 1 }]]), keyring: { entries, views } }
				: { kind: 'read', personas: null, keyring: null },
			personaHash: (account: AccountSource, i: number) => `${account.userHash}.p${i}`,
			open: (entry: KeyringEntry) => {
				opened.push(entry.card.user_hash);
				return { userHash: entry.card.user_hash, name: entry.card.name, signSkey: new Uint8Array([9]), cryptSkey: new Uint8Array([9]), signPkey: '' };
			},
		};
		const master = { userHash: 'a', name: 'A', signSkey: new Uint8Array([1]), cryptSkey: new Uint8Array([2]), signPkey: '' };
		return { deps, master, opened };
	};

	it('lists each persona once, from the keyring where it was moved, and the rest from the legacy slot', async () => {
		const { deps, master, opened } = setup();
		const walk = await walkSet(master, deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'a.p0', 'a.p1', 'a.p3', 'forged', 'b']);
		expect(walk.nodes[1]).toEqual({ kind: 'persona', userHash: 'a.p0', name: 'Work', owner: 'a', index: 0, created_at: 7, depth: 1, hidden: true });
		expect(walk.nodes[2]).toMatchObject({ kind: 'persona', name: 'Home', index: 1 });
		expect(walk.nodes[3]).toMatchObject({ kind: 'persona', name: 'Later', index: 3 });
		// an index that does not derive the entry's hash makes no persona, and the entry is damaged
		expect(walk.nodes[4]).toMatchObject({ kind: 'account', userHash: 'forged', damaged: expect.any(String) });
		// a moved persona is walked into with its stored keys, as the healthy added accounts are
		expect(opened).toEqual(['a.p0', 'a.p1', 'b']);
	});

	it('opens a moved persona with its keyring keys, and a legacy one from its owner', async () => {
		const { deps, master } = setup();
		expect((await walkSet(master, deps, { target: 'a.p1' })).found).toMatchObject({ kind: 'account', entry: { card: { user_hash: 'a.p1' }, persona: { index: 1 } } });
		expect((await walkSet(master, deps, { target: 'a.p3' })).found).toMatchObject({ kind: 'persona', index: 3, owner: { userHash: 'a' } });
	});
});

describe('a moved v1 persona whose keyring entry is gone while the legacy slot still lists it', () => {
	// Each account's legacy slot lists personas 0 and 1; `record` is its keyring
	// record as read (move records, entries, tombstones); `keyring` its accounts.
	type Account = { record?: Record<string, unknown>; keyring?: string[] };
	const setup = (accounts: Record<string, Account>) => {
		const entryOf = (userHash: string): KeyringEntry => ({
			label: userHash, server: 'https://here.example', added_at: 1,
			card: { user_hash: userHash, name: userHash.toUpperCase() } as KeyringEntry['card'],
			keys: { sign_skey: '', crypt_skey: '', evm_skey: '', contact_skey: '' },
		});
		const deps = {
			read: async (account: AccountSource): Promise<AccountSlots> => {
				const a = accounts[account.userHash] ?? {};
				const held = a.keyring ?? [];
				return {
					kind: 'read',
					personas: new Map([[0, { name: 'Work', created_at: 1 }], [1, { name: 'Home', created_at: 1 }]]),
					keyring: {
						entries: new Map(held.map((h) => [h, entryOf(h)])),
						views: held.map((h) => ({ userHash: h, label: h, name: h.toUpperCase(), server: 'https://here.example', added_at: 1 })),
						...(a.record ? { record: a.record } : {}),
					},
				};
			},
			personaHash: (account: AccountSource, i: number) => `${account.userHash}.p${i}`,
			open: (entry: KeyringEntry) => ({ userHash: entry.card.user_hash, name: entry.card.name, signSkey: new Uint8Array([9]), cryptSkey: new Uint8Array([9]), signPkey: '' }),
		};
		const master = { userHash: 'a', name: 'A', signSkey: new Uint8Array([1]), cryptSkey: new Uint8Array([2]), signPkey: '' };
		return { deps, master };
	};

	it.each([
		['its entry absent', false, { persona_migration: { 0: 'a.p0' } }],
		['its entry null', false, { persona_migration: { 0: 'a.p0' }, entries: { 'a.p0': null } }],
		['a tombstone of it', false, { persona_migration: { 0: 'a.p0' }, detached: { 'a.p0': { detached_at: 5 } } }],
		['the index recorded for another user_hash', true, { persona_migration: { 0: 'other' } }],
		['an entry of it still there, though it did not check out', true, { persona_migration: { 0: 'a.p0' }, entries: { 'a.p0': { label: 'x' } } }],
		['no record of the move', true, {}],
	])('a record with %s: listed is %s, and the persona is found only when listed', async (_, listed, record) => {
		const { deps, master } = setup({ a: { record } });
		const walk = await walkSet(master, deps, { target: 'a.p0' });
		expect(hashes(walk.nodes).includes('a.p0')).toBe(listed);
		expect(hashes(walk.nodes)).toContain('a.p1');
		expect(walk.found === null).toBe(!listed);
	});

	it('reads the move records of the persona\'s own owner, never another account\'s', async () => {
		// b, an added account of a: b's record ends b's persona 0; a's record names b's persona too, which is no move of a's
		const { deps, master } = setup({ a: { keyring: ['b'], record: { persona_migration: { 1: 'b.p1' } } }, b: { record: { persona_migration: { 0: 'b.p0' } } } });
		const walk = await walkSet(master, deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'a.p0', 'a.p1', 'b', 'b.p1']);
	});

	it('lists the legacy personas as before when the keyring comes without its record', async () => {
		const { deps, master } = setup({});
		expect(hashes((await walkSet(master, deps)).nodes)).toEqual(['a', 'a.p0', 'a.p1']);
	});
});

// A world where each account's keyring is scripted entry by entry: `persona`
// gives an entry the lineage it claims under the keyring's owner.
type Held = { userHash: string; persona?: { index: number; version?: 2; hidden?: true } };
const lineageWorld = (keyrings: Record<string, Held[]>) => {
	const reads: AccountSource[] = [];
	const opened: AccountSource[] = [];
	const entryOf = ({ userHash, persona }: Held): KeyringEntry => ({
		label: userHash, server: 'https://here.example', added_at: 3,
		card: { user_hash: userHash, name: userHash.toUpperCase() } as KeyringEntry['card'],
		keys: { sign_skey: `sk-${userHash}`, crypt_skey: `ck-${userHash}`, evm_skey: '', contact_skey: '' },
		...(persona ? { persona } : {}),
	});
	const deps = {
		read: async (account: AccountSource): Promise<AccountSlots> => {
			reads.push(account);
			const held = keyrings[account.userHash] ?? [];
			const entries = new Map(held.map((h) => [h.userHash, entryOf(h)]));
			const views: KeyringView[] = held.map((h) => ({ userHash: h.userHash, label: h.userHash, name: h.userHash.toUpperCase(), server: 'https://here.example', added_at: 3, ...(h.persona ? { persona: h.persona } : {}) }));
			return { kind: 'read', personas: null, keyring: { entries, views } };
		},
		personaHash: (account: AccountSource, i: number, version: 1 | 2 = 1) => `${account.userHash}.${version === 2 ? 'q' : 'p'}${i}`,
		open: (entry: KeyringEntry): AccountSource => {
			const source = { userHash: entry.card.user_hash, name: entry.card.name, signSkey: new Uint8Array([7, 7]), cryptSkey: new Uint8Array([8, 8]), signPkey: entry.keys.sign_skey };
			opened.push(source);
			return source;
		},
		describeDamage: (damage: { kind: string }) => damage.kind,
	};
	const master = { userHash: 'a', name: 'A', signSkey: new Uint8Array([1]), cryptSkey: new Uint8Array([2]), signPkey: '' };
	return { deps, master, reads, opened };
};

describe('the keyring of a migrated persona', () => {
	// a moved its persona 0 into its keyring; that persona holds account n and a
	// backlink to a; n holds a backlink to the persona.
	const keyrings = {
		a: [{ userHash: 'a.p0', persona: { index: 0 } }],
		'a.p0': [{ userHash: 'n' }, { userHash: 'a' }],
		n: [{ userHash: 'a.p0' }],
	};

	it('is walked with the persona\'s stored keys, listing the persona once and ending at the backlinks', async () => {
		const w = lineageWorld(keyrings);
		const walk = await walkSet(w.master, w.deps);
		expect(hashes(walk.nodes)).toEqual(['a', 'a.p0', 'n']);
		expect(walk.nodes.filter((n) => n.userHash === 'a.p0')).toEqual([expect.objectContaining({ kind: 'persona', owner: 'a', index: 0, depth: 1 })]);
		expect(walk.nodes.find((n) => n.userHash === 'n')).toMatchObject({ kind: 'account', owner: 'a.p0', depth: 2 });
		// the persona was read as the account its keyring entry opens, and each identity once
		expect(w.reads.map((r) => r.userHash)).toEqual(['a', 'a.p0', 'n']);
		expect(w.reads[1].signPkey).toBe('sk-a.p0');
		expect(walk.complete).toBe(true);
		// every key the walk opened is wiped
		expect(w.opened.map((s) => s.userHash)).toEqual(['a.p0', 'n']);
		for (const s of w.opened) expect([...s.signSkey, ...s.cryptSkey].every((b) => b === 0)).toBe(true);
	});

	it('makes an account it holds selectable', async () => {
		const w = lineageWorld(keyrings);
		const walk = await walkSet(w.master, w.deps, { target: 'n' });
		expect(walk.found).toMatchObject({ kind: 'account', entry: { card: { user_hash: 'n' }, keys: { sign_skey: 'sk-n' } } });
	});
});

describe('an entry whose lineage index does not derive its user_hash', () => {
	// a holds x, claiming to be a's persona 5 (which derives a.p5, not x), and b, an ordinary import
	const keyrings = {
		a: [{ userHash: 'x', persona: { index: 5 } }, { userHash: 'b' }],
		x: [{ userHash: 'y' }],
		b: [{ userHash: 'c' }],
	};

	it('is listed as damaged; nothing opens it, and nothing is reached through it', async () => {
		const w = lineageWorld(keyrings);
		const walk = await walkSet(w.master, w.deps, { target: 'x' });
		expect(walk.nodes.find((n) => n.userHash === 'x')).toMatchObject({ kind: 'account', damaged: 'persona-lineage' });
		expect(walk.found).toBeNull();
		expect(w.opened.map((s) => s.userHash)).not.toContain('x');
		expect(w.reads.map((r) => r.userHash)).not.toContain('x');
		expect(hashes(walk.nodes)).not.toContain('y');
	});

	it('leaves an ordinary import with no lineage reachable and selectable', async () => {
		const w = lineageWorld(keyrings);
		const walk = await walkSet(w.master, w.deps, { target: 'b' });
		expect(hashes(walk.nodes)).toEqual(['a', 'x', 'b', 'c']);
		expect(walk.nodes.find((n) => n.userHash === 'b')).not.toHaveProperty('damaged');
		expect(walk.found).toMatchObject({ kind: 'account', entry: { card: { user_hash: 'b' } } });
	});
});

describe('a v2 persona in the keyring', () => {
	// a holds its v1 persona 0 and its v2 persona 1; 'a.q1' is the v2 hash of index 1
	const keyrings = {
		a: [{ userHash: 'a.p0', persona: { index: 0 } }, { userHash: 'a.q1', persona: { index: 1, version: 2 as const } }, { userHash: 'a.p2', persona: { index: 2, version: 2 as const } }],
		'a.q1': [{ userHash: 'n' }],
	};

	it('is listed as a persona with its version, walked with its keys and selectable; a v1 hash claimed as v2 is damaged', async () => {
		const w = lineageWorld(keyrings);
		const walk = await walkSet(w.master, w.deps, { target: 'a.q1' });
		expect(walk.nodes.find((n) => n.userHash === 'a.p0')).toMatchObject({ kind: 'persona', index: 0 });
		expect(walk.nodes.find((n) => n.userHash === 'a.p0')).not.toHaveProperty('version');
		expect(walk.nodes.find((n) => n.userHash === 'a.q1')).toMatchObject({ kind: 'persona', index: 1, version: 2 });
		expect(walk.nodes.find((n) => n.userHash === 'n')).toMatchObject({ kind: 'account', owner: 'a.q1' });
		expect(walk.nodes.find((n) => n.userHash === 'a.p2')).toMatchObject({ kind: 'account', damaged: 'persona-lineage' });
		expect(walk.found).toMatchObject({ kind: 'account', entry: { card: { user_hash: 'a.q1' }, persona: { index: 1, version: 2 } } });
	});
});
