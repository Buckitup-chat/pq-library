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
