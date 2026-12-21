import { afterEach, describe, expect, it } from 'vitest';
import type { InlineImagePart } from '@buckitup/pq-client/content';
import type { IdentityHandle } from '@buckitup/pq-client/identity';
import { exportKeys, importKeys, memorySource, MESSAGE_CONTENT_MAX, type MessagingClient } from '@buckitup/pq-client/messaging';
import { messagingSetup, waitFor } from './helpers/messaging';

const disposers: (() => void)[] = [];
afterEach(() => {
	while (disposers.length) disposers.pop()!();
});
const track = <T extends { dispose(): void }>(s: T) => (disposers.push(() => s.dispose()), s);

async function start(client: MessagingClient, name: string, keys = memorySource()) {
	const started = await client.startIdentity(keys, { name });
	if (started.card.kind !== 'present' && started.card.kind !== 'published') throw new Error(`${name}: ${started.card.kind}`);
	return started.identity;
}

async function ownerWithVenue(client: MessagingClient, venueName: string) {
	const source = memorySource();
	const owner = await start(client, 'Owner', source);
	const session = track(client.openOwner(owner));
	const created = await session.createVenue(venueName);
	if (created.kind !== 'created') throw new Error(`venue: ${JSON.stringify(created)}`);
	return { owner, source, session, venue: created.venue, originHash: created.originHash };
}

const image = (dataB64: string): InlineImagePart => ({
	kind: 'inline_image',
	widthAspect: 4,
	heightAspect: 3,
	thumbHashB64: '',
	name: 'table-4.jpg',
	size: Math.floor((dataB64.length * 3) / 4),
	mimeType: 'image/jpeg',
	createdAt: 1_765_000_000,
	dataB64,
});

/** Flaky network for one kind of request, the rest to the fake server. */
const failing = (server: { fetch: typeof fetch }, down: (url: string, method: string) => boolean): typeof fetch => (input, init) => {
	const url = String(input instanceof Request ? input.url : input);
	return down(url, init?.method ?? 'GET') ? Promise.reject(new TypeError('network down')) : server.fetch(input, init);
};

describe('venue messaging', () => {
	it('guest writes to a venue, the venue sees it in its inbox and replies; the guest sees the reply live', async () => {
		const { server, client } = messagingSetup();
		const owners = client();
		const { session, venue, originHash } = await ownerWithVenue(owners, 'Cafe Uno');
		expect(server.rows('origins')).toHaveLength(1);
		expect(session.getSnapshot().venues).toEqual([{ originHash, name: 'Cafe Uno' }]);
		expect(await session.checkVenue(originHash)).toMatch(/^published/);

		const guests = client();
		const guest = await start(guests, 'Gina');
		const chat = track(guests.openChat(guest, originHash));
		await waitFor(chat, (s) => s.peer.status === 'found' && s.connection === 'live');
		expect(chat.getSnapshot().peer.name).toBe('Cafe Uno');
		expect((await chat.send('Is the terrace open?')).kind).toBe('sent');
		await waitFor(chat, (s) => s.messages.some((m) => m.text === 'Is the terrace open?' && m.mine && !m.local));

		const inbox = track(owners.openVenueInbox(venue));
		const withThread = await waitFor(inbox, (s) => s.threads[0]?.last?.text === 'Is the terrace open?');
		expect(withThread.threads[0]).toMatchObject({ guestHash: guest.userHash, guestName: 'Gina', readable: true, messageCount: 1 });

		const thread = track(owners.openChat(venue, guest.userHash));
		await waitFor(thread, (s) => s.messages.length === 1 && s.messages[0]!.status === 'ok');
		expect((await thread.send('Yes, until 22:00')).kind).toBe('sent');

		const seen = await waitFor(chat, (s) => s.messages.some((m) => !m.mine && m.text === 'Yes, until 22:00'));
		expect(seen.messages.map((m) => [m.mine, m.text])).toEqual([
			[true, 'Is the terrace open?'],
			[false, 'Yes, until 22:00'],
		]);
		await waitFor(inbox, (s) => s.threads[0]?.last?.text === 'Yes, until 22:00' && s.threads[0].messageCount === 2);
		// Two dialog_keys rows: one per direction; the server saw no plaintext.
		expect(server.rows('dialog_keys')).toHaveLength(2);
		expect(JSON.stringify(server.rows('dialog_messages'))).not.toContain('terrace');
	});

	it('carries a photo inline with its caption, and refuses one over the size limit before writing anything', async () => {
		const { server, client } = messagingSetup();
		const owners = client();
		const { venue, originHash } = await ownerWithVenue(owners, 'Cafe Foto');
		const guests = client();
		const guest = await start(guests, 'Pia');
		const chat = track(guests.openChat(guest, originHash));
		await waitFor(chat, (s) => s.peer.status === 'found');

		const tooBig = await chat.send([image('A'.repeat(MESSAGE_CONTENT_MAX))]);
		expect(tooBig).toMatchObject({ kind: 'invalid', step: 'message', reason: 'too_large' });
		expect(chat.getSnapshot().error).toMatch(/too large/);
		expect(server.rows('dialog_keys')).toHaveLength(0);

		const photo = image(btoa('jpeg bytes'));
		expect((await chat.send([{ kind: 'text', text: 'The soup, cold' }, photo])).kind).toBe('sent');
		const thread = track(owners.openChat(venue, guest.userHash));
		const [got] = (await waitFor(thread, (s) => s.messages[0]?.status === 'ok')).messages;
		expect(got!.parts).toEqual([{ kind: 'text', text: 'The soup, cold' }, photo]);
		expect(got!.text).toBe('The soup, cold\n🖼 table-4.jpg');
		expect((await chat.send([{ kind: 'text', text: '  ' }])).kind).toBe('invalid');
	});

	it('sends a note without a session open; the inbox keeps its text alone', async () => {
		const { client } = messagingSetup();
		const owners = client();
		const { venue, originHash } = await ownerWithVenue(owners, 'Cafe Nota');
		const guests = client();
		const guest = await start(guests, 'Nia');
		const photo = image(btoa('jpeg bytes'));
		expect((await guests.send(guest, originHash, [{ kind: 'text', text: 'Service' }, photo])).kind).toBe('sent');

		const inbox = track(owners.openVenueInbox(venue));
		const [thread] = (await waitFor(inbox, (s) => s.threads[0]?.last?.status === 'ok')).threads;
		expect(thread!.last).toMatchObject({ text: 'Service\n🖼 table-4.jpg', parts: [] });
		const chat = track(owners.openChat(venue, guest.userHash));
		const [got] = (await waitFor(chat, (s) => s.messages[0]?.status === 'ok')).messages;
		expect(got!.parts).toEqual([{ kind: 'text', text: 'Service' }, photo]);
	});

	it('a note in several messages reads the dialog key once, and again after a failed send', async () => {
		const { server, client } = messagingSetup();
		let keyReads = 0;
		let ingestDown = false;
		const counting = failing(server, (url, method) => {
			if (url.includes('table=dialog_keys') && method === 'GET') keyReads++;
			return ingestDown && method === 'POST';
		});
		const owners = client();
		const { originHash } = await ownerWithVenue(owners, 'Cafe Tres');
		const guests = client(counting);
		const guest = await start(guests, 'Ines');
		for (const part of [{ kind: 'text' as const, text: 'The soup' }, image(btoa('one')), image(btoa('two'))]) {
			expect((await guests.send(guest, originHash, [part])).kind).toBe('sent');
		}
		expect(keyReads).toBe(1);
		expect(server.rows('dialog_messages')).toHaveLength(3);

		// After a failed send the key is checked again.
		ingestDown = true;
		expect((await guests.send(guest, originHash, 'lost')).kind).toBe('unavailable');
		ingestDown = false;
		expect((await guests.send(guest, originHash, 'again')).kind).toBe('sent');
		expect(keyReads).toBe(2);
	});

	it('a second device with the owner keys finds the venue in the origins slot and reads its inbox', async () => {
		const { client } = messagingSetup();
		const deviceA = client();
		const { owner, originHash } = await ownerWithVenue(deviceA, 'Bar Due');
		const guests = client();
		const guest = await start(guests, 'Gus');
		const chat = track(guests.openChat(guest, originHash));
		await waitFor(chat, (s) => s.peer.status === 'found');
		expect((await chat.send('hello from Gus')).kind).toBe('sent');

		// Device B: only the owner's secret keys travel (device link or backup in a product).
		const exported = JSON.stringify(exportKeys(owner.exportKeys(), owner.userHash));
		const deviceB = client();
		const ownerB: IdentityHandle = await start(deviceB, 'Owner', memorySource(importKeys(exported)));
		expect(ownerB.userHash).toBe(owner.userHash);
		const sessionB = track(deviceB.openOwner(ownerB));
		const ready = await waitFor(sessionB, (s) => s.status === 'ready' && s.venues.length === 1);
		expect(ready.venues[0]).toEqual({ originHash, name: 'Bar Due' });
		const venueB = await sessionB.openVenue(originHash);
		expect(venueB?.userHash).toBe(originHash);
		const inbox = track(deviceB.openVenueInbox(venueB!));
		await waitFor(inbox, (s) => s.threads[0]?.last?.text === 'hello from Gus');
	});

	it('the inbox grows: a new guest appears without reopening it', async () => {
		const { client } = messagingSetup();
		const owners = client();
		const { venue, originHash } = await ownerWithVenue(owners, 'Tre');
		const inbox = track(owners.openVenueInbox(venue));
		await waitFor(inbox, (s) => s.connection === 'live');
		for (const name of ['Ann', 'Ben']) {
			const c = client();
			const g = await start(c, name);
			const chat = track(c.openChat(g, originHash));
			expect((await chat.send(`hi, ${name} here`)).kind).toBe('sent');
		}
		const s = await waitFor(inbox, (st) => st.threads.length === 2 && st.threads.every((t) => t.last?.status === 'ok'));
		expect(s.threads.map((t) => t.guestName).sort()).toEqual(['Ann', 'Ben']);
	});

	it('a guest the gate does not admit gets a typed refusal, and nothing is written', async () => {
		const { server, client } = messagingSetup();
		const { originHash } = await ownerWithVenue(client(), 'Quattro');
		const c = client();
		const guest = await start(c, 'Unvouched');
		server.deny(guest.userHash);
		const chat = track(c.openChat(guest, originHash));
		const result = await chat.send('let me in');
		expect(result).toMatchObject({ kind: 'rejected', step: 'dialog_key', rejection: { kind: 'gate' } });
		expect(chat.getSnapshot().error).toMatch(/vouch/);
		expect(server.rows('dialog_messages')).toHaveLength(0);
	});

	it('writing to a user_hash with no card is refused before any write', async () => {
		const { server, client } = messagingSetup();
		const c = client();
		const guest = await start(c, 'Lost');
		const chat = track(c.openChat(guest, `u_${'ab'.repeat(64)}`));
		await waitFor(chat, (s) => s.peer.status === 'absent');
		expect(await chat.send('anyone?')).toMatchObject({ kind: 'invalid', reason: 'peer_card' });
		expect(server.rows('dialog_keys')).toHaveLength(0);
	});

	it('a peer message stuck on its key is read again once a newer one arrives, after the key reads ran out', { timeout: 30_000 }, async () => {
		const { server, client } = messagingSetup();
		let keysDown = false;
		let failedReads = 0;
		const flaky = failing(server, (url, method) => {
			if (!keysDown || !url.includes('table=dialog_keys') || method !== 'GET') return false;
			failedReads++;
			return true;
		});
		const owners = client();
		const { venue, originHash } = await ownerWithVenue(owners, 'Cafe Tre');
		const guests = client(flaky);
		const guest = await start(guests, 'Gil');
		const chat = track(guests.openChat(guest, originHash));
		await waitFor(chat, (s) => s.peer.status === 'found' && s.connection === 'live');
		expect((await chat.send('hi')).kind).toBe('sent');

		keysDown = true;
		const thread = track(owners.openChat(venue, guest.userHash));
		await waitFor(thread, (s) => s.messages.length === 1);
		expect((await thread.send('one')).kind).toBe('sent');
		await waitFor(chat, (s) => s.messages.some((m) => !m.mine && m.status === 'waiting_key'));
		await new Promise<void>((resolve) => {
			const tick = setInterval(() => failedReads >= 5 && (clearInterval(tick), resolve()), 50);
		});

		keysDown = false;
		expect((await thread.send('two')).kind).toBe('sent');
		const seen = await waitFor(chat, (s) => s.messages.filter((m) => !m.mine && m.status === 'ok').length === 2);
		expect(seen.messages.map((m) => m.text)).toEqual(['hi', 'one', 'two']);
	});

	it('a chat that lost its long-poll for a moment comes back to live without new messages', async () => {
		const { server, client } = messagingSetup();
		let failNext = 0;
		const flaky = failing(server, (url) => {
			if (failNext === 0 || !url.includes('table=dialog_messages')) return false;
			failNext--;
			return true;
		});
		const { originHash } = await ownerWithVenue(client(), 'Cafe Quattro');
		const guests = client(flaky);
		const chat = track(guests.openChat(await start(guests, 'Gia'), originHash));
		await waitFor(chat, (s) => s.connection === 'live');
		failNext = 1;
		await waitFor(chat, (s) => s.connection === 'reconnecting');
		await waitFor(chat, (s) => s.connection === 'live');
	});

	it('a peer card the first read could not get is read again while the peer message waits', { timeout: 20_000 }, async () => {
		const { server, client } = messagingSetup();
		let cardsDown = false;
		const owners = client(failing(server, (url) => cardsDown && url.includes('table=user_cards')));
		const { venue, originHash } = await ownerWithVenue(owners, 'Cafe Cinque');
		const guests = client();
		const guest = await start(guests, 'Gaia');
		const chat = track(guests.openChat(guest, originHash));
		await waitFor(chat, (s) => s.peer.status === 'found');
		expect((await chat.send('hello')).kind).toBe('sent');

		cardsDown = true;
		const thread = track(owners.openChat(venue, guest.userHash));
		await waitFor(thread, (s) => s.peer.status === 'unavailable' && s.messages[0]?.status === 'waiting_key');
		cardsDown = false;
		const seen = await waitFor(thread, (s) => s.messages[0]?.status === 'ok');
		expect(seen.peer).toEqual({ status: 'found', name: 'Gaia' });
	});
});
