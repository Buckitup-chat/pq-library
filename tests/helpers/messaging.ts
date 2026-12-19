import { createMessagingClient, type MessagingClient, type ReadableStore } from '@buckitup/pq-client/messaging';
import { createFakePqServer, type FakePqServer } from './fakePqServer';

export const SERVER_URL = 'https://fake.example/electric/v1';

/** localStorage stand-in; `m` shows what was stored. */
export const mapStorage = () => {
	const m = new Map<string, string>();
	return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), m };
};

/** One fake server; each client() is another device or person on it. */
export function messagingSetup(): { server: FakePqServer; client: (fetch?: typeof globalThis.fetch) => MessagingClient } {
	const server = createFakePqServer({ liveWaitMs: 100 });
	const client = (fetch: typeof globalThis.fetch = server.fetch) => createMessagingClient({ serverUrl: SERVER_URL, fetch, retryDelayMs: () => 20 });
	return { server, client };
}

/** Resolves with the first snapshot that satisfies `ok`. */
export function waitFor<T>(store: ReadableStore<T>, ok: (s: T) => boolean, timeoutMs = 10_000): Promise<T> {
	return new Promise((resolve, reject) => {
		const check = () => {
			const s = store.getSnapshot();
			if (ok(s)) {
				cleanup();
				resolve(s);
			}
		};
		const timer = setTimeout(() => {
			cleanup();
			reject(new Error(`waitFor timed out; last state: ${JSON.stringify(store.getSnapshot(), null, 1).slice(0, 1500)}`));
		}, timeoutMs);
		const unsubscribe = store.subscribe(check);
		const cleanup = () => {
			clearTimeout(timer);
			unsubscribe();
		};
		check();
	});
}
