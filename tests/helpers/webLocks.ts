import { vi } from 'vitest';

type LockOptions = { ifAvailable?: boolean; signal?: AbortSignal };
type Task<T> = (lock: { name: string } | null) => Promise<T>;

/**
 * navigator.locks as a browser grants them: one holder of a name at a time,
 * in request order; `ifAvailable` gets null while the name is held; a request
 * whose `signal` aborts before it is granted rejects with the signal's reason.
 * `hold(name)` takes a lock as another tab would, until `release()`.
 */
export const stubWebLocks = () => {
	const requests: Array<{ name: string; options: LockOptions }> = [];
	const tails = new Map<string, Promise<unknown>>();
	const held = new Set<string>();
	function request<T>(name: string, optionsOrTask: LockOptions | Task<T>, maybeTask?: Task<T>): Promise<T> {
		const [options, task] = typeof optionsOrTask === 'function' ? [{}, optionsOrTask] : [optionsOrTask, maybeTask!];
		requests.push({ name, options });
		if (options.ifAvailable && (held.has(name) || tails.has(name))) return Promise.resolve().then(() => task(null));
		if (options.signal?.aborted) return Promise.reject(options.signal.reason);
		const previous = tails.get(name) ?? Promise.resolve();
		const granted = new Promise<void>((resolve, reject) => {
			void previous.then(() => resolve());
			options.signal?.addEventListener('abort', () => reject(options.signal!.reason));
		});
		const run = granted.then(async () => {
			held.add(name);
			try {
				return await task({ name });
			} finally {
				held.delete(name);
			}
		});
		const tail = previous.then(() => run.catch(() => {}));
		tails.set(name, tail);
		void tail.then(() => {
			if (tails.get(name) === tail) tails.delete(name);
		});
		return run;
	}
	vi.stubGlobal('navigator', { ...globalThis.navigator, locks: { request } });
	const hold = (name: string) => {
		let release!: () => void;
		const released = new Promise<void>((resolve) => (release = resolve));
		const taken = new Promise<void>((resolve) => void request(name, {}, async () => {
			resolve();
			await released;
		}));
		return { taken, release };
	};
	return { requests, names: () => requests.map((r) => r.name), hold };
};
