/**
 * A minimal observable value: what React's useSyncExternalStore (and any
 * other UI) needs. The snapshot is replaced, never mutated, so identity
 * comparison tells a change.
 */
export interface ReadableStore<T> {
	getSnapshot(): T;
	subscribe(listener: () => void): () => void;
}

export interface WritableStore<T> extends ReadableStore<T> {
	update(change: (current: T) => T): void;
}

export function createStore<T>(initial: T): WritableStore<T> {
	let value = initial;
	const listeners = new Set<() => void>();
	const set = (next: T) => {
		if (Object.is(next, value)) return;
		value = next;
		for (const listener of [...listeners]) listener();
	};
	return {
		getSnapshot: () => value,
		subscribe(listener) {
			listeners.add(listener);
			return () => listeners.delete(listener);
		},
		update: (change) => set(change(value)),
	};
}
