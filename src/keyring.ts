// Portable format and read rules for an account's encrypted keyring slot.
import {
	backupAccountCardOf, backupAccountKeysOf, inspectAccountBackup,
	type BackupAccountCard, type BackupAccountKeys, type BackupAccountFault,
} from './accountBackup.js';

export const KEYRING_SLOT = 'keyring';

export interface KeyringEntry {
	label: string;
	server: string;
	card: BackupAccountCard;
	keys: BackupAccountKeys;
	added_at: number;
}

export interface KeyringView {
	userHash: string;
	label: string;
	name: string;
	server: string;
	added_at: number;
	noGuardianKeys?: boolean;
	damaged?: string;
}

export type KeyringDamage = BackupAccountFault | { kind: 'stored-under-other-account' };
export type KeyringDamageText = (damage: KeyringDamage) => string;

/** Each named entry replaces the stored one; all other entries remain. */
export const keyringPatch = (entries: Record<string, KeyringEntry | null>) => ({ $keyed: ['entries'], entries });

/** Validate every raw entry before admitting its keys. Null means detached. */
export function readKeyring(record: unknown, describeDamage: KeyringDamageText): { entries: Map<string, KeyringEntry>; views: KeyringView[] } {
	const map = (record as { entries?: unknown } | null)?.entries;
	const entries = new Map<string, KeyringEntry>();
	const views: KeyringView[] = [];
	if (!map || typeof map !== 'object' || Array.isArray(map)) return { entries, views };
	for (const [userHash, raw] of Object.entries(map as Record<string, unknown>)) {
		if (raw === null) continue;
		const e = (raw && typeof raw === 'object' ? raw : {}) as Partial<KeyringEntry>;
		const card = backupAccountCardOf(e.card ?? {});
		const view: KeyringView = {
			userHash,
			label: typeof e.label === 'string' ? e.label : '',
			name: card.name,
			server: typeof e.server === 'string' ? e.server : '',
			added_at: typeof e.added_at === 'number' ? e.added_at : 0,
		};
		const verdict = card.user_hash === userHash
			? inspectAccountBackup({ identity: e.card ?? {}, keys: e.keys ?? {} })
			: null;
		const damage: KeyringDamage | null = verdict === null
			? { kind: 'stored-under-other-account' }
			: verdict.ok ? null : verdict.fault;
		if (damage) {
			views.push({ ...view, damaged: describeDamage(damage) });
			continue;
		}
		entries.set(userHash, {
			label: view.label, server: view.server, card,
			keys: backupAccountKeysOf(e.keys ?? {}), added_at: view.added_at,
		});
		views.push(verdict?.ok && verdict.noGuardianKeys ? { ...view, noGuardianKeys: true } : view);
	}
	return { entries, views };
}
