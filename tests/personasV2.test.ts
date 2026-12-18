// Personas v2 (pq_account_seed.proposed.md § Subaccounts, at dff1506e).
//
// Pinned values were computed outside the SDK (Python hashlib/hmac for HKDF
// and the secp256k1 reduction, noble's primitives for the public keys). The
// parent is the account of seed 00 01 … 1f, pinned in accountSeed.test.ts.
import { describe, expect, it } from 'vitest';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { accountFromSeed, accountSeedFromPhrase, accountSeedToPhrase, seededAccount } from '@buckitup/pq-client/accountSeed';
import { accountNotes } from '@buckitup/pq-client/notes';
import {
	MAX_PERSONA_INDEX, PERSONA_SALT, PERSONA_V2_SALT, accountPersonas, accountPersonasV2, derivePersona, derivePersonaV2,
	personaSeedV2, wipePersonaV2, type PersonaV2,
} from '@buckitup/pq-client/personas';

const PARENT_SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const PARENT_HASH = 'u_777fb9bc7a51c620d6041e897cd4a90f728ddffc911db564a061cf37f89410bdd505d9756b0355efe54bf499c19745bc68ef531831a905c4eac8c2f938b9fd0d';
const parent = accountFromSeed(PARENT_SEED);

interface Vector {
	seed: string; signSeed: string; contactSkey: string; evmSkey: string; metaSeed: string;
	userHash: string; cryptPkeySha3: string; contactPkey: string;
}

const PERSONAS: Record<number, Vector> = {
	0: {
		seed: 'dc83cd3a07134135c5e0d1f036573b2f487f8c0cbebb04d72e68796527b2e1d9',
		signSeed: '63671335b6429fc9a22949c488d56fa14e13f42161a5ed30ff0d065c9b176e59',
		contactSkey: '294c65d7f172f91c9f211cd5178b0b0c2caa04cc939866226f7b77c487735880',
		evmSkey: '6b88e8f357d1797b5cdb425d663ab4e51385fdfdac680c0ce5499077638b2bc3',
		metaSeed: 'f8a9596097df639654601354f22f17866aa2eddf202bd108e8265aeaaa0b3675',
		userHash: 'u_b210ae36c0cfcd4288017ba1800376c83f1eaeafbbb1cb6ea0fd47bf0cd8d7a579a77444210e7430dd6377317ddb826f7eeb7fe839e13b7458da7f92f07ea528',
		cryptPkeySha3: '5d0c890cdcf792efca8945bc470f90ef728775418230fdb9bb5cb6b4275fbc28',
		contactPkey: '02803ca04c90c6b222cefb4023dff14f76c27402ca302accad854af21d63dc80de',
	},
	1: {
		seed: 'a7914302426dbc1d71fec8acdf348d4a758df14467e57cc13fe6efc635afb583',
		signSeed: '8bf5e8e0d0cbf52801e11a4e801763774e48e0787d8d71427cb9796c43ac97fe',
		contactSkey: '78428cbede16163e6e7118c404eb2488d5b39daee82eeeeaa196d90d8dd9872f',
		evmSkey: '254cf702776b146e8973587d9ac2bb965ef753704f8a20899630d11ce61cddab',
		metaSeed: '5612b24ddf139430f3bdb18695c4dfd1eb5e6b2385ab18c7f5009361893789c8',
		userHash: 'u_367c0dc9c28abfd9ece0524be14af50f3b89f24d25f15a92edd914dc3886dcba7144255154751e8845ad769c413ddf699558d5f2eedf39d64ed662251158aac1',
		cryptPkeySha3: 'a4d949f71a03e0098afb920882ff0a44158c75d51d8c2ea30883b984b19e9af2',
		contactPkey: '03ea774ad5d312671b1c539323d5d1761a22d0e1911db9d496eb309a474eb6199d',
	},
	258: {
		seed: '78e0e1a889022bb39b55b44977a227c5c3506083dfa6e3cf8ff1b2abe3eda23d',
		signSeed: '57a0aa6a520af8776bef9d8035d6470936b39791fde3a0c4ef2374b31a3a3d4d',
		contactSkey: 'ef980071ad561c10a7347312f215883934daa631d28d278681558028a59318eb',
		evmSkey: 'e925f8a7087f9d33aa24ad38f7f540e400163cb4373f06c5d61942c8a1eb4b85',
		metaSeed: '583fb744b027965a24f2bff5522b2f852c8736d5bc2563bd896e730594b13b9c',
		userHash: 'u_7e8a9f640d37f949f163d09a4cff8e4e944795c39781199873299ca6937eb895378b874477be884e36204274753b0e2045c730dffbf9f7aeaae5b701d38914db',
		cryptPkeySha3: 'cdf6a6e186a63c2c5e6ddc6f1750a3d76aef64605f9f2586e5315df5d74825f5',
		contactPkey: '0210b1dafb20db1278718b38a990dc5f216b535e3044e436b18a593dd39aabc7b2',
	},
	[MAX_PERSONA_INDEX]: {
		seed: '1dc13b854af7aa8e96336fef75cf7ce95d7c9d5279fad1fcea8148a731760c73',
		signSeed: '186dc3db65b107cd4c22b74e5c00ee80b98bb31c7e3b9130b3f1cc7fb76dac8d',
		contactSkey: '0726a10cbd2f598d37c9b48e89269541fcb828ade9178755f8ca4af9da74eba7',
		evmSkey: '7590d71f629f84c921c6961ca9496e18aaa26b320c25a1df1df0c6e81e1e8e74',
		metaSeed: '4c8e6e4f6912bbe27e4b3378c9df28119ab380439be93f70deb7738c49283eec',
		userHash: 'u_ba92359bff334fa33976a2b3689ce19a7bc4d86e3d92749a489be3957f57a808791680de8ec51176a1692ac848c2cd41b3f94a16664420ff5843b61fc3fa0dde',
		cryptPkeySha3: '9c7afdfdc6328e8f446f081a0ec92a5b08f5ffe3de637d2bce1ed211e4bc8501',
		contactPkey: '024614a0d4865588eac873df366e80e4174782699649022dbe69dba8860e3bf713',
	},
};

// Persona 0 of persona 0 of the parent.
const NESTED_0_0: Vector = {
	seed: 'c716a5d85e93d8a17b059be0067fa6ecc317213be70fd9fe54a151ea10a1025f',
	signSeed: 'f91e6051935aa4c1048c83f165d6e66e1f7c97568d4f3f0192eaf5b83f6d70a8',
	contactSkey: '0d1759a6e039592d874ff7433b4485880e4aac0c9c6536dca71f46c5e5e2918d',
	evmSkey: '9bb27756b6b0b77faeba07c3fefa467428420d43e816e1e110f82ae23213c29b',
	metaSeed: '61124967b474aee69220f45af847a185846ef498968d171d144679a0502d84c4',
	userHash: 'u_58b904595a9c7fdbf223633bd10837395efaa45e8dd6f3d1357509878d24c3ce303a01c7670ad98ace9aa682acfcfa1f16f1250492d6dbc31e69e0cfeaf5f904',
	cryptPkeySha3: 'b70079fe4d7b276243ab833993929ed5e617f9d722e849168786fd038ccea32b',
	contactPkey: '0307b73d794c41537bdcac0a3e2a12e7dc449716e52a67effe4e018e75e78ee0f9',
};

const expectVector = (persona: PersonaV2, vector: Vector) => {
	expect(bytesToHex(persona.accountSeed)).toBe(vector.seed);
	expect(persona.userHash).toBe(vector.userHash);
	expect(bytesToHex(persona.signSkey)).toBe(bytesToHex(ml_dsa87.keygen(hexToBytes(vector.signSeed)).secretKey));
	expect(bytesToHex(sha3_256(persona.cryptPkey))).toBe(vector.cryptPkeySha3);
	expect(bytesToHex(persona.contactSkey)).toBe(vector.contactSkey);
	expect(bytesToHex(persona.contactPkey)).toBe(vector.contactPkey);
	expect(bytesToHex(persona.evmSkey)).toBe(vector.evmSkey);
	expect(bytesToHex(persona.metaSeed)).toBe(vector.metaSeed);
};

const keysHex = (a: { signSkey: Uint8Array; cryptSkey: Uint8Array; contactSkey: Uint8Array; evmSkey: Uint8Array; metaSeed: Uint8Array }) =>
	[a.signSkey, a.cryptSkey, a.contactSkey, a.evmSkey, a.metaSeed].map(bytesToHex);

describe('personas v2', () => {
	it('pin the seeds and keys of a fixed parent', () => {
		expect(parent.userHash).toBe(PARENT_HASH);
		expect(PERSONA_V2_SALT).toBe('buckitup/persona/v2');
		for (const [index, vector] of Object.entries(PERSONAS)) {
			const i = Number(index);
			expect(bytesToHex(personaSeedV2(parent, i))).toBe(vector.seed);
			const persona = derivePersonaV2(parent, i);
			expect(persona.index).toBe(i);
			expectVector(persona, vector);
		}
	});

	it('pin a nested persona: persona 0 of persona 0', () => {
		expectVector(derivePersonaV2(derivePersonaV2(parent, 0), 0), NESTED_0_0);
	});

	it('are the account keys of their own seed, so the seed and its phrase restore the persona alone', () => {
		const persona = derivePersonaV2(parent, 258);
		const restored = seededAccount(accountSeedFromPhrase(accountSeedToPhrase(persona.accountSeed)));
		expect(restored.userHash).toBe(persona.userHash);
		expect(keysHex(restored)).toEqual(keysHex(persona));
	});

	it('keep parent, siblings and nested personas apart', () => {
		const p0 = derivePersonaV2(parent, 0);
		const p1 = derivePersonaV2(parent, 1);
		const nested = derivePersonaV2(p0, 0);
		const identities = [parent, p0, p1, nested];
		expect(new Set(identities.map((a) => a.userHash)).size).toBe(4);
		// every secret differs across them
		const secrets = identities.flatMap(keysHex);
		expect(new Set(secrets).size).toBe(secrets.length);
		// a persona's seed derives only itself and its own personas: none of them is its parent or a sibling
		const fromP0Seed = seededAccount(p0.accountSeed);
		const reachable = [fromP0Seed.userHash, ...[0, 1, 2, 258].map((i) => derivePersonaV2(fromP0Seed, i).userHash)];
		expect(reachable).not.toContain(parent.userHash);
		expect(reachable).not.toContain(p1.userHash);
		expect(reachable).toContain(nested.userHash);
		// seeds are not related to each other or to the parent seed
		const seeds = [PARENT_SEED, p0.accountSeed, p1.accountSeed, nested.accountSeed].map(bytesToHex);
		expect(new Set(seeds).size).toBe(4);
	});

	it('differ from personas v1 and from the notes identity of the same account', () => {
		const v1 = derivePersona(parent, 0);
		const v2 = derivePersonaV2(parent, 0);
		expect(v2.userHash).not.toBe(v1.userHash);
		expect(PERSONA_SALT).toBe('buckitup/persona/v1');
		expect(v2.userHash).not.toBe(accountNotes(parent).identity.userHash);
		expect(accountPersonas(parent).userHash(0)).toBe(v1.userHash);
	});

	it('derive several indexes from one extract, with fresh seed copies and a final wipe', () => {
		const personas = accountPersonasV2(parent);
		expect(personas.userHash(1)).toBe(PERSONAS[1].userHash);
		expect(personas.persona(1).userHash).toBe(PERSONAS[1].userHash);
		const seed = personas.seed(1);
		seed.fill(0);
		expect(bytesToHex(personas.seed(1))).toBe(PERSONAS[1].seed);
		personas.wipe();
		expect(() => personas.seed(0)).toThrow();
		expect(() => personas.persona(0)).toThrow();
		expect(() => personas.userHash(0)).toThrow();
	});

	it('leave the parent keys untouched and wipe every secret of a persona', () => {
		const before = keysHex(parent);
		const persona = derivePersonaV2(parent, 0);
		expect(keysHex(parent)).toEqual(before);
		wipePersonaV2(persona);
		for (const secret of [persona.accountSeed, persona.signSkey, persona.cryptSkey, persona.contactSkey, persona.evmSkey, persona.metaSeed]) {
			expect(secret.every((b) => b === 0)).toBe(true);
		}
	});

	it('refuse an index outside 0 … 2^32 − 1 before deriving anything', () => {
		for (const bad of [-1, 1.5, MAX_PERSONA_INDEX + 1, Number.NaN]) {
			expect(() => derivePersonaV2(parent, bad)).toThrow(RangeError);
			expect(() => personaSeedV2(parent, bad)).toThrow(RangeError);
		}
	});
});
