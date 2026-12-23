import { describe, it, expect } from 'vitest';
import { encodeContent, decodeContent, contentToText, previewText, ContentDecodeError, fileRefsOf, isFileId } from '@buckitup/pq-client/content';
import fs from 'node:fs';
import ts from 'typescript';

// Wire-format contract with every other client (07_content_polymorphism.md).
// The acceptance names follow the review's T-CONTENT set.

describe('T-CONTENT-01: canonical bare text', () => {
	it('encodes a single text part as a bare JSON string', () => {
		expect(encodeContent([{ kind: 'text', text: 'hello' }])).toBe('"hello"');
	});

	it('decodes a bare JSON string as text', () => {
		expect(decodeContent('"hello"')).toEqual([{ kind: 'text', text: 'hello' }]);
	});
});

describe('T-CONTENT-02: legacy text stays readable', () => {
	it('decodes the {"type":"text"} form this client used to emit', () => {
		expect(decodeContent('{"type":"text","text":"старое сообщение"}')).toEqual([
			{ kind: 'text', text: 'старое сообщение' },
		]);
	});

	it('never emits the legacy form again', () => {
		const reEncoded = encodeContent(decodeContent('{"type":"text","text":"x"}'));
		expect(reEncoded).toBe('"x"');
	});
});

describe('T-CONTENT-03: composed messages', () => {
	it('round-trips a text-plus-file composition', () => {
		const wire = encodeContent([
			{ kind: 'text', text: 'вот файл' },
			{ kind: 'file', name: 'doc.pdf', size: 1048576, mimeType: 'application/pdf', createdAt: 1715000000, fileId: 'f_' + '1'.repeat(32), encSecretB64: 'AAAA' },
		]);
		const parts = decodeContent(wire);
		expect(parts).toHaveLength(2);
		expect(parts[0]).toEqual({ kind: 'text', text: 'вот файл' });
		expect(parts[1]).toMatchObject({ kind: 'file', name: 'doc.pdf', fileId: 'f_' + '1'.repeat(32) });
		// and the wire stays the canonical positional array
		expect(wire).toContain('"file":["doc.pdf",1048576');
	});

	it('rejects a malformed file envelope', () => {
		expect(() => decodeContent('{"file":["only-name"]}')).toThrow(ContentDecodeError);
	});

	it('flattens nested grouping arrays for a vertical render', () => {
		expect(decodeContent('["a",["b","c"]]').map((p) => (p as { text: string }).text)).toEqual(['a', 'b', 'c']);
	});

	it('preserves an unrendered typed value verbatim through a re-encode', () => {
		const wire = '{"image":[16,9,"th","p.jpg",5242880,"image/jpeg",1715000000,"f_01","enc"]}';
		expect(encodeContent(decodeContent(wire))).toBe(wire);
	});
});

describe('quote envelope', () => {
	const quote = {
		kind: 'quote' as const,
		authorHash: 'u_' + 'a'.repeat(128),
		messageId: 'dmsg_1',
		signHash: 'dms_' + 'b'.repeat(128),
		snapshot: [{ kind: 'text' as const, text: 'Схему пришли до четверга' }],
	};

	it('round-trips a reply (quote + text)', () => {
		const wire = encodeContent([quote, { kind: 'text', text: 'Уже в очереди' }]);
		const parts = decodeContent(wire);
		expect(parts[0]).toEqual(quote);
		expect(parts[1]).toEqual({ kind: 'text', text: 'Уже в очереди' });
	});

	// §1.2 "цитата внутри цитаты": the snapshot is canonical content, so a
	// cited reply nests without any special casing.
	it('nests: quoting a message that itself contains a quote', () => {
		const outer = {
			kind: 'quote' as const,
			authorHash: quote.authorHash,
			messageId: 'dmsg_2',
			signHash: 'dms_' + 'c'.repeat(128),
			snapshot: [quote, { kind: 'text' as const, text: 'Уже в очереди' }],
		};
		const parts = decodeContent(encodeContent([outer, { kind: 'text', text: 'ок' }]));
		expect(parts[0]).toEqual(outer);
		const inner = (parts[0] as typeof outer).snapshot[0];
		expect(inner).toEqual(quote);
	});

	// The snapshot is the whole point: the quote must render with no access
	// to the original row (invariants: never arrived / deleted / edited away).
	it('carries the cited content inside itself', () => {
		const parts = decodeContent(encodeContent([quote]));
		expect(contentToText((parts[0] as typeof quote).snapshot)).toBe('Схему пришли до четверга');
	});

	it('rejects a malformed quote instead of rendering a guess', () => {
		expect(() => decodeContent('{"quote":["only-author"]}')).toThrow(ContentDecodeError);
	});
});

describe('error handling', () => {
	it('rejects non-JSON content', () => {
		expect(() => decodeContent('not json')).toThrow(ContentDecodeError);
	});

	it('rejects a multi-key object — the type must be unambiguous', () => {
		expect(() => decodeContent('{"a":1,"b":2}')).toThrow(ContentDecodeError);
	});
});

describe('contentToText', () => {
	it('flattens text and labels unrendered types', () => {
		expect(
			contentToText([
				{ kind: 'text', text: 'смотри' },
				{ kind: 'unknown', type: 'image', value: [] },
			]),
		).toBe('смотри\n[image]');
	});
});

describe('image envelope (§1.3)', () => {
	const image = {
		kind: 'image' as const,
		widthAspect: 16, heightAspect: 9, thumbHashB64: 'YTg4', name: 'shot.png',
		size: 5_242_880, mimeType: 'image/png', createdAt: 1715000000,
		fileId: 'f_' + '1'.repeat(32), encSecretB64: 'c2VjcmV0',
	};

	it('round-trips in the canonical positional order', () => {
		const wire = encodeContent([image]);
		expect(wire).toContain('"image":[16,9,"YTg4","shot.png",5242880');
		expect(decodeContent(wire)[0]).toEqual(image);
	});

	it('rejects a malformed image envelope', () => {
		expect(() => decodeContent('{"image":[16,9]}')).toThrow(ContentDecodeError);
	});

	// The picture renders as its own element; naming it as body text printed
	// the filename twice under the image.
	it('contributes no body text', () => {
		expect(contentToText([image, { kind: 'text', text: 'вот схема' }])).toBe('вот схема');
		expect(contentToText([image])).toBe('');
	});

	it('previewText still labels an attachment-only message', () => {
		expect(previewText([image])).toBe('🖼 shot.png');
		expect(previewText([{ kind: 'file', name: 'a.pdf', size: 1, mimeType: 'application/pdf', createdAt: 0, fileId: 'f_1', encSecretB64: 'x' }])).toBe('📄 a.pdf');
		expect(previewText([image, { kind: 'text', text: 'подпись' }])).toBe('подпись');
	});
});

describe('video envelope (§1.4)', () => {
	const video = {
		kind: 'video' as const,
		widthAspect: 16, heightAspect: 9, thumbHashB64: 'YTg4', name: 'clip.mp4',
		size: 52_428_800, mimeType: 'video/mp4', createdAt: 1715000000,
		fileId: 'f_' + '2'.repeat(32), encSecretB64: 'c2VjcmV0',
		durationSeconds: 127,
	};

	// 07 registry: duration sits with the media metadata at position 7; the
	// transport refs (file_id, enc_secret) are the tail of the array.
	it('round-trips duration at position 7, refs at the tail', () => {
		const wire = encodeContent([video]);
		expect(wire).toContain(`,127,"${video.fileId}","c2VjcmV0"]`);
		expect(decodeContent(wire)[0]).toEqual(video);
	});

	it('a malformed envelope with refs at the image positions is rejected', () => {
		const oldOrder = `{"video":[16,9,"YTg4","clip.mp4",52428800,"video/mp4",1715000000,"${video.fileId}","c2VjcmV0",127]}`;
		expect(() => decodeContent(oldOrder)).toThrow(ContentDecodeError);
	});

	it('an unknown duration encodes as 0, not undefined', () => {
		const wire = encodeContent([{ ...video, durationSeconds: 0 }]);
		expect(wire).toContain(`,0,"${video.fileId}","c2VjcmV0"]`);
	});
});

// 07: positional fields are append-only. A newer build's tail must survive a
// decode → encode here, or quoting its message strips the field it added.
describe('T-CONTENT-APPEND-ONLY: a longer envelope round-trips intact', () => {
	const ref = 'f_' + '3'.repeat(32);
	const sign = 'dms_' + 'a'.repeat(128);
	const mid = 'dmsg_0190a3b2-1c4d-7e5f-8a6b-7c8d9e0f1a2b';
	const envelopes = {
		file: ['a.pdf', 1, 'application/pdf', 1715000000, ref, 'c2VjcmV0'],
		image: [16, 9, 'YTg4', 'shot.png', 5, 'image/png', 1715000000, ref, 'c2VjcmV0'],
		video: [16, 9, 'YTg4', 'clip.mp4', 5, 'video/mp4', 1715000000, 127, ref, 'c2VjcmV0'],
		quote: ['u_a', 'm', 's', 'cited'],
		checkpoint: [1, 'r1', 't1', 'froot', 'vroot', { [mid]: sign }, 1715000000],
	};

	for (const [type, known] of Object.entries(envelopes)) {
		it(`${type}: keeps the fields past the known layout`, () => {
			const wire = JSON.stringify({ [type]: [...known, 'a future field', { nested: 1 }] });
			expect(encodeContent(decodeContent(wire))).toBe(wire);
		});

		it(`${type}: the known layout gains no tail`, () => {
			const wire = JSON.stringify({ [type]: known });
			expect(decodeContent(wire)[0]).not.toHaveProperty('rest');
			expect(encodeContent(decodeContent(wire))).toBe(wire);
		});
	}

	it('a quoted newer message keeps its tail inside the snapshot', () => {
		const newer = decodeContent(JSON.stringify({ video: [...envelopes.video, 'a future field'] }));
		const reply = encodeContent([{ kind: 'quote', authorHash: 'u_a', messageId: 'm', signHash: 's', snapshot: newer }]);
		expect(JSON.parse(reply).quote[3].video.at(-1)).toBe('a future field');
	});
});

describe('T-CONTENT-RECOVERY-SHARE: a guardian share envelope', () => {
	const nodeSet = { threshold: 2, nodes: ['n_' + '0'.repeat(32) + '@https://a.example/recovery/node', 'n_' + '1'.repeat(32) + '@https://b.example/recovery/node'] };
	const part = {
		kind: 'recovery_share' as const,
		secretRef: 'eip155:11155111:0xd9ff/0x9f3c',
		version: 1,
		threshold: 2,
		total: 3,
		shareB64: 'CAFxyz',
		createdAt: 1_715_000_000,
		splitId: '4f1c'.repeat(8),
		shareIndex: 2,
		splitProof: ['leafA', 'leafB', 'leafC'],
		nodeSet,
	};
	const head = [part.secretRef, 1, 2, 3, 'CAFxyz', 1_715_000_000, part.splitId, 2];

	it('round-trips at the registry positions, the node set last', () => {
		const json = encodeContent([part]);
		expect(JSON.parse(json)).toEqual({ recovery_share: [...head, ['leafA', 'leafB', 'leafC'], [2, nodeSet.nodes]] });
		expect(decodeContent(json)).toEqual([part]);
	});

	it('accepts a longer array and keeps its tail; takes a missing proof or node set as none, which no check passes', () => {
		const wire = [...head, ['leafA'], [2, nodeSet.nodes], 'a future field'];
		const decoded = decodeContent(JSON.stringify({ recovery_share: wire }));
		expect(decoded[0]).toMatchObject({ splitProof: ['leafA'], nodeSet, rest: ['a future field'] });
		expect(JSON.parse(encodeContent(decoded)).recovery_share).toEqual(wire);
		expect(decodeContent(JSON.stringify({ recovery_share: head }))[0]).toMatchObject({ splitProof: [], nodeSet: null });
		expect(decodeContent(JSON.stringify({ recovery_share: [...head, ['leafA']] }))[0]).toMatchObject({ nodeSet: null });
	});

	it('refuses a node set of more than its two elements: the root covers only those', () => {
		const wire = [...head, ['leafA'], [2, nodeSet.nodes, 'unauthenticated']];
		expect(() => decodeContent(JSON.stringify({ recovery_share: wire }))).toThrow(ContentDecodeError);
	});

	it('takes a null proof as none, like a null node set', () => {
		expect(decodeContent(JSON.stringify({ recovery_share: [...head, null, [2, nodeSet.nodes]] }))[0]).toMatchObject({ splitProof: [], nodeSet });
	});

	it('keeps a newer tail behind a missing node set in place', () => {
		const wire = [...head, ['leafA'], null, 'a future field'];
		const decoded = decodeContent(JSON.stringify({ recovery_share: wire }));
		expect(decoded[0]).toMatchObject({ nodeSet: null, rest: ['a future field'] });
		expect(JSON.parse(encodeContent(decoded)).recovery_share).toEqual(wire);
	});

	it('refuses a malformed envelope rather than guessing its fields', () => {
		const bad = [
			[part.secretRef, '1', 2, 3, 'CAFxyz', 1, part.splitId, 2],
			[part.secretRef, 1, 2.5, 3, 'CAFxyz', 1, part.splitId, 2],
			[part.secretRef, 1, 2, 3, 'CAFxyz', 1, part.splitId],
			[...head, 'not a list'],
			[...head, [1, 2]],
			[...head, ['leafA'], 'not a node set'],
			[...head, ['leafA'], [2, [1]]],
		];
		for (const wire of bad) expect(() => decodeContent(JSON.stringify({ recovery_share: wire }))).toThrow(ContentDecodeError);
	});

	it('shows as a recovery share, never as an empty bubble', () => {
		expect(contentToText([part])).toBe('🔐 recovery share');
		expect(previewText([part])).toBe('🔐 recovery share');
	});

	it('is named in a quote, never copied: a reply must not carry the share', () => {
		const reply = encodeContent([{ kind: 'quote', authorHash: 'u_a', messageId: 'm', signHash: 's', snapshot: [part] }, { kind: 'text', text: 'thanks' }]);
		expect(reply).not.toContain('CAFxyz');
		expect(reply).not.toContain('leafA');
		expect(reply).toContain('🔐 recovery share');
	});
});

describe('T-CONTENT-QUOTE-ALLOWLIST: what a quote copies', () => {
	it('names a type this build does not know instead of copying it: it may hold a key', () => {
		const unknown = decodeContent(JSON.stringify({ review_list_key: ['SECRETPASSWORD'] }));
		const reply = encodeContent([{ kind: 'quote', authorHash: 'u_a', messageId: 'm', signHash: 's', snapshot: unknown }]);
		expect(reply).not.toContain('SECRETPASSWORD');
		expect(reply).toContain('[review_list_key]');
	});
});

describe('T-CONTENT-RECOVERY: the other recovery envelopes', () => {
	const nodeSet = { threshold: 2, nodes: ['n_' + '0'.repeat(32) + '@https://a.example/recovery/node', 'n_' + '1'.repeat(32) + '@https://b.example/recovery/node'] };
	const parts = {
		recovery_share_return: {
			kind: 'recovery_share_return' as const,
			secretRef: 'eip155:10:0x4590/0x9f3c', version: 1, splitId: '4f1c'.repeat(8), threshold: 2, total: 3, shareIndex: 2,
			round: 4, candidate: '0x7a1b', shareB64: 'CAFxyz', createdAt: 1_715_600_000, splitProof: ['leafA', 'leafB', 'leafC'], nodeSet,
		},
		recovery_binding: { kind: 'recovery_binding' as const, secretRef: 'eip155:10:0x4590/0x9f3c', candidate: '0x7a1b', userHash: 'u_ab12', signatureB64: 'c2ln' },
		recovery_holding: { kind: 'recovery_holding' as const, secretRef: 'eip155:10:0x4590/0x9f3c', version: 2, splitId: '4f1c'.repeat(8), shareIndex: 3, state: 'stored', detail: '' },
		recovery_invite: { kind: 'recovery_invite' as const, inviteId: '9b2e'.repeat(8), deployment: 'eip155:10:0x4590' },
		recovery_invite_reply: {
			kind: 'recovery_invite_reply' as const, inviteId: '9b2e'.repeat(8), answer: 'accept', metaAddress: '0x02a1', proofB64: 'cHJvb2Y',
		},
	};
	const wires = {
		recovery_share_return: ['eip155:10:0x4590/0x9f3c', 1, '4f1c'.repeat(8), 2, 3, 2, 4, '0x7a1b', 'CAFxyz', 1_715_600_000, ['leafA', 'leafB', 'leafC'], [2, nodeSet.nodes]],
		recovery_binding: ['eip155:10:0x4590/0x9f3c', '0x7a1b', 'u_ab12', 'c2ln'],
		recovery_holding: ['eip155:10:0x4590/0x9f3c', 2, '4f1c'.repeat(8), 3, 'stored', ''],
		recovery_invite: ['9b2e'.repeat(8), 'eip155:10:0x4590'],
		recovery_invite_reply: ['9b2e'.repeat(8), 'accept', '0x02a1', 'cHJvb2Y'],
	};

	for (const type of Object.keys(parts) as (keyof typeof parts)[]) {
		it(`${type}: round-trips at the registry positions, and keeps a newer tail`, () => {
			const json = encodeContent([parts[type]]);
			expect(JSON.parse(json)).toEqual({ [type]: wires[type] });
			expect(decodeContent(json)).toEqual([parts[type]]);
			const longer = decodeContent(JSON.stringify({ [type]: [...wires[type], 'a future field'] }));
			expect(longer[0]).toMatchObject({ rest: ['a future field'] });
			expect(JSON.parse(encodeContent(longer))[type]).toEqual([...wires[type], 'a future field']);
		});

		it(`${type}: refuses an envelope one field short, or with a field of the wrong type`, () => {
			const short = wires[type].slice(0, -1);
			const wrong = [...wires[type]];
			wrong[0] = 42;
			for (const wire of type === 'recovery_share_return' ? [wires[type].slice(0, 9), wrong] : [short, wrong]) {
				expect(() => decodeContent(JSON.stringify({ [type]: wire }))).toThrow(ContentDecodeError);
			}
		});

		it(`${type}: is named in a quote, never copied`, () => {
			const reply = encodeContent([{ kind: 'quote', authorHash: 'u_a', messageId: 'm', signHash: 's', snapshot: [parts[type]] }]);
			expect(reply).not.toContain(JSON.stringify(wires[type][0]));
			expect(contentToText([parts[type]])).toMatch(/^(🔐|🛡) /);
		});
	}
});

// pq_avatars: a profile photo rides as a nested image element; anything else
// in the photo position makes the part unreadable, and it is ignored.
describe('T-CONTENT-AVATAR: profile photo envelopes', () => {
	const id = '5c0f'.repeat(8);
	const ref = 'f_' + '4'.repeat(32);
	const imageWire = [1, 1, 'YTg4', 'avatar.jpg', 48213, 'image/jpeg', 1791200000, ref, 'c2VjcmV0'];
	const inlineWire = [1, 1, 'YTg4', 'avatar.jpg', 3, 'image/jpeg', 1791200000, 'AAEC'];
	const image = {
		kind: 'image' as const, widthAspect: 1, heightAspect: 1, thumbHashB64: 'YTg4', name: 'avatar.jpg',
		size: 48213, mimeType: 'image/jpeg', createdAt: 1791200000, fileId: ref, encSecretB64: 'c2VjcmV0',
	};
	const inline = {
		kind: 'inline_image' as const, widthAspect: 1, heightAspect: 1, thumbHashB64: 'YTg4', name: 'avatar.jpg',
		size: 3, mimeType: 'image/jpeg', createdAt: 1791200000, dataB64: 'AAEC',
	};

	it('encodes avatar with a nested image at the registry positions', () => {
		expect(encodeContent([{ kind: 'avatar', avatarId: id, photo: image }]))
			.toBe(JSON.stringify({ avatar: [id, { image: imageWire }] }));
	});

	it('decodes avatar with a nested image or inline_image', () => {
		expect(decodeContent(JSON.stringify({ avatar: [id, { image: imageWire }] }))).toEqual([{ kind: 'avatar', avatarId: id, photo: image }]);
		expect(decodeContent(JSON.stringify({ avatar: [id, { inline_image: inlineWire }] }))).toEqual([{ kind: 'avatar', avatarId: id, photo: inline }]);
	});

	it('round-trips a whole-gallery message, oldest first, part order kept', () => {
		const other = '0a1b'.repeat(8);
		const wire = JSON.stringify([{ avatar: [other, { inline_image: inlineWire }] }, { avatar: [id, { image: imageWire }] }]);
		const parts = decodeContent(wire);
		expect(parts.map((p) => (p as { avatarId: string }).avatarId)).toEqual([other, id]);
		expect(encodeContent(parts)).toBe(wire);
	});

	it('encodes and decodes avatar_removed', () => {
		const wire = JSON.stringify({ avatar_removed: [id] });
		expect(encodeContent([{ kind: 'avatar_removed', avatarId: id }])).toBe(wire);
		expect(decodeContent(wire)).toEqual([{ kind: 'avatar_removed', avatarId: id }]);
	});

	it('keeps a newer tail on both, and on the nested photo', () => {
		for (const value of [
			{ avatar: [id, { image: [...imageWire, 'a future field'] }, 'another'] },
			{ avatar_removed: [id, 'a future field'] },
		]) {
			const wire = JSON.stringify(value);
			expect(encodeContent(decodeContent(wire))).toBe(wire);
		}
	});

	// "Any other element makes the part unreadable, and it is ignored": the
	// message still decodes, the part is kept verbatim and changes no gallery.
	it('ignores an avatar whose photo is any other element, or whose id is not one', () => {
		const unreadable = [
			[id, { video: [1, 1, 'YTg4', 'a.mp4', 1, 'video/mp4', 0, 3, ref, 'c2VjcmV0'] }],
			[id, { file: ['a.jpg', 1, 'image/jpeg', 0, ref, 'c2VjcmV0'] }],
			[id, 'a bare string'],
			[id, [{ image: imageWire }]],
			[id, { image: [1, 1] }],
			[id],
			['5C0F'.repeat(8), { image: imageWire }],
			['5c0f', { image: imageWire }],
			'not an array',
		];
		for (const value of unreadable) {
			const wire = JSON.stringify(['hi', { avatar: value }]);
			const parts = decodeContent(wire);
			expect(parts[0]).toEqual({ kind: 'text', text: 'hi' });
			expect(parts[1]).toEqual({ kind: 'unknown', type: 'avatar', value });
			expect(encodeContent(parts)).toBe(wire);
		}
		expect(decodeContent(JSON.stringify({ avatar_removed: ['nope'] }))[0]).toMatchObject({ kind: 'unknown', type: 'avatar_removed' });
	});

	it('reads as a label in text and previews, and is named in a quote, never copied', () => {
		const parts = decodeContent(JSON.stringify({ avatar: [id, { inline_image: inlineWire }] }));
		expect(contentToText(parts)).toBe('🖼 profile photo');
		expect(previewText([{ kind: 'avatar_removed', avatarId: id }])).toBe('🖼 profile photo removed');
		const reply = encodeContent([{ kind: 'quote', authorHash: 'u_a', messageId: 'm', signHash: 's', snapshot: parts }]);
		expect(reply).not.toContain('AAEC');
		expect(reply).not.toContain('"avatar"');
		expect(reply).toContain('🖼 profile photo');
	});
});

describe('T-CONTENT-INLINE-IMAGE: inline_image envelope', () => {
	const wire = [16, 9, 'YTg4', 'small.png', 3, 'image/png', 1715000000, 'AAEC'];

	it('round-trips at the registry positions, and keeps a newer tail', () => {
		const parts = decodeContent(JSON.stringify({ inline_image: wire }));
		expect(parts).toEqual([{
			kind: 'inline_image', widthAspect: 16, heightAspect: 9, thumbHashB64: 'YTg4', name: 'small.png',
			size: 3, mimeType: 'image/png', createdAt: 1715000000, dataB64: 'AAEC',
		}]);
		expect(encodeContent(parts)).toBe(JSON.stringify({ inline_image: wire }));
		const longer = JSON.stringify({ inline_image: [...wire, 'a future field'] });
		expect(encodeContent(decodeContent(longer))).toBe(longer);
	});

	it('rejects an envelope without its bytes', () => {
		expect(() => decodeContent(JSON.stringify({ inline_image: wire.slice(0, 7) }))).toThrow(ContentDecodeError);
		expect(() => decodeContent(JSON.stringify({ inline_image: [...wire.slice(0, 7), 42] }))).toThrow(ContentDecodeError);
	});

	it('is named, not copied, in a quote: its bytes stay in the original', () => {
		const reply = encodeContent([{ kind: 'quote', authorHash: 'u_a', messageId: 'm', signHash: 's', snapshot: decodeContent(JSON.stringify({ inline_image: wire })) }]);
		expect(reply).not.toContain('AAEC');
		expect(reply).toContain('🖼 small.png');
	});
});

describe('fileRefsOf: the files a part references', () => {
	const image = decodeContent(JSON.stringify({ image: [1, 1, '', 'a.jpg', 1, 'image/jpeg', 0, 'f_a', 'k'] }))[0];
	it('names an attachment itself and a profile photo nested in its avatar part', () => {
		expect(fileRefsOf(image)).toEqual([image]);
		const avatar = decodeContent(JSON.stringify({ avatar: ['a'.repeat(32), { image: [1, 1, '', 'a.jpg', 1, 'image/jpeg', 0, 'f_b', 'k'] }] }))[0];
		expect(fileRefsOf(avatar).map((r) => r.fileId)).toEqual(['f_b']);
		// the same object, so a reader's stamp lands on the part it renders
		expect(fileRefsOf(avatar)[0]).toBe((avatar as { photo: unknown }).photo);
	});
	it('names nothing for text, an inline photo or a removal', () => {
		const inline = decodeContent(JSON.stringify({ avatar: ['a'.repeat(32), { inline_image: [1, 1, '', 'a.jpg', 1, 'image/jpeg', 0, 'AA'] }] }))[0];
		expect([{ kind: 'text', text: 'x' } as const, inline, { kind: 'avatar_removed', avatarId: 'a'.repeat(32) } as const].flatMap(fileRefsOf)).toEqual([]);
	});
	it('a reader\'s uploaderHash never reaches the wire', () => {
		expect(encodeContent([{ ...(image as object), uploaderHash: 'u_x' } as never])).not.toContain('u_x');
	});
});

describe('content as a leaf module', () => {
	it('imports and re-exports nothing, so a codec user does not load the file crypto', () => {
		const source = fs.readFileSync(new URL('../src/content.ts', import.meta.url), 'utf8');
		// TypeScript's own scan: static imports, re-exports and dynamic imports, comments ignored.
		expect(ts.preProcessFile(source, true, true).importedFiles).toEqual([]);
		expect([isFileId('f_' + 'a'.repeat(32)), isFileId('f_' + 'A'.repeat(32)), isFileId('f_ab')]).toEqual([true, false, false]);
	});
});
