import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const lib = new URL('../src/lib/', import.meta.url).pathname;
const PALETTE =
	'slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose';

// Each pattern is a way to state a colour, radius or font without a token.
const FORBIDDEN: [string, RegExp][] = [
	['hex colour', /(?<![\w&])#[0-9a-fA-F]{3,8}\b(?![\w-])/],
	['colour function', /\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/],
	['palette utility', new RegExp(`\\b[\\w-]+-(?:${PALETTE})-\\d{2,3}\\b`)],
	[
		'black or white utility',
		/\b(?:bg|text|border|ring|fill|stroke|outline|from|via|to|shadow|accent|caret|decoration|divide)-(?:black|white)\b/
	],
	['dark: variant', /\bdark:/],
	['arbitrary colour', /-\[(?:#|rgb|hsl|oklch|oklab|color)/],
	['arbitrary radius', /\brounded(?:-\w+)?-\[/],
	['arbitrary font', /\bfont-\[/],
	['inline style', /\bstyle=/]
];

function files(dir: string): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
		e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]
	);
}

describe('tokens only', () => {
	const sources = files(lib).filter(
		(f) => /\.(svelte|ts|css)$/.test(f) && relative(lib, f) !== 'tokens.css'
	);

	it('no component hard-codes a colour', () => {
		expect(sources.length).toBeGreaterThan(20);
		const found = sources.flatMap((file) =>
			readFileSync(file, 'utf8')
				.split('\n')
				.flatMap((line, i) =>
					FORBIDDEN.filter(([, re]) => re.test(line)).map(
						([what]) => `${relative(lib, file)}:${i + 1} ${what}: ${line.trim()}`
					)
				)
		);
		expect(found).toEqual([]);
	});

	it('the scan catches each forbidden form', () => {
		const samples = [
			'color: #fff;',
			'class="bg-[oklch(0.5_0_0)]"',
			'background: rgb(0 0 0);',
			'class="text-red-500"',
			'class="bg-white"',
			'class="dark:bg-muted"',
			'class="rounded-[3px]"',
			'class="font-[\'Inter\']"',
			'<div style="color: red">'
		];
		for (const sample of samples) {
			expect(
				FORBIDDEN.some(([, re]) => re.test(sample)),
				sample
			).toBe(true);
		}
		expect(FORBIDDEN.some(([, re]) => re.test('<a href="#main">'))).toBe(false);
	});
});
