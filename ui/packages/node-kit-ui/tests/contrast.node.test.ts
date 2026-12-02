import { readFileSync } from 'node:fs';
import { parse, wcagContrast } from 'culori';
import { describe, expect, it } from 'vitest';

const css = readFileSync(new URL('../src/lib/tokens.css', import.meta.url), 'utf8');

function block(selector: string): Record<string, string> {
	const start = css.indexOf(`${selector} {`);
	if (start < 0) throw new Error(`no block ${selector}`);
	const body = css.slice(start, css.indexOf('}', start));
	return Object.fromEntries([...body.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2]]));
}

const light = block(':root');
const themes = { light, dark: { ...light, ...block(":root[data-theme='dark']") } };

// [text, background, minimum ratio]: AA is 4.5 for text, 3 for a control's border.
const pairs: [string, string, number][] = [
	['--foreground', '--background', 4.5],
	['--primary-foreground', '--primary', 4.5],
	['--muted-foreground', '--background', 4.5],
	['--destructive', '--background', 4.5],
	['--destructive-foreground', '--destructive', 4.5],
	['--card-foreground', '--card', 4.5],
	['--muted-foreground', '--card', 4.5],
	['--muted-foreground', '--muted', 4.5],
	['--secondary-foreground', '--secondary', 4.5],
	['--accent-foreground', '--accent', 4.5],
	['--popover-foreground', '--popover', 4.5],
	['--destructive', '--card', 4.5],
	['--input', '--background', 3],
	['--ring', '--background', 3],
	['--ring', '--card', 3],
	['--ring', '--popover', 3]
];

describe('colour contrast of the default themes (WCAG AA)', () => {
	for (const [name, tokens] of Object.entries(themes)) {
		for (const [fg, bg, min] of pairs) {
			it(`${name}: ${fg} on ${bg} is at least ${min}:1`, () => {
				const a = parse(tokens[fg]);
				const b = parse(tokens[bg]);
				expect(a, fg).toBeDefined();
				expect(b, bg).toBeDefined();
				expect(wcagContrast(a!, b!)).toBeGreaterThanOrEqual(min);
			});
		}
	}

	it('the prefers-color-scheme block repeats the dark block exactly', () => {
		expect(block(":root:not([data-theme='light'])")).toEqual(block(":root[data-theme='dark']"));
	});
});
