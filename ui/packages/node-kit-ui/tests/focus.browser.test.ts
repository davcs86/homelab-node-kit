import { converter, parse, wcagContrast, type Rgb } from 'culori';
import { afterEach, describe, expect, it } from 'vitest';
import { page } from 'vitest/browser';
import { render } from 'vitest-browser-svelte';
import AppShellHarness from './fixtures/AppShellHarness.svelte';
import DialogHarness from './fixtures/DialogHarness.svelte';
import LabelHarness from './fixtures/LabelHarness.svelte';
import TableHarness from './fixtures/TableHarness.svelte';

const rgb = converter('rgb');

/** The first opaque background behind `el`, where an outline drawn outside it lands. */
function backdrop(el: Element): Rgb {
	for (let node = el.parentElement; node; node = node.parentElement) {
		const color = rgb(parse(getComputedStyle(node).backgroundColor))!;
		if ((color.alpha ?? 1) === 1) return color;
	}
	return rgb(parse(getComputedStyle(document.documentElement).backgroundColor))!;
}

/** The focus indicator's colour as the eye sees it: composited over its backdrop. */
function indicatorContrast(el: HTMLElement): number {
	el.focus({ focusVisible: true } as FocusOptions);
	expect(el.matches(':focus-visible'), 'focus-visible').toBe(true);
	const style = getComputedStyle(el);
	expect(style.outlineStyle, 'outline style').not.toBe('none');
	expect(parseFloat(style.outlineWidth), 'outline width').toBeGreaterThanOrEqual(2);
	const under = backdrop(el);
	const over = rgb(parse(style.outlineColor))!;
	const a = over.alpha ?? 1;
	const seen: Rgb = {
		mode: 'rgb',
		r: over.r * a + under.r * (1 - a),
		g: over.g * a + under.g * (1 - a),
		b: over.b * a + under.b * (1 - a)
	};
	return wcagContrast(seen, under);
}

afterEach(() => {
	delete document.documentElement.dataset.theme;
});

describe('focus indicators meet 3:1 as rendered', () => {
	for (const theme of ['light', 'dark']) {
		it(`${theme}: Button, Input, the user menu trigger, the dialog close button, the table region`, async () => {
			document.documentElement.dataset.theme = theme;
			const shell = await render(AppShellHarness, { user: { username: 'test-user' } });
			const inputs = await render(LabelHarness, {});
			const table = await render(TableHarness, {});
			const dialog = await render(DialogHarness, {});
			const targets: [string, HTMLElement][] = [
				[
					'menu trigger',
					shell.getByRole('button', { name: /Account menu/ }).element() as HTMLElement
				],
				['input', inputs.getByLabelText('Name').element() as HTMLElement],
				['table region', table.getByRole('region', { name: 'Fruit' }).element() as HTMLElement],
				['button', dialog.getByRole('button', { name: 'Open' }).element() as HTMLElement]
			];
			for (const [name, el] of targets) {
				expect(indicatorContrast(el), name).toBeGreaterThanOrEqual(3);
			}
			await dialog.getByRole('button', { name: 'Open' }).click();
			const close = page.getByRole('dialog').getByRole('button', { name: 'Close' });
			await expect.element(close).toBeVisible();
			expect(
				indicatorContrast(close.element() as HTMLElement),
				'dialog close'
			).toBeGreaterThanOrEqual(3);
		});
	}
});
