import axe from 'axe-core';
import { expect } from 'vitest';

// Rules about a whole page; a lone component is not one.
const PAGE_RULES = ['page-has-heading-one', 'landmark-one-main', 'region'];

/** Runs axe over the whole document (portals included) in the light and the dark theme. */
export async function expectNoAxeViolations(scope: 'page' | 'component' = 'page'): Promise<void> {
	const rules = Object.fromEntries(
		(scope === 'component' ? PAGE_RULES : []).map((id) => [id, { enabled: false }])
	);
	const root = document.documentElement;
	const before = root.dataset.theme;
	try {
		for (const theme of ['light', 'dark']) {
			root.dataset.theme = theme;
			const result = await axe.run(document, { resultTypes: ['violations'], rules });
			const found = result.violations.map((v) => ({
				theme,
				id: v.id,
				help: v.help,
				nodes: v.nodes.map((n) => n.target.join(' '))
			}));
			expect(found).toEqual([]);
		}
	} finally {
		if (before === undefined) delete root.dataset.theme;
		else root.dataset.theme = before;
	}
}
