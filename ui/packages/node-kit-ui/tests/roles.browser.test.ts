import { describe, expect, it } from 'vitest';
import RolesScreen from '../src/lib/screens/RolesScreen.svelte';
import { expectNoAxeViolations } from './axe.js';
import { renderInMain } from './render.js';

describe('RolesScreen', () => {
	it('lists each role with its permissions, read-only, and passes axe', async () => {
		const screen = await renderInMain(RolesScreen, {
			roles: [
				{ name: 'admin', permissions: ['report:read', 'report:write'] },
				{ name: 'viewer', permissions: ['report:read'] }
			]
		});
		await expect.element(screen.getByRole('heading', { level: 1, name: 'Roles' })).toBeVisible();
		const permissions = (role: string) =>
			[
				...screen
					.getByRole('rowheader', { name: role, exact: true })
					.element()
					.closest('tr')!
					.querySelectorAll('li')
			].map((el) => el.textContent?.trim());
		expect(permissions('admin')).toEqual(['report:read', 'report:write']);
		expect(permissions('viewer')).toEqual(['report:read']);
		expect(screen.getByRole('button').elements()).toHaveLength(0);
		expect(screen.getByRole('textbox').elements()).toHaveLength(0);
		await expectNoAxeViolations();
	});

	it('says so when there are no roles', async () => {
		const screen = await renderInMain(RolesScreen, { roles: [] });
		await expect.element(screen.getByText('No roles are defined.')).toBeVisible();
		await expectNoAxeViolations();
	});
});
