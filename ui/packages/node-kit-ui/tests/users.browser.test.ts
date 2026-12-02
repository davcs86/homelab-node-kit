import { describe, expect, it, vi } from 'vitest';
import { userEvent } from 'vitest/browser';
import UsersScreen from '../src/lib/screens/UsersScreen.svelte';
import { expectNoAxeViolations } from './axe.js';
import { renderInMain } from './render.js';

const users = [
	{ id: 'u1', username: 'test-admin', roles: ['admin'], disabled: false },
	{ id: 'u2', username: 'test-viewer', roles: ['viewer'], disabled: true }
];
const roles = ['admin', 'viewer'];

function callbacks() {
	return {
		onCreate: vi.fn(),
		onDisable: vi.fn(),
		onEnable: vi.fn(),
		onAssign: vi.fn(),
		onRevoke: vi.fn(),
		onResetPassword: vi.fn()
	};
}

describe('UsersScreen', () => {
	it('renders the users from props and passes axe', async () => {
		const screen = await renderInMain(UsersScreen, { users, roles, ...callbacks() });
		await expect.element(screen.getByRole('heading', { level: 1, name: 'Users' })).toBeVisible();
		const rows = screen.getByRole('row');
		expect(rows.elements()).toHaveLength(3);
		const cells = (username: string) =>
			[
				...screen
					.getByRole('rowheader', { name: username, exact: true })
					.element()
					.closest('tr')!
					.querySelectorAll('td')
			]
				.slice(0, 2)
				.map((el) => el.textContent?.trim());
		expect(cells('test-admin')).toEqual(['admin', 'Active']);
		expect(cells('test-viewer')).toEqual(['viewer', 'Disabled']);
		await expectNoAxeViolations();
	});

	it('disables an active user and enables a disabled one', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Disable test-admin' }).click();
		await screen.getByRole('button', { name: 'Enable test-viewer' }).click();
		expect(cb.onDisable).toHaveBeenCalledExactlyOnceWith('u1');
		expect(cb.onEnable).toHaveBeenCalledExactlyOnceWith('u2');
	});

	it('assigns and revokes roles from the roles dialog, by keyboard', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Edit roles for test-admin' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Roles for test-admin' });
		await expect.element(dialog).toBeVisible();
		await expect.element(dialog.getByRole('checkbox', { name: 'admin' })).toBeChecked();
		await expectNoAxeViolations();
		await dialog.getByRole('checkbox', { name: 'viewer' }).click();
		await dialog.getByRole('checkbox', { name: 'admin' }).click();
		expect(cb.onAssign).toHaveBeenCalledExactlyOnceWith({ id: 'u1', role: 'viewer' });
		expect(cb.onRevoke).toHaveBeenCalledExactlyOnceWith({ id: 'u1', role: 'admin' });
		await userEvent.keyboard('{Escape}');
		await expect.element(dialog).not.toBeInTheDocument();
	});

	it('creates a user with a password entered twice', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Add user' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Add user' });
		await expect
			.element(dialog.getByLabelText('Password', { exact: true }))
			.toHaveAttribute('autocomplete', 'new-password');
		await expectNoAxeViolations();
		await dialog.getByLabelText('Username').fill('test-new');
		await dialog.getByLabelText('Password', { exact: true }).fill('pass-1');
		await dialog.getByLabelText('Repeat the password').fill('pass-2');
		await dialog.getByRole('checkbox', { name: 'viewer' }).click();
		await dialog.getByRole('button', { name: 'Create user' }).click();
		expect(cb.onCreate).not.toHaveBeenCalled();
		await expect
			.element(dialog.getByLabelText('Repeat the password'))
			.toHaveAttribute('aria-invalid', 'true');

		await dialog.getByLabelText('Repeat the password').fill('pass-1');
		await dialog.getByRole('button', { name: 'Create user' }).click();
		expect(cb.onCreate).toHaveBeenCalledExactlyOnceWith({
			username: 'test-new',
			password: 'pass-1',
			roles: ['viewer']
		});
		await expect.element(dialog).not.toBeInTheDocument();
	});

	it('resets a password', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Reset password for test-viewer' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Reset password for test-viewer' });
		await expect
			.element(dialog.getByLabelText('New password'))
			.toHaveAttribute('autocomplete', 'new-password');
		await dialog.getByLabelText('New password').fill('pass-3');
		await dialog.getByLabelText('Repeat the new password').fill('pass-3');
		await dialog.getByRole('button', { name: 'Reset password' }).click();
		expect(cb.onResetPassword).toHaveBeenCalledExactlyOnceWith({ id: 'u2', password: 'pass-3' });
	});

	it('shows the error and the busy state', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, {
			users,
			roles,
			error: 'The user could not be disabled.',
			...cb
		});
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('The user could not be disabled.');
		await expectNoAxeViolations();

		await screen.rerender({ error: undefined, busy: true });
		await expect.element(screen.getByRole('status')).toHaveTextContent('Working');
		await expect.element(screen.getByRole('button', { name: 'Disable test-admin' })).toBeDisabled();
		await expect.element(screen.getByRole('button', { name: 'Add user' })).toBeDisabled();
		await expectNoAxeViolations();
	});
});
