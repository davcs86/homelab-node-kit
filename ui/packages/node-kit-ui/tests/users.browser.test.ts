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

	it('without local accounts offers only enabling and disabling', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, {
			users,
			roles,
			localAccounts: false,
			...cb
		});
		await expect.element(screen.getByRole('button', { name: 'Disable test-admin' })).toBeVisible();
		for (const name of ['Add user', 'Edit roles for test-admin', 'Reset password for test-admin']) {
			expect(screen.getByRole('button', { name }).elements()).toHaveLength(0);
		}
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
		await expect.element(dialog).toBeVisible();
	});

	it('resets a password', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Reset password for test-viewer' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Reset password for test-viewer' });
		await expect
			.element(dialog.getByLabelText('New password'))
			.toHaveAttribute('autocomplete', 'new-password');
		await expectNoAxeViolations();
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
			disableError: 'The user could not be disabled.',
			...cb
		});
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('The user could not be disabled.');
		await expectNoAxeViolations();

		await screen.rerender({ disableError: undefined, busy: true });
		await expect.element(screen.getByRole('status')).toHaveTextContent('Working');
		await expect.element(screen.getByRole('button', { name: 'Disable test-admin' })).toBeDisabled();
		await expect.element(screen.getByRole('button', { name: 'Add user' })).toBeDisabled();
		await expectNoAxeViolations();
	});

	it('shows each error with its own action only', async () => {
		const screen = await renderInMain(UsersScreen, {
			users,
			roles,
			disableError: 'Disable failed.',
			...callbacks()
		});
		await expect.element(screen.getByText('Disable failed.')).toBeVisible();
		await screen.getByRole('button', { name: 'Add user' }).click();
		const create = screen.getByRole('dialog', { name: 'Add user' });
		await expect.element(create).toBeVisible();
		expect(create.getByRole('alert').elements()).toHaveLength(0);
		await screen.rerender({ disableError: undefined, createError: 'Create failed.' });
		await expect.element(create.getByRole('alert')).toHaveTextContent('Create failed.');
		await expectNoAxeViolations();
		await userEvent.keyboard('{Escape}');
		await expect.element(create).not.toBeInTheDocument();
		await expect.element(screen.getByText('Create failed.')).not.toBeInTheDocument();

		await screen.rerender({ createError: undefined, assignError: 'Assign failed.' });
		await expect.element(screen.getByText('Assign failed.')).not.toBeInTheDocument();
		await screen.getByRole('button', { name: 'Edit roles for test-admin' }).click();
		const rolesDialog = screen.getByRole('dialog', { name: 'Roles for test-admin' });
		await expect.element(rolesDialog.getByRole('alert')).toHaveTextContent('Assign failed.');
		await screen.rerender({ assignError: undefined, revokeError: 'Revoke failed.' });
		await expect.element(rolesDialog.getByRole('alert')).toHaveTextContent('Revoke failed.');
		await userEvent.keyboard('{Escape}');

		await screen.rerender({ revokeError: undefined, enableError: 'Enable failed.' });
		await screen.getByRole('button', { name: 'Reset password for test-viewer' }).click();
		const reset = screen.getByRole('dialog', { name: 'Reset password for test-viewer' });
		await expect.element(reset).toBeVisible();
		expect(reset.getByRole('alert').elements()).toHaveLength(0);
	});

	it('shows the lock-out refusal as its own message, where the change was made', async () => {
		const screen = await renderInMain(UsersScreen, {
			users,
			roles,
			lockedOut: true,
			...callbacks()
		});
		const message =
			'That change would leave no one able to manage users. Give another user that permission first.';
		await expect.element(screen.getByRole('alert')).toHaveTextContent(message);
		await expectNoAxeViolations();
		await screen.getByRole('button', { name: 'Edit roles for test-admin' }).click();
		const rolesDialog = screen.getByRole('dialog', { name: 'Roles for test-admin' });
		await expect.element(rolesDialog.getByRole('alert')).toHaveTextContent(message);
		await expectNoAxeViolations();
		await screen.rerender({ lockedOut: false });
		expect(rolesDialog.getByRole('alert').elements()).toHaveLength(0);
	});

	it('a failed create keeps the dialog open with every field; success closes and clears it', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Add user' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Add user' });
		await dialog.getByLabelText('Username').fill('test-new');
		await dialog.getByLabelText('Password', { exact: true }).fill('pass-1');
		await dialog.getByLabelText('Repeat the password').fill('pass-1');
		await dialog.getByRole('checkbox', { name: 'viewer' }).click();
		await dialog.getByRole('button', { name: 'Create user' }).click();
		expect(cb.onCreate).toHaveBeenCalledOnce();

		await screen.rerender({ busy: true });
		await expect.element(dialog.getByRole('button', { name: 'Create user' })).toBeDisabled();
		await screen.rerender({ busy: false, createError: 'That username is taken.' });
		await expect.element(dialog).toBeVisible();
		await expect.element(dialog.getByRole('alert')).toHaveTextContent('That username is taken.');
		await expect.element(dialog.getByLabelText('Username')).toHaveValue('test-new');
		await expect.element(dialog.getByLabelText('Password', { exact: true })).toHaveValue('pass-1');
		await expect.element(dialog.getByLabelText('Repeat the password')).toHaveValue('pass-1');
		await expect.element(dialog.getByRole('checkbox', { name: 'viewer' })).toBeChecked();
		await expectNoAxeViolations();

		await screen.rerender({ createError: undefined, created: true });
		await expect.element(dialog).not.toBeInTheDocument();
		await screen.rerender({ created: false });
		await screen.getByRole('button', { name: 'Add user' }).click();
		const again = screen.getByRole('dialog', { name: 'Add user' });
		await expect.element(again.getByLabelText('Username')).toHaveValue('');
		await expect.element(again.getByLabelText('Password', { exact: true })).toHaveValue('');
		await expect.element(again.getByRole('checkbox', { name: 'viewer' })).not.toBeChecked();
	});

	it('a failed reset keeps the dialog open with both passwords; success closes it', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Reset password for test-viewer' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Reset password for test-viewer' });
		await dialog.getByLabelText('New password').fill('pass-3');
		await dialog.getByLabelText('Repeat the new password').fill('pass-3');
		await dialog.getByRole('button', { name: 'Reset password' }).click();
		expect(cb.onResetPassword).toHaveBeenCalledOnce();

		await screen.rerender({ resetPasswordError: 'The password is too short.' });
		await expect.element(dialog).toBeVisible();
		await expect.element(dialog.getByRole('alert')).toHaveTextContent('The password is too short.');
		await expect.element(dialog.getByLabelText('New password')).toHaveValue('pass-3');
		await expect.element(dialog.getByLabelText('Repeat the new password')).toHaveValue('pass-3');

		await screen.rerender({ resetPasswordError: undefined, passwordReset: true });
		await expect.element(dialog).not.toBeInTheDocument();
	});

	it('a role checkbox follows the users prop, not the click', async () => {
		const cb = callbacks();
		const screen = await renderInMain(UsersScreen, { users, roles, ...cb });
		await screen.getByRole('button', { name: 'Edit roles for test-admin' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Roles for test-admin' });
		const viewer = dialog.getByRole('checkbox', { name: 'viewer' });
		await viewer.click();
		await expect.element(viewer).not.toBeChecked();
		await viewer.click();
		expect(cb.onAssign).toHaveBeenCalledTimes(2);
		expect(cb.onAssign).toHaveBeenNthCalledWith(2, { id: 'u1', role: 'viewer' });
		expect(cb.onRevoke).not.toHaveBeenCalled();

		await screen.rerender({
			users: [{ ...users[0], roles: ['admin', 'viewer'] }, users[1]]
		});
		await expect.element(viewer).toBeChecked();
	});

	it('says so when there are no users', async () => {
		const screen = await renderInMain(UsersScreen, { users: [], roles, ...callbacks() });
		await expect.element(screen.getByText('No users yet.')).toBeVisible();
		await expect.element(screen.getByRole('table')).not.toBeInTheDocument();
		await expectNoAxeViolations();
	});

	it('passwords leave the reset dialog when it closes on success', async () => {
		const screen = await renderInMain(UsersScreen, { users, roles, ...callbacks() });
		const open = () =>
			screen.getByRole('button', { name: 'Reset password for test-viewer' }).click();
		await open();
		const dialog = screen.getByRole('dialog', { name: 'Reset password for test-viewer' });
		await dialog.getByLabelText('New password').fill('pass-3');
		await dialog.getByLabelText('Repeat the new password').fill('pass-3');
		await dialog.getByRole('button', { name: 'Reset password' }).click();
		await screen.rerender({ passwordReset: true });
		await expect.element(dialog).not.toBeInTheDocument();
		await screen.rerender({ passwordReset: false });
		await open();
		await expect.element(dialog.getByLabelText('New password')).toHaveValue('');
		await expect.element(dialog.getByLabelText('Repeat the new password')).toHaveValue('');
		expect(document.body.innerHTML).not.toContain('pass-3');
	});

	for (const how of ['Escape', 'the close button']) {
		it(`passwords leave the add user dialog when it is dismissed with ${how}`, async () => {
			const screen = await renderInMain(UsersScreen, { users, roles, ...callbacks() });
			await screen.getByRole('button', { name: 'Add user' }).click();
			const dialog = screen.getByRole('dialog', { name: 'Add user' });
			await dialog.getByLabelText('Password', { exact: true }).fill('pass-4');
			await dialog.getByLabelText('Repeat the password').fill('pass-4');
			if (how === 'Escape') await userEvent.keyboard('{Escape}');
			else await dialog.getByRole('button', { name: 'Close' }).click();
			await expect.element(dialog).not.toBeInTheDocument();
			await screen.getByRole('button', { name: 'Add user' }).click();
			await expect.element(dialog.getByLabelText('Password', { exact: true })).toHaveValue('');
			await expect.element(dialog.getByLabelText('Repeat the password')).toHaveValue('');
		});
	}
});
