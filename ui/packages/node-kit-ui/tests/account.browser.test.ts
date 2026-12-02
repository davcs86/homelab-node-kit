import { describe, expect, it, vi } from 'vitest';
import AccountScreen from '../src/lib/screens/AccountScreen.svelte';
import { expectNoAxeViolations } from './axe.js';
import { renderInMain } from './render.js';

const user = { username: 'test-user', roles: ['admin', 'viewer'] };

async function fillPasswords(
	screen: Awaited<ReturnType<typeof renderInMain>>,
	current: string,
	next: string,
	repeat: string
) {
	await screen.getByLabelText('Current password').fill(current);
	await screen.getByLabelText('New password').fill(next);
	await screen.getByLabelText('Repeat the new password').fill(repeat);
	await screen.getByRole('button', { name: 'Change password' }).click();
}

describe('AccountScreen', () => {
	it('renders the user and roles from props and passes axe', async () => {
		const screen = await renderInMain(AccountScreen, { user, onChangePassword: () => {} });
		await expect.element(screen.getByRole('heading', { level: 1, name: 'Account' })).toBeVisible();
		await expect.element(screen.getByText('Signed in as test-user')).toBeVisible();
		const roles = screen.getByRole('list', { name: 'Roles' }).getByRole('listitem');
		expect(roles.elements().map((el) => el.textContent?.trim())).toEqual(['admin', 'viewer']);
		await expect
			.element(screen.getByLabelText('Current password'))
			.toHaveAttribute('autocomplete', 'current-password');
		await expect
			.element(screen.getByLabelText('New password'))
			.toHaveAttribute('autocomplete', 'new-password');
		await expect
			.element(screen.getByLabelText('Repeat the new password'))
			.toHaveAttribute('autocomplete', 'new-password');
		await expectNoAxeViolations();
	});

	it('submits current and next through onChangePassword', async () => {
		const onChangePassword = vi.fn();
		const screen = await renderInMain(AccountScreen, { user, onChangePassword });
		await fillPasswords(screen, 'old-pass', 'new-pass-1', 'new-pass-1');
		expect(onChangePassword).toHaveBeenCalledExactlyOnceWith({
			current: 'old-pass',
			next: 'new-pass-1'
		});
	});

	it('a mismatched repeat is an error on that field, announced, and nothing is submitted', async () => {
		const onChangePassword = vi.fn();
		const screen = await renderInMain(AccountScreen, { user, onChangePassword });
		await fillPasswords(screen, 'old-pass', 'new-pass-1', 'new-pass-2');
		expect(onChangePassword).not.toHaveBeenCalled();
		const repeat = screen.getByLabelText('Repeat the new password');
		await expect.element(repeat).toHaveAttribute('aria-invalid', 'true');
		await expect.element(repeat).toHaveAccessibleDescription('The two new passwords do not match.');
		const message = screen.getByText('The two new passwords do not match.');
		await expect.element(message).toHaveAttribute('aria-live', 'polite');
		await expectNoAxeViolations();
	});

	it('shows the error, the saved and the busy states', async () => {
		const screen = await renderInMain(AccountScreen, {
			user,
			error: 'The current password is wrong.',
			onChangePassword: () => {}
		});
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('The current password is wrong.');
		await expectNoAxeViolations();

		await screen.rerender({ error: undefined, saved: true });
		await expect
			.element(screen.getByRole('status'))
			.toHaveTextContent('Your password has been changed.');
		await expectNoAxeViolations();

		await screen.rerender({ saved: false, busy: true });
		await expect.element(screen.getByRole('button', { name: /Change password/ })).toBeDisabled();
		await expect.element(screen.getByRole('status')).toHaveTextContent('Saving');
	});

	it('a saved change clears the password fields', async () => {
		const screen = await renderInMain(AccountScreen, { user, onChangePassword: () => {} });
		await fillPasswords(screen, 'old-pass', 'new-pass-1', 'new-pass-1');
		await screen.rerender({ saved: true });
		await expect.element(screen.getByLabelText('Current password')).toHaveValue('');
		await expect.element(screen.getByLabelText('New password')).toHaveValue('');
	});
});

describe('AccountScreen single sign-on', () => {
	it('offers linking through onLinkSso and reports its outcome through props', async () => {
		const onLinkSso = vi.fn();
		const screen = await renderInMain(AccountScreen, {
			user,
			onChangePassword: () => {},
			ssoLinkAvailable: true,
			onLinkSso
		});
		await screen.getByRole('button', { name: 'Link single sign-on' }).click();
		expect(onLinkSso).toHaveBeenCalledOnce();
		await expectNoAxeViolations();
		await screen.rerender({ ssoLinked: true });
		await expect
			.element(screen.getByText('Your account is linked to single sign-on.'))
			.toBeVisible();
		await screen.rerender({ ssoLinked: false, ssoLinkError: 'This account is already linked.' });
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('This account is already linked.');
	});

	it('hides linking unless offered, and the password card when there is no password', async () => {
		const screen = await renderInMain(AccountScreen, {
			user,
			onChangePassword: () => {},
			passwordChange: false
		});
		await expect
			.element(screen.getByRole('button', { name: 'Link single sign-on' }))
			.not.toBeInTheDocument();
		await expect.element(screen.getByLabelText('Current password')).not.toBeInTheDocument();
		await expectNoAxeViolations();
	});
});
