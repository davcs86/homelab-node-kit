import { describe, expect, it, vi } from 'vitest';
import AccessTokensScreen from '../src/lib/screens/AccessTokensScreen.svelte';
import { expectNoAxeViolations } from './axe.js';
import { renderInMain } from './render.js';

const tokens = [
	{ id: 't1', name: 'ci', scopes: ['report:read'], expiresAt: '2027-01-31T00:00:00Z' }
];
const scopes = ['report:read', 'report:write'];
const DAY = 24 * 60 * 60;

describe('AccessTokensScreen', () => {
	it('renders the tokens from props and passes axe', async () => {
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			onCreate: () => {},
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await expect
			.element(screen.getByRole('heading', { level: 1, name: 'Access tokens' }))
			.toBeVisible();
		const row = screen.getByRole('row', { name: /ci/ });
		await expect.element(row.getByRole('listitem')).toHaveTextContent('report:read');
		await expect
			.element(row.getByText('Jan 31, 2027'))
			.toHaveAttribute('datetime', '2027-01-31T00:00:00Z');
		await expectNoAxeViolations();
	});

	it('creates a token with a name, scopes and a lifetime in seconds', async () => {
		const onCreate = vi.fn();
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			onCreate,
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await screen.getByLabelText('Name').fill('deploy');
		await screen.getByRole('checkbox', { name: 'report:write' }).click();
		await screen.getByLabelText('Expires after').selectOptions('90 days');
		await screen.getByRole('button', { name: 'Create token' }).click();
		expect(onCreate).toHaveBeenCalledExactlyOnceWith({
			name: 'deploy',
			scopes: ['report:write'],
			ttl: 90 * DAY
		});
	});

	it('revokes a token after confirming', async () => {
		const onRevoke = vi.fn();
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			onCreate: () => {},
			onRevoke,
			onDismissCreated: () => {}
		});
		await screen.getByRole('button', { name: 'Revoke ci' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Revoke ci?' });
		await expectNoAxeViolations();
		expect(onRevoke).not.toHaveBeenCalled();
		await dialog.getByRole('button', { name: 'Revoke' }).click();
		expect(onRevoke).toHaveBeenCalledExactlyOnceWith('t1');
		await expect.element(dialog).toBeVisible();
	});

	it('shows a created token once, offers a copy, and stores it nowhere', async () => {
		const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue();
		const cookiesBefore = document.cookie;
		localStorage.clear();
		sessionStorage.clear();
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			created: { name: 'deploy', token: 'tok-secret-value' },
			onCreate: () => {},
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await expect.element(screen.getByLabelText('New token')).toHaveValue('tok-secret-value');
		await expect.element(screen.getByText(/not shown again/)).toBeVisible();
		await expectNoAxeViolations();
		await screen.getByRole('button', { name: 'Copy the token' }).click();
		expect(writeText).toHaveBeenCalledExactlyOnceWith('tok-secret-value');
		await expect.element(screen.getByText('Copied')).toBeVisible();
		expect(localStorage.length).toBe(0);
		expect(sessionStorage.length).toBe(0);
		expect(document.cookie).toBe(cookiesBefore);

		await screen.rerender({ created: undefined });
		await expect.element(screen.getByLabelText('New token')).not.toBeInTheDocument();
		expect(document.body.innerHTML).not.toContain('tok-secret-value');
	});

	it('a failed copy says so and selects the token for a manual copy', async () => {
		vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValue(new Error('denied'));
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			created: { name: 'deploy', token: 'tok-secret-value' },
			onCreate: () => {},
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await screen.getByRole('button', { name: 'Copy the token' }).click();
		await expect
			.element(screen.getByText('Could not copy. The token is selected; copy it by hand.'))
			.toBeVisible();
		const input = screen.getByLabelText('New token').element() as HTMLInputElement;
		await expect.element(input).toHaveFocus();
		expect(input.value.slice(input.selectionStart!, input.selectionEnd!)).toBe('tok-secret-value');
	});

	it('shows the error and the busy state', async () => {
		const onCreate = vi.fn();
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			createError: 'The token could not be created.',
			onCreate,
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('The token could not be created.');
		await expectNoAxeViolations();

		await screen.rerender({ createError: undefined, busy: true });
		await expect.element(screen.getByRole('button', { name: /Create token/ })).toBeDisabled();
		await expect.element(screen.getByRole('button', { name: 'Revoke ci' })).toBeDisabled();
		await expect.element(screen.getByRole('status')).toHaveTextContent('Working');
		await expectNoAxeViolations();
	});

	it('shows each error with its own action only', async () => {
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			createError: 'Create failed.',
			onCreate: () => {},
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		const form = screen.getByRole('button', { name: 'Create token' }).element().closest('form')!;
		await expect.element(screen.getByRole('alert')).toHaveTextContent('Create failed.');
		expect(screen.getByRole('alert').element().compareDocumentPosition(form)).toBe(
			Node.DOCUMENT_POSITION_FOLLOWING
		);
		await screen.getByRole('button', { name: 'Revoke ci' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Revoke ci?' });
		expect(dialog.getByRole('alert').elements()).toHaveLength(0);
		await screen.rerender({ createError: undefined, revokeError: 'Revoke failed.' });
		await expect.element(dialog.getByRole('alert')).toHaveTextContent('Revoke failed.');
		await expectNoAxeViolations();
	});

	it('a failed create keeps the name and scopes; a created token clears the form', async () => {
		const onCreate = vi.fn();
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			onCreate,
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await screen.getByLabelText('Name').fill('deploy');
		await screen.getByRole('checkbox', { name: 'report:write' }).click();
		await screen.getByRole('button', { name: 'Create token' }).click();
		expect(onCreate).toHaveBeenCalledOnce();

		await screen.rerender({ createError: 'The token could not be created.' });
		await expect.element(screen.getByLabelText('Name')).toHaveValue('deploy');
		await expect.element(screen.getByRole('checkbox', { name: 'report:write' })).toBeChecked();

		await screen.rerender({ createError: undefined, created: { name: 'deploy', token: 'tok-1' } });
		await expect.element(screen.getByLabelText('Name')).toHaveValue('');
		await expect.element(screen.getByRole('checkbox', { name: 'report:write' })).not.toBeChecked();
	});

	it('a failed revoke keeps the dialog open with the error; success closes it', async () => {
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			onCreate: () => {},
			onRevoke: () => {},
			onDismissCreated: () => {}
		});
		await screen.getByRole('button', { name: 'Revoke ci' }).click();
		const dialog = screen.getByRole('dialog', { name: 'Revoke ci?' });
		await dialog.getByRole('button', { name: 'Revoke' }).click();
		await screen.rerender({ revokeError: 'The token could not be revoked.' });
		await expect.element(dialog).toBeVisible();
		await expect
			.element(dialog.getByRole('alert'))
			.toHaveTextContent('The token could not be revoked.');
		await expectNoAxeViolations();
		await screen.rerender({ revokeError: undefined, revoked: true });
		await expect.element(dialog).not.toBeInTheDocument();
	});

	it('the created token stays until the user says Done', async () => {
		const onDismissCreated = vi.fn();
		const screen = await renderInMain(AccessTokensScreen, {
			tokens,
			scopes,
			created: { name: 'deploy', token: 'tok-1' },
			onCreate: () => {},
			onRevoke: () => {},
			onDismissCreated
		});
		await screen.getByRole('button', { name: 'Done' }).click();
		expect(onDismissCreated).toHaveBeenCalledOnce();
		await expect.element(screen.getByLabelText('New token')).toHaveValue('tok-1');
	});
});
