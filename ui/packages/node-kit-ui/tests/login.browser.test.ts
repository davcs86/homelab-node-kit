import { describe, expect, it, vi } from 'vitest';
import { userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-svelte';
import LoginScreen from '../src/lib/screens/LoginScreen.svelte';
import { expectNoAxeViolations } from './axe.js';

describe('LoginScreen', () => {
	it('renders from props and passes axe', async () => {
		const screen = await render(LoginScreen, { appName: 'Reports', onSubmit: () => {} });
		await expect.element(screen.getByRole('heading', { level: 1, name: 'Reports' })).toBeVisible();
		await expect
			.element(screen.getByLabelText('Username'))
			.toHaveAttribute('autocomplete', 'username');
		await expect
			.element(screen.getByLabelText('Password'))
			.toHaveAttribute('autocomplete', 'current-password');
		await expect
			.element(screen.getByRole('button', { name: 'Sign in with SSO' }))
			.not.toBeInTheDocument();
		await expectNoAxeViolations();
	});

	it('submits the credentials through onSubmit, from the keyboard', async () => {
		const onSubmit = vi.fn();
		const screen = await render(LoginScreen, { appName: 'Reports', onSubmit });
		await screen.getByLabelText('Username').fill('test-user');
		await screen.getByLabelText('Password').fill('test-pass');
		await userEvent.keyboard('{Enter}');
		expect(onSubmit).toHaveBeenCalledExactlyOnceWith({
			username: 'test-user',
			password: 'test-pass'
		});
	});
});

describe('LoginScreen states', () => {
	it('shows the error as an alert', async () => {
		const screen = await render(LoginScreen, {
			appName: 'Reports',
			error: 'Wrong username or password.',
			onSubmit: () => {}
		});
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('Wrong username or password.');
		await expectNoAxeViolations();
	});

	it('while busy, the button is disabled and nothing is submitted', async () => {
		const onSubmit = vi.fn();
		const screen = await render(LoginScreen, { appName: 'Reports', busy: true, onSubmit });
		await expect.element(screen.getByRole('button', { name: /Sign in/ })).toBeDisabled();
		await expect.element(screen.getByRole('status')).toHaveTextContent('Signing in');
		await screen.getByLabelText('Username').fill('test-user');
		await screen.getByLabelText('Password').fill('test-pass');
		await userEvent.keyboard('{Enter}');
		expect(onSubmit).not.toHaveBeenCalled();
		await expectNoAxeViolations();
	});

	it('offers SSO when available and reports it through onSso', async () => {
		const onSso = vi.fn();
		const screen = await render(LoginScreen, {
			appName: 'Reports',
			ssoAvailable: true,
			onSubmit: () => {},
			onSso
		});
		await screen.getByRole('button', { name: 'Sign in with SSO' }).click();
		expect(onSso).toHaveBeenCalledOnce();
		await expectNoAxeViolations();
	});
});

describe('LoginScreen without passwords', () => {
	it('shows only the SSO button', async () => {
		const onSso = vi.fn();
		const screen = await render(LoginScreen, {
			appName: 'Reports',
			ssoAvailable: true,
			passwordAvailable: false,
			onSubmit: () => {},
			onSso
		});
		await expect.element(screen.getByLabelText('Password')).not.toBeInTheDocument();
		await expect
			.element(screen.getByRole('button', { name: 'Sign in', exact: true }))
			.not.toBeInTheDocument();
		await screen.getByRole('button', { name: 'Sign in with SSO' }).click();
		expect(onSso).toHaveBeenCalledOnce();
		await expectNoAxeViolations();
	});
});
