import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-svelte';
import { FormErrorSummary, Spinner, toast } from '../src/lib/index.js';
import { expectNoAxeViolations } from './axe.js';
import AlertHarness from './fixtures/AlertHarness.svelte';
import AppShellHarness from './fixtures/AppShellHarness.svelte';
import BadgesHarness from './fixtures/BadgesHarness.svelte';
import ButtonsHarness from './fixtures/ButtonsHarness.svelte';
import CardHarness from './fixtures/CardHarness.svelte';
import DialogHarness from './fixtures/DialogHarness.svelte';
import FieldHarness from './fixtures/FieldHarness.svelte';
import LabelHarness from './fixtures/LabelHarness.svelte';
import PageHeaderHarness from './fixtures/PageHeaderHarness.svelte';
import TableHarness from './fixtures/TableHarness.svelte';
import ToasterHarness from './fixtures/ToasterHarness.svelte';
import { renderInMain } from './render.js';

const token = (name: string) =>
	getComputedStyle(document.documentElement).getPropertyValue(name).trim();

describe('Button', () => {
	it('renders each variant from tokens, clicks, and disables', async () => {
		const onclick = vi.fn();
		const screen = await renderInMain(ButtonsHarness, { onclick });
		const primary = screen.getByRole('button', { name: 'Primary' });
		expect(getComputedStyle(primary.element()).backgroundColor).toBe(token('--primary'));
		expect(getComputedStyle(primary.element()).height).toBe('44px');
		await primary.click();
		expect(onclick).toHaveBeenCalledOnce();
		const destructive = screen.getByRole('button', { name: 'Delete' }).element();
		expect(getComputedStyle(destructive).backgroundColor).toBe(token('--destructive'));
		await expect
			.element(screen.getByRole('link', { name: 'Docs' }))
			.toHaveAttribute('href', '/docs');
		await expectNoAxeViolations('component');

		await screen.rerender({ disabled: true });
		await expect.element(primary).toBeDisabled();
		const docs = screen.getByRole('link', { name: 'Docs' });
		await expect.element(docs).toHaveAttribute('aria-disabled', 'true');
		await expect.element(docs).not.toHaveAttribute('href');
	});
});

describe('Input and Label', () => {
	it('the label names the input, the value binds, and the invalid and disabled states render', async () => {
		const screen = await renderInMain(LabelHarness, {});
		const input = screen.getByLabelText('Name');
		await expect.element(input).toHaveValue('first');
		await input.fill('second');
		await expect.element(screen.getByText('second')).toBeVisible();
		await expectNoAxeViolations('component');

		await screen.rerender({ invalid: true, disabled: true });
		await expect.element(input).toHaveAttribute('aria-invalid', 'true');
		await expect.element(input).toBeDisabled();
		expect(getComputedStyle(input.element()).borderColor).toBe(token('--destructive'));
	});
});

describe('Field', () => {
	it('ties the label, the hint and the error to the control', async () => {
		const screen = await renderInMain(FieldHarness, { hint: 'We never share it.' });
		const input = screen.getByLabelText('Email');
		await expect.element(input).toHaveAccessibleDescription('We never share it.');
		await expect.element(input).not.toHaveAttribute('aria-invalid');
		await expectNoAxeViolations('component');

		await screen.rerender({ error: 'Enter an email address.' });
		await expect.element(input).toHaveAttribute('aria-invalid', 'true');
		await expect
			.element(input)
			.toHaveAccessibleDescription('We never share it. Enter an email address.');
		await expect
			.element(screen.getByText('Enter an email address.'))
			.toHaveAttribute('aria-live', 'polite');
		await expectNoAxeViolations('component');
	});
});

describe('FormErrorSummary', () => {
	it('renders nothing without errors', async () => {
		const screen = await renderInMain(FormErrorSummary, { errors: [] });
		expect(screen.container.querySelector('[data-slot="form-error-summary"]')).toBeNull();
	});

	it('announces the errors, takes focus and links each to its field', async () => {
		const screen = await renderInMain(FormErrorSummary, {
			errors: [
				{ field: 'email', message: 'Enter an email address.' },
				{ message: 'Try again later.' }
			]
		});
		const summary = screen.getByRole('alert', { name: 'There is a problem' });
		await expect.element(summary).toHaveFocus();
		await expect
			.element(screen.getByRole('link', { name: 'Enter an email address.' }))
			.toHaveAttribute('href', '#email');
		await expect.element(screen.getByText('Try again later.')).toBeVisible();
		await expectNoAxeViolations('component');
	});
});

describe('Card', () => {
	it('renders a titled card', async () => {
		const screen = await renderInMain(CardHarness, {});
		await expect.element(screen.getByRole('heading', { level: 2, name: 'Billing' })).toBeVisible();
		await expect.element(screen.getByText('Your plan')).toBeVisible();
		await expectNoAxeViolations('component');
	});
});

describe('Dialog', () => {
	it('opens from its trigger, is named by its title, closes on Escape and returns focus', async () => {
		const screen = await renderInMain(DialogHarness, {});
		const trigger = screen.getByRole('button', { name: 'Open' });
		await trigger.click();
		const dialog = page.getByRole('dialog', { name: 'Settings' });
		await expect.element(dialog).toBeVisible();
		await expect.element(dialog).toHaveAccessibleDescription('Change your settings.');
		await expect.element(dialog.getByRole('button', { name: 'Close' })).toBeVisible();
		await expectNoAxeViolations('component');
		await userEvent.keyboard('{Escape}');
		await expect.element(dialog).not.toBeInTheDocument();
		await expect.element(trigger).toHaveFocus();
	});
});

describe('Table', () => {
	it('is a named, keyboard-scrollable region with column headers', async () => {
		const screen = await renderInMain(TableHarness, {});
		const region = screen.getByRole('region', { name: 'Fruit' });
		await expect.element(region).toHaveAttribute('tabindex', '0');
		await expect.element(screen.getByRole('table', { name: 'Fruit in stock' })).toBeVisible();
		await expect
			.element(screen.getByRole('columnheader', { name: 'Count' }))
			.toHaveAttribute('scope', 'col');
		await expect.element(screen.getByRole('cell', { name: 'Apple' })).toBeVisible();
		await expectNoAxeViolations('component');
	});
});

describe('Badge', () => {
	it('renders each variant', async () => {
		const screen = await renderInMain(BadgesHarness, {});
		for (const name of ['Default', 'Secondary', 'Outline', 'Destructive']) {
			await expect.element(screen.getByText(name)).toBeVisible();
		}
		await expectNoAxeViolations('component');
	});
});

describe('Alert', () => {
	it('a default alert is a status, a destructive one an alert', async () => {
		const screen = await renderInMain(AlertHarness, {});
		await expect
			.element(screen.getByRole('status'))
			.toHaveTextContent('Heads up Something happened.');
		await expectNoAxeViolations('component');
		await screen.rerender({ variant: 'destructive' });
		await expect
			.element(screen.getByRole('alert'))
			.toHaveTextContent('Heads up Something happened.');
		await expectNoAxeViolations('component');
	});
});

describe('Spinner', () => {
	it('is a labelled status', async () => {
		const screen = await renderInMain(Spinner, { label: 'Loading reports' });
		await expect.element(screen.getByRole('status')).toHaveTextContent('Loading reports');
		await expectNoAxeViolations('component');
	});
});

describe('Toaster', () => {
	it('shows a toast', async () => {
		await render(ToasterHarness);
		toast.success('Saved');
		await expect.element(page.getByText('Saved')).toBeVisible();
		await expectNoAxeViolations('component');
		toast.dismiss();
	});
});

describe('PageHeader', () => {
	it('renders the title, the description and the actions', async () => {
		const screen = await renderInMain(PageHeaderHarness, {});
		await expect.element(screen.getByRole('heading', { level: 1, name: 'Reports' })).toBeVisible();
		await expect.element(screen.getByText('Every report')).toBeVisible();
		await expect.element(screen.getByRole('button', { name: 'New report' })).toBeVisible();
		await expectNoAxeViolations('component');
	});
});

describe('AppShell', () => {
	it('without a user: the app name, the navigation and the content, no user menu', async () => {
		const screen = await render(AppShellHarness, {});
		await expect
			.element(screen.getByRole('link', { name: 'Reports' }).first())
			.toHaveAttribute('href', '/');
		await expect
			.element(
				screen.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Reports' })
			)
			.toBeVisible();
		await expect.element(screen.getByRole('main')).toHaveTextContent('Page body');
		await expect
			.element(screen.getByRole('button', { name: /Account menu/ }))
			.not.toBeInTheDocument();
		await expectNoAxeViolations('component');
	});

	it('the skip link moves to the content', async () => {
		const screen = await render(AppShellHarness, {});
		await userEvent.tab();
		const skip = screen.getByRole('link', { name: 'Skip to content' });
		await expect.element(skip).toHaveFocus();
		await expect.element(skip).toHaveAttribute('href', '#main');
	});

	it('the user menu opens from the keyboard and signs out', async () => {
		const onSignOut = vi.fn();
		const screen = await render(AppShellHarness, { user: { username: 'test-user' }, onSignOut });
		const trigger = screen.getByRole('button', { name: 'Account menu for test-user' });
		trigger.element().focus();
		await userEvent.keyboard('{Enter}');
		const item = page.getByRole('menuitem', { name: 'Sign out' });
		await expect.element(item).toBeVisible();
		await expectNoAxeViolations('component');
		await userEvent.keyboard('{Enter}');
		expect(onSignOut).toHaveBeenCalledOnce();
	});
});
