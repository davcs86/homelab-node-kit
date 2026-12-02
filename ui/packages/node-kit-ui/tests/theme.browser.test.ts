import { afterEach, describe, expect, it } from 'vitest';
import {
	getTheme,
	parseTheme,
	readTheme,
	setTheme,
	THEME_COOKIE,
	themeCookie,
	THEMES,
	type Theme
} from '../src/lib/index.js';

const background = () =>
	getComputedStyle(document.documentElement).getPropertyValue('--background').trim();

afterEach(() => {
	document.cookie = `${THEME_COOKIE}=; Path=/; Max-Age=0`;
	delete document.documentElement.dataset.theme;
});

describe('theme', () => {
	it('the theme helper round-trips light, dark and auto', () => {
		for (const theme of THEMES) {
			setTheme(theme);
			expect(getTheme()).toBe(theme);
			expect(readTheme(`other=1; ${themeCookie(theme, false).split(';')[0]}`)).toBe(theme);
			expect(document.documentElement.dataset.theme).toBe(theme);
		}
	});

	it('an unknown or missing value is auto', () => {
		expect(parseTheme('sepia')).toBe('auto');
		expect(parseTheme(undefined)).toBe('auto');
		expect(readTheme('')).toBe('auto');
		expect(getTheme()).toBe('auto');
	});

	it('setTheme stores and applies auto for a value that is not a theme', () => {
		setTheme('sepia; Path=/admin' as Theme);
		expect(document.cookie).toBe(`${THEME_COOKIE}=auto`);
		expect(document.documentElement.dataset.theme).toBe('auto');
	});

	it('the cookie is site-wide, lasts a year, and is Secure on https', () => {
		expect(themeCookie('dark', false)).toBe(
			`${THEME_COOKIE}=dark; Path=/; Max-Age=31536000; SameSite=Lax`
		);
		expect(themeCookie('dark', true)).toMatch(/; Secure$/);
	});

	it('the theme attribute switches the tokens', () => {
		setTheme('light');
		expect(background()).toBe('oklch(1 0 0)');
		setTheme('dark');
		expect(background()).toBe('oklch(0.145 0 0)');
	});
});
