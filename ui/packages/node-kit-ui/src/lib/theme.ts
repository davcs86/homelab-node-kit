export const THEMES = ['light', 'dark', 'auto'] as const;
export type Theme = (typeof THEMES)[number];

export const THEME_COOKIE = 'nodekit_theme';
const ONE_YEAR = 60 * 60 * 24 * 365;

/** The theme a stored value names; anything else is `auto`. */
export function parseTheme(value: string | null | undefined): Theme {
	return THEMES.find((t) => t === value) ?? 'auto';
}

/** The theme in a `Cookie` header or `document.cookie` string. */
export function readTheme(cookies: string): Theme {
	for (const part of cookies.split(';')) {
		const [name, ...rest] = part.trim().split('=');
		if (name === THEME_COOKIE) return parseTheme(rest.join('='));
	}
	return 'auto';
}

/** A cookie string for `document.cookie`; readable by scripts so the client can switch. */
export function themeCookie(theme: Theme, secure: boolean): string {
	return `${THEME_COOKIE}=${theme}; Path=/; Max-Age=${ONE_YEAR}; SameSite=Lax${secure ? '; Secure' : ''}`;
}

/** Stores the choice and applies it to the page at once. */
export function setTheme(theme: Theme, doc: Document = document): void {
	const valid = parseTheme(theme);
	doc.cookie = themeCookie(valid, doc.location?.protocol === 'https:');
	doc.documentElement.dataset.theme = valid;
}

/** The stored choice. */
export function getTheme(doc: Document = document): Theme {
	return readTheme(doc.cookie);
}
