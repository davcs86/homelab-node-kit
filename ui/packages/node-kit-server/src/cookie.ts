import type { Cookies } from '@sveltejs/kit';

const ATTRIBUTES = { path: '/', httpOnly: true, secure: true, sameSite: 'lax' } as const;

/** The session cookie, `__Secure-<appName>_session`; it expires when the API's session does. */
export const sessionCookie = {
	name(appName: string): string {
		return `__Secure-${appName}_session`;
	},
	set(cookies: Cookies, token: string, expiresAt: Date, appName: string): void {
		cookies.set(sessionCookie.name(appName), token, { ...ATTRIBUTES, expires: expiresAt });
	},
	read(cookies: Cookies, appName: string): string | undefined {
		return cookies.get(sessionCookie.name(appName)) || undefined;
	},
	clear(cookies: Cookies, appName: string): void {
		cookies.delete(sessionCookie.name(appName), { ...ATTRIBUTES });
	}
};
