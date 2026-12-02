import type { Cookies } from '@sveltejs/kit';

const ATTRIBUTES = { path: '/', httpOnly: true, secure: true, sameSite: 'lax' } as const;
// Twin of go/session's token: 32 bytes, base64url without padding; testdata/session-tokens.json holds both.
const SESSION_TOKEN = /^[A-Za-z0-9_-]{43}$/;

/** The session cookie, `__Secure-<appName>_session`; it expires when the API's session does. */
export const sessionCookie = {
	name(appName: string): string {
		return `__Secure-${appName}_session`;
	},
	set(cookies: Cookies, token: string, expiresAt: Date, appName: string): void {
		cookies.set(sessionCookie.name(appName), token, { ...ATTRIBUTES, expires: expiresAt });
	},
	/** The session token, or undefined when the cookie is absent or not a session token. */
	read(cookies: Cookies, appName: string): string | undefined {
		const value = cookies.get(sessionCookie.name(appName));
		return value !== undefined && SESSION_TOKEN.test(value) ? value : undefined;
	},
	clear(cookies: Cookies, appName: string): void {
		cookies.delete(sessionCookie.name(appName), { ...ATTRIBUTES });
	}
};
