import { describe, expect, it } from 'vitest';
import { sessionCookie } from '../src/index.js';
import { SESSION_TOKEN as TOKEN, fakeEvent } from './stub-api.js';

describe('sessionCookie', () => {
	it('session cookie attributes', () => {
		const { event, calls } = fakeEvent();
		const expires = new Date('2030-01-02T03:04:05Z');
		expect(sessionCookie.name('reports')).toBe('__Secure-reports_session');

		sessionCookie.set(event.cookies, TOKEN, expires, 'reports');
		expect(calls[0]).toEqual({
			op: 'set',
			name: '__Secure-reports_session',
			value: TOKEN,
			opts: { path: '/', httpOnly: true, secure: true, sameSite: 'lax', expires }
		});
		expect(sessionCookie.read(event.cookies, 'reports')).toBe(TOKEN);

		sessionCookie.clear(event.cookies, 'reports');
		expect(calls[1]).toEqual({
			op: 'delete',
			name: '__Secure-reports_session',
			opts: { path: '/', httpOnly: true, secure: true, sameSite: 'lax' }
		});
		expect(sessionCookie.read(event.cookies, 'reports')).toBeUndefined();
	});

	it('reads a value outside the session-token shape as no session', () => {
		for (const value of [`${TOKEN}\r\nx`, `${TOKEN.slice(1)}é`, `${TOKEN.slice(1)} `, 'short']) {
			const { event } = fakeEvent({ cookies: { '__Secure-reports_session': value } });
			expect(sessionCookie.read(event.cookies, 'reports')).toBeUndefined();
		}
	});
});
