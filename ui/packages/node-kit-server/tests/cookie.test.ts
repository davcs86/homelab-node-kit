import { readFileSync } from 'node:fs';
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

	it('reads exactly the tokens the API issues, as the shared fixture lists them', () => {
		// The same file holds go/session to this format.
		const fixture = JSON.parse(
			readFileSync(new URL('../../../../testdata/session-tokens.json', import.meta.url), 'utf8')
		) as { valid: string[]; invalid: { case: string; token: string }[] };
		expect(fixture.valid.length).toBeGreaterThan(0);
		expect(fixture.invalid.length).toBeGreaterThan(0);
		for (const token of fixture.valid) {
			const { event } = fakeEvent({ cookies: { '__Secure-reports_session': token } });
			expect(sessionCookie.read(event.cookies, 'reports'), token).toBe(token);
		}
		for (const { case: name, token } of fixture.invalid) {
			const { event } = fakeEvent({ cookies: { '__Secure-reports_session': token } });
			expect(sessionCookie.read(event.cookies, 'reports'), name).toBeUndefined();
		}
	});
});
