import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApiClient } from '../src/index.js';
import {
	CLIENT_ADDRESS,
	INTERNAL_TOKEN,
	SESSION_TOKEN,
	fakeEvent,
	startStubApi
} from './stub-api.js';

let stub: Awaited<ReturnType<typeof startStubApi>>;
beforeAll(async () => {
	stub = await startStubApi();
});
afterAll(() => stub.close());

describe('createApiClient', () => {
	it('api client sends the internal token, the session token and the client address', async () => {
		const api = createApiClient({
			baseUrl: `${stub.baseUrl}/`,
			internalToken: INTERNAL_TOKEN,
			appName: 'reports'
		});
		await api.session.signOut({ sessionToken: 'x' });
		const plain = stub.state.seen.at(-1)!;
		expect(plain.headers['authorization']).toEqual([`Bearer ${INTERNAL_TOKEN}`]);
		expect(plain.headers['x-session-token']).toBeUndefined();

		const { event } = fakeEvent({ cookies: { '__Secure-reports_session': SESSION_TOKEN } });
		await api.forRequest(event).session.whoAmI({}, { headers: { 'x-session-token': 'forged' } });
		const scoped = stub.state.seen.at(-1)!;
		expect(scoped.procedure).toBe('WhoAmI');
		expect(scoped.headers['authorization']).toEqual([`Bearer ${INTERNAL_TOKEN}`]);
		expect(scoped.headers['x-session-token']).toEqual([SESSION_TOKEN]);
		expect(scoped.headers['x-client-address']).toEqual([CLIENT_ADDRESS]);
	});

	it('sends no session header when the browser has no session cookie', async () => {
		const api = createApiClient({
			baseUrl: stub.baseUrl,
			internalToken: INTERNAL_TOKEN,
			appName: 'reports'
		});
		await api.forRequest(fakeEvent().event).session.signOut({ sessionToken: 'x' });
		const seen = stub.state.seen.at(-1)!;
		expect(seen.headers['x-session-token']).toBeUndefined();
		expect(seen.headers['x-client-address']).toEqual([CLIENT_ADDRESS]);
	});

	it('uses the fetch it is given', async () => {
		const urls: string[] = [];
		const api = createApiClient({
			baseUrl: stub.baseUrl,
			internalToken: INTERNAL_TOKEN,
			appName: 'reports',
			fetch: (input, init) => {
				urls.push(String(input));
				return fetch(input, init);
			}
		});
		await api.session.signOut({ sessionToken: 'x' });
		expect(urls).toEqual([`${stub.baseUrl}/nodekit.identity.v1.SessionService/SignOut`]);
	});
});
