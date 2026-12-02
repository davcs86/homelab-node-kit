import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Code, ConnectError } from '@connectrpc/connect';
import { createApiClient, lastManagerRefused } from '../src/index.js';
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

	it('forService sends the client address and never a session', async () => {
		const api = createApiClient({
			baseUrl: stub.baseUrl,
			internalToken: INTERNAL_TOKEN,
			appName: 'reports'
		});
		const { event } = fakeEvent({ cookies: { '__Secure-reports_session': SESSION_TOKEN } });
		await api.forService(event).session.signOut({ sessionToken: 'x' });
		const seen = stub.state.seen.at(-1)!;
		expect(seen.headers['authorization']).toEqual([`Bearer ${INTERNAL_TOKEN}`]);
		expect(seen.headers['x-client-address']).toEqual([CLIENT_ADDRESS]);
		expect(seen.headers['x-session-token']).toBeUndefined();
	});

	it('has clients for the admin and access-token services', async () => {
		const api = createApiClient({
			baseUrl: stub.baseUrl,
			internalToken: INTERNAL_TOKEN,
			appName: 'reports'
		});
		const { event } = fakeEvent({ cookies: { '__Secure-reports_session': SESSION_TOKEN } });
		const clients = api.forRequest(event);
		expect((await clients.admin.listRoles({})).roles.map((r) => r.name)).toEqual(['admin']);
		expect(stub.state.seen.at(-1)!.headers['x-session-token']).toEqual([SESSION_TOKEN]);
		expect((await clients.accessTokens.listTokens({})).grantableScopes).toEqual(['items.read']);
	});

	it('lastManagerRefused recognises the lock-out refusal only', async () => {
		const api = createApiClient({
			baseUrl: stub.baseUrl,
			internalToken: INTERNAL_TOKEN,
			appName: 'reports'
		});
		const refused = await api.admin
			.setUserDisabled({ userId: 'u1', disabled: true })
			.catch((e) => e);
		expect(lastManagerRefused(refused)).toBe(true);
		expect(lastManagerRefused(new ConnectError('x', Code.FailedPrecondition))).toBe(false);
		expect(lastManagerRefused(new Error('x'))).toBe(false);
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
