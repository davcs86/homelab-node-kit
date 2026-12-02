import { Code } from '@connectrpc/connect';
import { isHttpError, type RequestEvent } from '@sveltejs/kit';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { auth, createApiClient, sessionHandle } from '../src/index.js';
import {
	CLIENT_ADDRESS,
	DOWN_URL,
	EXPIRES_AT,
	INTERNAL_TOKEN,
	PASSWORD,
	OTHER_TOKEN,
	SESSION_TOKEN,
	USER,
	USERNAME,
	fakeEvent,
	startStubApi
} from './stub-api.js';

const COOKIE = '__Secure-reports_session';
let stub: Awaited<ReturnType<typeof startStubApi>>;
let api: ReturnType<typeof createApiClient>;
const down = createApiClient({
	baseUrl: DOWN_URL,
	internalToken: INTERNAL_TOKEN,
	appName: 'reports'
});

beforeAll(async () => {
	stub = await startStubApi();
	api = createApiClient({
		baseUrl: stub.baseUrl,
		internalToken: INTERNAL_TOKEN,
		appName: 'reports'
	});
});
afterAll(() => stub.close());
beforeEach(() => {
	stub.state.fail = undefined;
});

const signedIn = () => fakeEvent({ cookies: { [COOKIE]: SESSION_TOKEN } });

describe('auth', () => {
	it('signIn sets the cookie and returns the user', async () => {
		const { event, calls } = fakeEvent();
		const user = await auth.signIn(event, api, { username: USERNAME, password: PASSWORD });
		expect(user.id).toBe(USER.id);
		expect(stub.state.seen.at(-1)!.body).toMatchObject({ clientAddress: CLIENT_ADDRESS });
		expect(stub.state.seen.at(-1)!.headers['x-session-token']).toBeUndefined();
		expect(calls).toEqual([
			{
				op: 'set',
				name: COOKIE,
				value: SESSION_TOKEN,
				opts: { path: '/', httpOnly: true, secure: true, sameSite: 'lax', expires: EXPIRES_AT }
			}
		]);
	});

	it('a failed sign-in exposes a status and a fixed text only', async () => {
		const { event, calls } = fakeEvent();
		const wrong = await auth
			.signIn(event, api, { username: USERNAME, password: 'wrong' })
			.catch((e) => e);
		expect(isHttpError(wrong, 401)).toBe(true);
		expect(wrong.body.message).not.toContain('invalid username');

		stub.state.fail = Code.ResourceExhausted;
		const limited = await auth
			.signIn(event, api, { username: USERNAME, password: PASSWORD })
			.catch((e) => e);
		expect(isHttpError(limited, 429)).toBe(true);
		expect(limited.body.message).not.toContain('secret internal detail');
		expect(calls).toEqual([]);
	});

	it('signOut revokes the session and clears the cookie', async () => {
		const { event, jar } = signedIn();
		await auth.signOut(event, api);
		expect(stub.state.seen.at(-1)).toMatchObject({
			procedure: 'SignOut',
			body: { sessionToken: SESSION_TOKEN }
		});
		expect(jar.has(COOKIE)).toBe(false);
	});

	it('signOut forwards the client address and no session token', async () => {
		const { event } = signedIn();
		await auth.signOut(event, api);
		const seen = stub.state.seen.at(-1)!;
		expect(seen.procedure).toBe('SignOut');
		expect(seen.headers['x-client-address']).toEqual([CLIENT_ADDRESS]);
		expect(seen.headers['x-session-token']).toBeUndefined();
	});

	it('signOut clears the cookie even when the API is down', async () => {
		const { event, jar, calls } = signedIn();
		await auth.signOut(event, down);
		expect(jar.has(COOKIE)).toBe(false);
		expect(calls.map((c) => c.op)).toEqual(['delete']);
	});

	it('currentUser returns the user for a valid session', async () => {
		const user = await auth.currentUser(signedIn().event, api);
		expect(user?.username).toBe(USERNAME);
	});

	it('currentUser clears the cookie on unauthenticated', async () => {
		const { event, jar } = fakeEvent({ cookies: { [COOKIE]: OTHER_TOKEN } });
		expect(await auth.currentUser(event, api)).toBeNull();
		expect(jar.has(COOKIE)).toBe(false);
	});

	it('currentUser keeps the cookie and throws 503 when the API is unavailable', async () => {
		for (const [client, fail] of [
			[down, undefined],
			[api, Code.Unavailable]
		] as const) {
			stub.state.fail = fail;
			const { event, jar } = signedIn();
			const err = await auth.currentUser(event, client).catch((e) => e);
			expect(isHttpError(err, 503)).toBe(true);
			expect(jar.get(COOKIE)).toBe(SESSION_TOKEN);
		}
	});

	it('currentUser treats a malformed cookie as no session, asks nothing and clears it', async () => {
		for (const value of [
			`${SESSION_TOKEN}\r\nx`,
			`${SESSION_TOKEN.slice(1)}é`,
			`${SESSION_TOKEN.slice(1)} `
		]) {
			const before = stub.state.seen.length;
			const { event, jar } = fakeEvent({ cookies: { [COOKIE]: value } });
			expect(await auth.currentUser(event, api)).toBeNull();
			expect(stub.state.seen.length).toBe(before);
			expect(jar.has(COOKIE)).toBe(false);
		}
	});

	it('currentUser returns null without a cookie and asks nothing', async () => {
		const before = stub.state.seen.length;
		expect(await auth.currentUser(fakeEvent().event, api)).toBeNull();
		expect(stub.state.seen.length).toBe(before);
	});
});

describe('sessionHandle', () => {
	it('puts the user in locals, asking the API once and only when read', async () => {
		const { event } = signedIn();
		const before = stub.state.seen.length;
		const resolve = async (e: RequestEvent) => {
			expect(stub.state.seen.length).toBe(before);
			const [a, b] = await Promise.all([e.locals.user, e.locals.user]);
			expect(a?.id).toBe(USER.id);
			expect(b).toBe(a);
			return new Response('ok');
		};
		await sessionHandle(api)({ event, resolve });
		expect(stub.state.seen.length).toBe(before + 1);
	});
});
