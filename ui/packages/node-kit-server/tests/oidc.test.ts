import { Code } from '@connectrpc/connect';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApiClient, createOidcFlow, safeReturnTo } from '../src/index.js';
import { seal, unseal } from '../src/oidc/seal.js';
import { CLIENT_ID, CLIENT_SECRET, ISSUER, createIssuer } from './stub-issuer.js';
import { INTERNAL_TOKEN, OIDC_TOKEN, SESSION_TOKEN, fakeEvent, startStubApi } from './stub-api.js';

const ORIGIN = 'https://app.example.test';
const APP = 'reports';
const SESSION = `__Host-${APP}_session`;
const TXN = `__Host-${APP}_oidc`;
const SEAL_KEY = 'seal-key-generated-for-the-tests-only-0123';

let stub: Awaited<ReturnType<typeof startStubApi>>;
let api: ReturnType<typeof createApiClient>;
let clock = Date.now();
const now = () => clock;
let issuer = createIssuer(now);

beforeAll(async () => {
	stub = await startStubApi();
	api = createApiClient({ baseUrl: stub.baseUrl, internalToken: INTERNAL_TOKEN, appName: APP });
});
afterAll(() => stub.close());
beforeEach(() => {
	clock = Date.now();
	issuer = createIssuer(now);
	stub.state.oidc = undefined;
	stub.state.seen.length = 0;
	vi.spyOn(console, 'warn').mockImplementation(() => {});
});

const config = {
	issuer: ISSUER,
	clientId: CLIENT_ID,
	clientSecret: CLIENT_SECRET,
	origin: ORIGIN,
	appName: APP,
	sealKey: SEAL_KEY
};
const newFlow = () => createOidcFlow(config, { fetch: issuer.fetch, now });

/** Starts a flow in a browser holding cookies; returns the provider's callback URL and the browser's cookies. */
async function begin(
	flow = newFlow(),
	purpose: 'login' | 'link' = 'login',
	cookies: Record<string, string> = {},
	returnTo?: string
) {
	const start = fakeEvent({ cookies, method: 'POST' });
	const url = await flow.start(start.event, purpose, returnTo);
	expect(url).not.toBeNull();
	const callback = issuer.authorize(url!, ORIGIN);
	return { flow, callback, url: url!, cookies: Object.fromEntries(start.jar) };
}

async function finish(b: {
	flow: ReturnType<typeof newFlow>;
	callback: URL;
	cookies: Record<string, string>;
}) {
	const ev = fakeEvent({ cookies: b.cookies, url: b.callback.href });
	const outcome = await b.flow.callback(ev.event, api);
	return { outcome, ev };
}

const created = () => stub.state.seen.filter((s) => s.procedure === 'CreateOIDCSession');

describe('oidc sign-in', () => {
	it('signs in through the provider and sets the session cookie', async () => {
		const b = await begin(undefined, 'login', {}, '/reports?x=1');
		const q = new URL(b.url).searchParams;
		expect(q.get('code_challenge_method')).toBe('S256');
		expect(q.get('redirect_uri')).toBe(`${ORIGIN}/auth/callback`);
		expect(q.get('scope')).toBe('openid profile groups');
		expect(q.get('prompt')).toBeNull();
		const { outcome, ev } = await finish(b);
		expect(outcome).toEqual({ ok: true, purpose: 'login', to: '/reports?x=1' });
		expect(ev.jar.get(SESSION)).toBe(OIDC_TOKEN);
		expect(ev.jar.has(TXN)).toBe(false);
		expect(created()[0].body).toMatchObject({
			issuer: ISSUER,
			subject: 'sub-ana',
			username: 'ana',
			groups: ['reports-admin'],
			linkSessionToken: ''
		});
		expect(created()[0].headers['x-session-token']).toBeUndefined();
	});

	it('replaces a session the browser already held and ends it at the API', async () => {
		const held = { [SESSION]: SESSION_TOKEN };
		const b = await begin(undefined, 'login', held);
		const { outcome, ev } = await finish({ ...b, cookies: { ...b.cookies, ...held } });
		expect(outcome.ok).toBe(true);
		expect(ev.jar.get(SESSION)).toBe(OIDC_TOKEN);
		const ended = stub.state.seen.filter((s) => s.procedure === 'SignOut');
		expect(ended).toHaveLength(1);
		expect(ended[0].body).toMatchObject({ sessionToken: SESSION_TOKEN });
	});

	it('the transaction cookie is sealed, short-lived and __Host-: no Domain, Path=/, Secure', async () => {
		const start = fakeEvent({ method: 'POST' });
		await newFlow().start(start.event, 'login');
		const set = start.calls.find((c) => c.name === TXN)!;
		expect(set.name).toMatch(/^__Host-/);
		expect(set.opts).toEqual({
			path: '/',
			httpOnly: true,
			secure: true,
			sameSite: 'lax',
			maxAge: 600
		});
		expect(set.value).not.toMatch(/state|nonce|verifier/);
	});

	it('groups come from userinfo when the ID token has none; userinfo must name the same subject', async () => {
		issuer.configure({ idToken: { groupsInToken: false } });
		expect((await finish(await begin())).outcome.ok).toBe(true);
		expect(created()[0].body).toMatchObject({ groups: ['reports-admin'] });
		issuer.configure({ userinfoSub: 'someone-else' });
		const r = await finish(await begin());
		expect(r.outcome).toMatchObject({ ok: false, reason: 'failed' });
		expect(created()).toHaveLength(1);
	});

	it('no groups from the token or userinfo (absent or null) is unknown: refused before the API is asked', async () => {
		for (const groups of [undefined, null]) {
			issuer.configure({ user: { sub: 's', preferredUsername: 'x', groups } });
			const { outcome, ev } = await finish(await begin());
			expect(outcome, `groups ${groups}`).toEqual({
				ok: false,
				purpose: 'login',
				reason: 'no_groups'
			});
			expect(ev.jar.has(SESSION)).toBe(false);
		}
		expect(created()).toHaveLength(0);
	});

	it('an empty groups list is known: the API is asked, and decides', async () => {
		issuer.configure({ user: { sub: 's', preferredUsername: 'x', groups: [] } });
		await finish(await begin());
		expect(created()[0].body).toMatchObject({ groups: [] });
	});

	it('passes every group on; mapping and ignoring them is the API’s', async () => {
		issuer.configure({
			user: { sub: 's', preferredUsername: 'x', groups: ['other-admin', 'reports-reader'] }
		});
		await finish(await begin());
		expect(created()[0].body).toMatchObject({ groups: ['other-admin', 'reports-reader'] });
	});
});

describe('oidc refusals', () => {
	const refused = async (prep: () => void, reason = 'failed') => {
		const b = await begin();
		prep();
		const { outcome, ev } = await finish(b);
		expect(outcome).toMatchObject({ ok: false, reason });
		expect(ev.jar.has(SESSION)).toBe(false);
		expect(created()).toHaveLength(0);
	};

	it('a state mismatch', async () => {
		const b = await begin();
		b.callback.searchParams.set('state', 'forged');
		const { outcome } = await finish(b);
		expect(outcome).toMatchObject({ ok: false, reason: 'retry' });
		expect(created()).toHaveLength(0);
	});

	it('a nonce mismatch', () => refused(() => issuer.configure({ idToken: { nonce: 'other' } })));
	it('a wrong issuer', () =>
		refused(() => issuer.configure({ idToken: { iss: 'https://evil.example.test' } })));
	it('a wrong audience', () =>
		refused(() => issuer.configure({ idToken: { aud: 'other-client' } })));
	it('an audience list without azp, or another azp', async () => {
		await refused(() => issuer.configure({ idToken: { aud: [CLIENT_ID, 'other'] } }));
		await refused(() => issuer.configure({ idToken: { azp: 'other' } }));
	});
	it('an expired ID token', () =>
		refused(() => issuer.configure({ idToken: { expOffsetS: -120 } })));
	it('alg none and HS256', async () => {
		await refused(() => issuer.configure({ idToken: { alg: 'none' } }));
		await refused(() => issuer.configure({ idToken: { alg: 'HS256' } }));
	});
	it('a signature by another key', () =>
		refused(() => issuer.configure({ idToken: { badSignature: true } })));
	it('a provider error', async () => {
		const b = await begin();
		b.callback.searchParams.set('error', 'access_denied');
		expect((await finish(b)).outcome).toMatchObject({ ok: false, reason: 'failed' });
		expect(created()).toHaveLength(0);
	});
	it('discovery naming another issuer, or keys on another host', async () => {
		issuer.configure({ discoveryIssuer: 'https://evil.example.test' });
		expect(await newFlow().start(fakeEvent().event, 'login')).toBeNull();
		issuer.reset();
		issuer.configure({ jwksUri: 'https://evil.example.test/jwks' });
		expect(await newFlow().start(fakeEvent().event, 'login')).toBeNull();
	});

	it('a replayed callback: the transaction is single use', async () => {
		const b = await begin();
		expect((await finish(b)).outcome.ok).toBe(true);
		// The browser lost the cookie at the first callback; a replay with the captured cookie is refused too.
		const replay = await finish(b);
		expect(replay.outcome).toMatchObject({ ok: false, reason: 'retry' });
		expect(created()).toHaveLength(1);
	});

	it('a replayed callback is refused even by a provider that would exchange its code again', async () => {
		issuer.configure({ reusableCodes: true });
		const b = await begin();
		expect((await finish(b)).outcome.ok).toBe(true);
		const replay = await finish(b);
		expect(replay.outcome).toMatchObject({ ok: false, reason: 'retry' });
		expect(replay.ev.jar.has(SESSION)).toBe(false);
		expect(created()).toHaveLength(1);
	});

	it('two sign-ins in one browser: the later replaces the earlier, both end asking to sign in again', async () => {
		const flow = newFlow();
		const first = await begin(flow);
		const second = await begin(flow);
		// One browser holds one transaction cookie: the second start replaced the first's.
		const jar = { ...first.cookies, ...second.cookies };
		const a = await finish({ ...first, cookies: jar });
		expect(a.outcome).toEqual({ ok: false, purpose: 'login', reason: 'retry' });
		const b = await finish({ ...second, cookies: {} });
		expect(b.outcome).toEqual({ ok: false, purpose: null, reason: 'retry' });
		expect(created()).toHaveLength(0);
	});

	it('a callback without the transaction cookie', async () => {
		const b = await begin();
		const { outcome } = await finish({ ...b, cookies: {} });
		expect(outcome).toEqual({ ok: false, purpose: null, reason: 'retry' });
	});

	it('a tampered or foreign transaction cookie', async () => {
		const b = await begin();
		const value = b.cookies[TXN];
		const flipped = value.slice(0, 20) + (value[20] === 'A' ? 'B' : 'A') + value.slice(21);
		expect((await finish({ ...b, cookies: { [TXN]: flipped } })).outcome).toMatchObject({
			ok: false,
			purpose: null
		});
		const foreign = seal('another-seal-key-of-at-least-32-characters', { v: 1 });
		expect((await finish({ ...b, cookies: { [TXN]: foreign } })).outcome).toMatchObject({
			ok: false,
			purpose: null
		});
		// Another app's flow with its own key: same shape, different key.
		const other = createOidcFlow(
			{ ...config, sealKey: 'x'.repeat(40) },
			{ fetch: issuer.fetch, now }
		);
		const theirs = await begin(other);
		expect((await finish({ ...theirs, flow: newFlow() })).outcome).toMatchObject({
			ok: false,
			purpose: null
		});
		expect(created()).toHaveLength(0);
	});

	it('a transaction cookie whose ciphertext was edited is refused, even where it would still decode', async () => {
		const b = await begin(undefined, 'login', {}, '/a');
		const sealed = b.cookies[TXN];
		const text = JSON.stringify(unseal(SEAL_KEY, sealed));
		// AES-GCM encrypts as a stream: one flipped ciphertext bit flips that plaintext bit, here /a to /b.
		const at = 12 + text.indexOf('"returnTo":"/a"') + '"returnTo":"/'.length;
		const raw = Buffer.from(sealed, 'base64url');
		raw[at] ^= 'a'.charCodeAt(0) ^ 'b'.charCodeAt(0);
		const { outcome } = await finish({ ...b, cookies: { [TXN]: raw.toString('base64url') } });
		expect(outcome).toMatchObject({ ok: false, purpose: null });
		expect(created()).toHaveLength(0);
	});

	it('an expired transaction', async () => {
		const b = await begin();
		clock += 601_000;
		expect((await finish(b)).outcome).toMatchObject({ ok: false, purpose: null });
	});

	it('an unknown signing key: one refetch, then no more within a minute', async () => {
		const flow = newFlow();
		expect((await finish(await begin(flow))).outcome.ok).toBe(true);
		expect(issuer.count('/jwks')).toBe(1);
		issuer.configure({ idToken: { kid: 'k-unknown' } });
		// Within a minute of a fetch, an unknown kid fetches nothing.
		expect((await finish(await begin(flow))).outcome).toMatchObject({ ok: false });
		expect(issuer.count('/jwks')).toBe(1);
		clock += 61_000;
		expect((await finish(await begin(flow))).outcome).toMatchObject({ ok: false });
		expect(issuer.count('/jwks')).toBe(2);
		expect((await finish(await begin(flow))).outcome).toMatchObject({ ok: false });
		expect(issuer.count('/jwks')).toBe(2);
		// A rotated key is picked up by the refetch.
		issuer.addKey('k2');
		issuer.configure({ idToken: { kid: 'k2' } });
		clock += 61_000;
		expect((await finish(await begin(flow))).outcome.ok).toBe(true);
		expect(issuer.count('/jwks')).toBe(3);
	});

	it('keys older than 300 s are refetched, and a failed refetch fails closed', async () => {
		const flow = newFlow();
		expect((await finish(await begin(flow))).outcome.ok).toBe(true);
		clock += 301_000;
		issuer.configure({ jwksFails: true });
		expect((await finish(await begin(flow))).outcome).toMatchObject({
			ok: false,
			reason: 'unavailable'
		});
	});
});

describe('API answers', () => {
	for (const [code, reason] of [
		[Code.AlreadyExists, 'link_required'],
		[Code.PermissionDenied, 'no_access'],
		[Code.Unavailable, 'unavailable']
	] as const) {
		it(`${Code[code]} is ${reason} and sets no cookie`, async () => {
			stub.state.oidc = { code };
			const { outcome, ev } = await finish(await begin());
			expect(outcome).toEqual({ ok: false, purpose: 'login', reason });
			expect(ev.jar.has(SESSION)).toBe(false);
		});
	}
});

describe('oidc link', () => {
	const signedIn = { [SESSION]: SESSION_TOKEN };

	it('needs a session to start, and asks the provider for a fresh sign-in', async () => {
		expect(await newFlow().start(fakeEvent().event, 'link')).toBeNull();
		const b = await begin(undefined, 'link', signedIn);
		const q = new URL(b.url).searchParams;
		expect(q.get('prompt')).toBe('login');
		expect(q.get('max_age')).toBe('1');
	});

	it('attaches to the signed-in session and replaces its token', async () => {
		const b = await begin(undefined, 'link', signedIn);
		const { outcome, ev } = await finish({ ...b, cookies: { ...b.cookies, ...signedIn } });
		expect(outcome).toEqual({ ok: true, purpose: 'link', to: '/account' });
		expect(created()[0].body).toMatchObject({ linkSessionToken: SESSION_TOKEN });
		expect(ev.jar.get(SESSION)).toBe(OIDC_TOKEN);
	});

	it('is refused when the browser holds another session than the one that started it', async () => {
		const b = await begin(undefined, 'link', signedIn);
		const other = { [SESSION]: 'R'.repeat(42) + 'A' };
		expect((await finish({ ...b, cookies: { ...b.cookies, ...other } })).outcome).toMatchObject({
			ok: false,
			reason: 'session_ended'
		});
		expect(
			(await finish({ ...(await begin(undefined, 'link', signedIn)), cookies: {} })).outcome
		).toMatchObject({ ok: false });
		expect(created()).toHaveLength(0);
	});

	it('needs a numeric auth_time within the window: absent, non-numeric, stale or future refuse it', async () => {
		const nowS = Math.floor(clock / 1000);
		for (const authTime of [null, 'recent', nowS - 3600, nowS + 3600]) {
			issuer.configure({ idToken: { authTime } });
			const b = await begin(undefined, 'link', signedIn);
			const { outcome, ev } = await finish({ ...b, cookies: { ...b.cookies, ...signedIn } });
			expect(outcome, `auth_time ${authTime}`).toMatchObject({ ok: false, purpose: 'link' });
			expect(ev.jar.get(SESSION)).toBe(SESSION_TOKEN);
		}
		expect(created()).toHaveLength(0);
		issuer.configure({ idToken: { authTime: nowS } });
		const b = await begin(undefined, 'link', signedIn);
		expect((await finish({ ...b, cookies: { ...b.cookies, ...signedIn } })).outcome.ok).toBe(true);
	});

	it('a sign-in, unlike a link, does not need auth_time', async () => {
		issuer.configure({ idToken: { authTime: null } });
		expect((await finish(await begin())).outcome.ok).toBe(true);
	});

	it('maps the API’s refusals', async () => {
		for (const [o, reason] of [
			[{ code: Code.AlreadyExists }, 'already_linked'],
			[{ code: Code.FailedPrecondition, lastManager: true }, 'last_manager'],
			[{ code: Code.Unauthenticated }, 'session_ended']
		] as const) {
			stub.state.oidc = o;
			const b = await begin(undefined, 'link', signedIn);
			expect((await finish({ ...b, cookies: { ...b.cookies, ...signedIn } })).outcome).toEqual({
				ok: false,
				purpose: 'link',
				reason
			});
		}
	});
});

describe('safeReturnTo', () => {
	it('keeps same-origin paths only', () => {
		for (const bad of [
			'https://evil.example',
			'//evil.example/x',
			'/\\evil.example',
			'\\\\evil',
			'javascript:alert(1)',
			'reports',
			'/auth/callback?code=x',
			'/a\nb',
			'',
			null,
			undefined
		]) {
			expect(safeReturnTo(bad, ORIGIN)).toBe('/');
		}
		expect(safeReturnTo('/reports?x=1#y', ORIGIN)).toBe('/reports?x=1#y');
		expect(safeReturnTo('/%2F%2Fevil.example', ORIGIN)).toBe('/%2F%2Fevil.example');
	});
});
