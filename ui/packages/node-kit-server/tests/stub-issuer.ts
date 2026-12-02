import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

export const ISSUER = 'https://issuer.example.test';
export const CLIENT_ID = 'reports';
export const CLIENT_SECRET = 'client-secret-generated-for-the-tests';

export type IssuerUser = { sub: string; preferredUsername?: string; groups?: string[] | null };

/** What the next ID token gets wrong, and how the issuer behaves. */
export type Behaviour = {
	user: IssuerUser;
	idToken: Partial<{
		iss: string;
		aud: string | string[];
		azp: string;
		expOffsetS: number;
		alg: string;
		kid: string;
		nonce: string;
		authTime: number | string | null;
		badSignature: boolean;
		groupsInToken: boolean;
		typ: string;
	}>;
	userinfoSub?: string;
	/** A provider that wrongly lets a code be exchanged twice: only the relying party then stops a replay. */
	reusableCodes?: boolean;
	jwksFails?: boolean;
	down?: boolean;
	discoveryIssuer?: string;
	jwksUri?: string;
};

const b64u = (v: string | Buffer) => Buffer.from(v).toString('base64url');

/** An OpenID provider answering in process, with keys generated per run. */
export function createIssuer(now: () => number = Date.now) {
	const signing = generateKeyPairSync('rsa', { modulusLength: 2048 });
	const impostor = generateKeyPairSync('rsa', { modulusLength: 2048 });
	const jwk = (kid: string, k: typeof signing) => ({
		...k.publicKey.export({ format: 'jwk' }),
		kid,
		alg: 'RS256',
		use: 'sig'
	});
	let kids = ['k1'];
	const keysByKid = new Map([['k1', signing]]);
	const fresh = (): Behaviour => ({
		user: { sub: 'sub-ana', preferredUsername: 'ana', groups: ['reports-admin'] },
		idToken: {}
	});
	let b = fresh();
	const codes = new Map<
		string,
		{ redirectUri: string; challenge: string; nonce: string; user: IssuerUser; authTime: number }
	>();
	const tokens = new Map<string, IssuerUser>();
	const requests: string[] = [];
	const authorizeLog: URLSearchParams[] = [];
	const nowS = () => Math.floor(now() / 1000);

	const json = (body: unknown, status = 200) =>
		new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

	function idToken(g: { nonce: string; user: IssuerUser; authTime: number }): string {
		const t = b.idToken;
		const alg = t.alg ?? 'RS256';
		const claims: Record<string, unknown> = {
			iss: t.iss ?? ISSUER,
			aud: t.aud ?? CLIENT_ID,
			sub: g.user.sub,
			iat: nowS(),
			exp: nowS() + (t.expOffsetS ?? 300),
			nonce: t.nonce ?? g.nonce
		};
		if (t.azp !== undefined) claims.azp = t.azp;
		const authTime = t.authTime === undefined ? g.authTime : t.authTime;
		if (authTime !== null) claims.auth_time = authTime;
		if (g.user.preferredUsername !== undefined)
			claims.preferred_username = g.user.preferredUsername;
		if (t.groupsInToken !== false && g.user.groups !== undefined) claims.groups = g.user.groups;
		const header = { alg, typ: t.typ ?? 'JWT', kid: t.kid ?? 'k1' };
		const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
		if (alg === 'none') return `${input}.`;
		if (alg === 'HS256')
			return `${input}.${createHmac('sha256', CLIENT_SECRET).update(input).digest('base64url')}`;
		const key = t.badSignature ? impostor : (keysByKid.get(header.kid) ?? impostor);
		return `${input}.${sign('sha256', Buffer.from(input), key.privateKey).toString('base64url')}`;
	}

	async function handle(url: string, init: RequestInit = {}): Promise<Response> {
		const u = new URL(url);
		requests.push(u.pathname);
		if (b.down) return json({ error: 'down' }, 503);
		switch (`${init.method ?? 'GET'} ${u.pathname}`) {
			case 'GET /.well-known/openid-configuration':
				return json({
					issuer: b.discoveryIssuer ?? ISSUER,
					authorization_endpoint: `${ISSUER}/authorize`,
					token_endpoint: `${ISSUER}/token`,
					userinfo_endpoint: `${ISSUER}/userinfo`,
					jwks_uri: b.jwksUri ?? `${ISSUER}/jwks`
				});
			case 'GET /jwks':
				if (b.jwksFails) return json({ error: 'unavailable' }, 503);
				return json({ keys: kids.map((k) => jwk(k, keysByKid.get(k)!)) });
			case 'POST /token': {
				const auth = new Headers(init.headers).get('authorization') ?? '';
				const want = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64');
				if (auth !== `Basic ${want}`) return json({ error: 'invalid_client' }, 401);
				const form = new URLSearchParams(String(init.body));
				const code = form.get('code') ?? '';
				const g = codes.get(code);
				if (!b.reusableCodes) codes.delete(code);
				const verifier = form.get('code_verifier') ?? '';
				if (
					!g ||
					form.get('grant_type') !== 'authorization_code' ||
					form.get('redirect_uri') !== g.redirectUri ||
					createHash('sha256').update(verifier).digest('base64url') !== g.challenge
				) {
					return json({ error: 'invalid_grant' }, 400);
				}
				const access = randomBytes(24).toString('base64url');
				tokens.set(access, g.user);
				return json({
					access_token: access,
					token_type: 'Bearer',
					expires_in: 300,
					id_token: idToken(g)
				});
			}
			case 'GET /userinfo': {
				const auth = new Headers(init.headers).get('authorization') ?? '';
				const user = tokens.get(auth.replace(/^Bearer /, ''));
				if (!user) return json({ error: 'invalid_token' }, 401);
				return json({
					sub: b.userinfoSub ?? user.sub,
					groups: user.groups,
					...(user.preferredUsername === undefined
						? {}
						: { preferred_username: user.preferredUsername })
				});
			}
			default:
				return json({ error: 'not_found' }, 404);
		}
	}

	return {
		fetch: ((input: string | URL | Request, init?: RequestInit) =>
			handle(String(input), init)) as typeof fetch,
		configure(patch: Partial<Behaviour>) {
			b = { ...b, ...patch };
		},
		reset() {
			b = fresh();
			requests.length = 0;
		},
		/** Rotates to a new signing key kid, published alongside the old one. */
		addKey(kid: string) {
			keysByKid.set(kid, generateKeyPairSync('rsa', { modulusLength: 2048 }));
			kids = [...kids, kid];
		},
		count: (path: string) => requests.filter((p) => p === path).length,
		authorizeLog,
		/** The provider's answer to an authorization URL: the callback URL it would redirect the browser to. */
		authorize(authorizationUrl: string, callbackOrigin: string): URL {
			const q = new URL(authorizationUrl).searchParams;
			authorizeLog.push(q);
			const redirectUri = q.get('redirect_uri') ?? '';
			const back = new URL(redirectUri);
			if (back.origin !== callbackOrigin) throw new Error('redirect_uri is not the app');
			const code = randomBytes(24).toString('base64url');
			codes.set(code, {
				redirectUri,
				challenge: q.get('code_challenge') ?? '',
				nonce: q.get('nonce') ?? '',
				user: b.user,
				authTime: nowS()
			});
			back.searchParams.set('code', code);
			back.searchParams.set('state', q.get('state') ?? '');
			return back;
		}
	};
}
