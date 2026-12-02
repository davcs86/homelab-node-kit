import {
	createHash,
	createPublicKey,
	randomBytes,
	timingSafeEqual,
	verify,
	type KeyObject
} from 'node:crypto';

/** The relying party's settings; every value comes from the environment. */
export type OidcConfig = {
	/** The provider, https with no trailing slash; plain http only on a loopback host. */
	issuer: string;
	clientId: string;
	clientSecret: string;
	/** The UI's origin: the redirect URI is `<origin>/auth/callback`. */
	origin: string;
	/** Scopes asked for; default `openid profile groups`. */
	scopes?: string;
};

export type Purpose = 'login' | 'link';

/** What a sign-in at the provider proved. */
export type Proven = { issuer: string; subject: string; username: string; groups: string[] };

/** Why a callback was refused: an enumerated code, never a value from the request. */
export type RefusalCode =
	| 'discovery'
	| 'idp_error'
	| 'state'
	| 'exchange'
	| 'jwks'
	| 'id_token'
	| 'auth_time'
	| 'userinfo'
	| 'no_groups'
	| 'claims';

export type Started = { url: string; state: string; nonce: string; verifier: string };

export type RelyingParty = {
	start(purpose: Purpose): Promise<Started | null>;
	finish(
		callback: URL,
		txn: { purpose: Purpose; state: string; nonce: string; verifier: string; startedAt: number }
	): Promise<{ ok: true; proven: Proven } | { ok: false; code: RefusalCode }>;
};

export const CALLBACK_PATH = '/auth/callback';
// Keys older than 300 s are never used (fail closed); an unknown kid refetches at most once a minute.
const KEYS_MAX_AGE_MS = 300_000;
const REFETCH_MIN_MS = 60_000;
const TIMEOUT_MS = 5000;
const MAX_BODY_BYTES = 64 << 10;
const CLOCK_SKEW_S = 60;
const AUTH_TIME_SKEW_S = 30;
const MIN_RSA_BITS = 2048;
export const MAX_GROUPS = 256;
const MAX_CLAIM_BYTES = 255;

type Discovery = {
	authorization: string;
	token: string;
	jwks: string;
	userinfo: string | null;
};

type Deps = { fetch?: typeof globalThis.fetch; now?: () => number };

const b64url = (b: Buffer) => b.toString('base64url');

/** Constant time; unequal lengths are unequal. */
export function same(a: string, b: string): boolean {
	const x = Buffer.from(a, 'utf8');
	const y = Buffer.from(b, 'utf8');
	return x.length === y.length && timingSafeEqual(x, y);
}

// Plain http to a loopback host as written: the same rule as go/mcp's; testdata/issuers.json holds both to it.
const LOOPBACK_HTTP =
	/^http:\/\/(localhost|127(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}|\[::1\])(:[0-9]{1,5})?(\/|$)/;

/** Refuses an issuer that is not https (or plain http to loopback), or has a user, trailing slash, query or fragment. */
export function checkIssuer(issuer: string): void {
	if (!URL.canParse(issuer)) throw new Error('OIDC_ISSUER is not a URL');
	const u = new URL(issuer);
	if (
		!(issuer.startsWith('https://') || LOOPBACK_HTTP.test(issuer)) ||
		!u.host ||
		u.username ||
		u.password ||
		issuer.endsWith('/') ||
		/[?#@\\%]/.test(issuer)
	) {
		throw new Error(
			'OIDC_ISSUER must be https, or plain http to localhost, 127.x.y.z or [::1], with no user, trailing slash, query or fragment'
		);
	}
}

async function readJSON(res: Response): Promise<unknown> {
	const reader = res.body?.getReader();
	if (!reader) throw new Error('no body');
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > MAX_BODY_BYTES) {
			await reader.cancel();
			throw new Error('body too large');
		}
		chunks.push(value);
	}
	return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
	typeof v === 'object' && v !== null && !Array.isArray(v);

function stringList(v: unknown): string[] | null {
	if (!Array.isArray(v) || v.length > MAX_GROUPS) return null;
	for (const s of v) {
		if (typeof s !== 'string' || s === '' || Buffer.byteLength(s) > MAX_CLAIM_BYTES) return null;
	}
	return v as string[];
}

function rsaKey(jwk: unknown): [string, KeyObject] | null {
	if (!isRecord(jwk) || jwk.kty !== 'RSA' || typeof jwk.kid !== 'string' || jwk.kid === '')
		return null;
	if (
		(jwk.use !== undefined && jwk.use !== 'sig') ||
		(jwk.alg !== undefined && jwk.alg !== 'RS256')
	)
		return null;
	if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') return null;
	try {
		const key = createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' });
		const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
		return bits >= MIN_RSA_BITS ? [jwk.kid, key] : null;
	} catch {
		return null;
	}
}

/**
 * The OpenID Connect relying party: authorization code flow with PKCE (S256), state and nonce, and an ID token
 * verified with RS256 only against the provider's keys, fetched from its own host.
 */
export function createRelyingParty(config: OidcConfig, deps: Deps = {}): RelyingParty {
	checkIssuer(config.issuer);
	const doFetch = deps.fetch ?? globalThis.fetch;
	const now = deps.now ?? Date.now;
	const redirectUri = new URL(CALLBACK_PATH, config.origin).href;
	const issuerOrigin = new URL(config.issuer).origin;
	const scopes = config.scopes ?? 'openid profile groups';

	let discovery: Promise<Discovery> | undefined;
	let keys = new Map<string, KeyObject>();
	let fetchedAt = -Infinity;
	let lastAttempt = -Infinity;
	let keyFetch: Promise<void> | undefined;

	const get = (url: string, headers: Record<string, string> = {}) =>
		doFetch(url, {
			headers: { accept: 'application/json', ...headers },
			redirect: 'manual',
			signal: AbortSignal.timeout(TIMEOUT_MS)
		});

	const onIssuer = (v: unknown): v is string =>
		typeof v === 'string' &&
		URL.canParse(v) &&
		new URL(v).origin === issuerOrigin &&
		!new URL(v).username;

	async function discover(): Promise<Discovery> {
		const res = await get(`${config.issuer}/.well-known/openid-configuration`);
		if (res.status !== 200) throw new Error('discovery answered ' + res.status);
		const d = await readJSON(res);
		if (!isRecord(d) || d.issuer !== config.issuer)
			throw new Error('discovery names another issuer');
		const { authorization_endpoint: a, token_endpoint: t, jwks_uri: j, userinfo_endpoint: u } = d;
		if (!onIssuer(a) || !onIssuer(t) || !onIssuer(j) || (u !== undefined && !onIssuer(u))) {
			throw new Error('an endpoint is not on the issuer');
		}
		return { authorization: a, token: t, jwks: j, userinfo: u ?? null };
	}

	// Cached once it resolves; a failure is dropped so the next attempt retries.
	function endpoints(): Promise<Discovery> {
		discovery ??= discover().catch((e: unknown) => {
			discovery = undefined;
			throw e;
		});
		return discovery;
	}

	async function refreshKeys(): Promise<void> {
		const { jwks } = await endpoints();
		const res = await get(jwks);
		if (res.status !== 200) throw new Error('jwks answered ' + res.status);
		const set = await readJSON(res);
		if (!isRecord(set) || !Array.isArray(set.keys)) throw new Error('jwks is not a key set');
		const next = new Map<string, KeyObject>();
		for (const k of set.keys) {
			const got = rsaKey(k);
			if (got) next.set(...got);
		}
		if (next.size === 0) throw new Error('jwks holds no RS256 key');
		keys = next;
		fetchedAt = now();
	}

	// One fetch at a time; a set older than KEYS_MAX_AGE_MS is never used, and an unknown kid refetches at most once a minute.
	async function key(kid: string): Promise<KeyObject | 'unavailable' | null> {
		const fresh = () => now() - fetchedAt < KEYS_MAX_AGE_MS;
		if (fresh() && keys.has(kid)) return keys.get(kid)!;
		if (!keyFetch && (!fresh() || now() - lastAttempt >= REFETCH_MIN_MS)) {
			lastAttempt = now();
			keyFetch = refreshKeys()
				.catch(() => {})
				.finally(() => {
					keyFetch = undefined;
				});
		}
		await keyFetch;
		if (!fresh()) return 'unavailable';
		return keys.get(kid) ?? null;
	}

	async function idToken(
		token: string,
		txn: { purpose: Purpose; nonce: string; startedAt: number }
	): Promise<Record<string, unknown> | RefusalCode> {
		const parts = token.split('.');
		if (parts.length !== 3) return 'id_token';
		let header: unknown;
		let claims: unknown;
		try {
			header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
			claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
		} catch {
			return 'id_token';
		}
		if (
			!isRecord(header) ||
			header.alg !== 'RS256' ||
			typeof header.kid !== 'string' ||
			header.crit !== undefined ||
			(header.typ !== undefined && String(header.typ).toUpperCase() !== 'JWT')
		) {
			return 'id_token';
		}
		const k = await key(header.kid);
		if (k === 'unavailable') return 'jwks';
		const signed = Buffer.from(`${parts[0]}.${parts[1]}`);
		if (!k || !verify('RSA-SHA256', signed, k, Buffer.from(parts[2], 'base64url')))
			return 'id_token';
		if (!isRecord(claims)) return 'id_token';
		const nowS = Math.floor(now() / 1000);
		const num = (v: unknown) => typeof v === 'number' && Number.isFinite(v);
		const aud = claims.aud;
		const audiences = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud : [];
		if (
			claims.iss !== config.issuer ||
			!audiences.includes(config.clientId) ||
			(audiences.length > 1 && claims.azp === undefined) ||
			(claims.azp !== undefined && claims.azp !== config.clientId) ||
			!num(claims.exp) ||
			(claims.exp as number) <= nowS - CLOCK_SKEW_S ||
			!num(claims.iat) ||
			(claims.iat as number) > nowS + CLOCK_SKEW_S ||
			(claims.nbf !== undefined &&
				(!num(claims.nbf) || (claims.nbf as number) > nowS + CLOCK_SKEW_S)) ||
			typeof claims.nonce !== 'string' ||
			!same(claims.nonce, txn.nonce) ||
			typeof claims.sub !== 'string' ||
			claims.sub === '' ||
			Buffer.byteLength(claims.sub) > MAX_CLAIM_BYTES
		) {
			return 'id_token';
		}
		// A link asked for max_age, so auth_time is required (OIDC Core 3.1.2.1) and must be since the link started.
		if (
			txn.purpose === 'link' &&
			(!num(claims.auth_time) ||
				(claims.auth_time as number) < txn.startedAt - AUTH_TIME_SKEW_S ||
				(claims.auth_time as number) > nowS + CLOCK_SKEW_S)
		) {
			return 'auth_time';
		}
		return claims;
	}

	return {
		async start(purpose) {
			let d: Discovery;
			try {
				d = await endpoints();
			} catch {
				return null;
			}
			const state = b64url(randomBytes(32));
			const nonce = b64url(randomBytes(32));
			const verifier = b64url(randomBytes(32));
			const url = new URL(d.authorization);
			const params: Record<string, string> = {
				response_type: 'code',
				client_id: config.clientId,
				redirect_uri: redirectUri,
				scope: scopes,
				state,
				nonce,
				code_challenge: b64url(createHash('sha256').update(verifier).digest()),
				code_challenge_method: 'S256'
			};
			if (purpose === 'link') {
				params.prompt = 'login';
				params.max_age = '1';
			}
			for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
			return { url: url.href, state, nonce, verifier };
		},

		async finish(callback, txn) {
			const q = callback.searchParams;
			if (q.has('error')) return { ok: false, code: 'idp_error' };
			const state = q.get('state');
			const code = q.get('code');
			if (state === null || !same(state, txn.state)) return { ok: false, code: 'state' };
			if (!code || q.getAll('code').length !== 1) return { ok: false, code: 'exchange' };
			if (q.has('iss') && q.get('iss') !== config.issuer) return { ok: false, code: 'state' };
			let d: Discovery;
			try {
				d = await endpoints();
			} catch {
				return { ok: false, code: 'discovery' };
			}
			let tokens: unknown;
			try {
				const basic = Buffer.from(
					`${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`
				).toString('base64');
				const res = await doFetch(d.token, {
					method: 'POST',
					headers: {
						accept: 'application/json',
						authorization: `Basic ${basic}`,
						'content-type': 'application/x-www-form-urlencoded'
					},
					body: new URLSearchParams({
						grant_type: 'authorization_code',
						code,
						redirect_uri: redirectUri,
						code_verifier: txn.verifier
					}),
					redirect: 'manual',
					signal: AbortSignal.timeout(TIMEOUT_MS)
				});
				if (res.status !== 200) return { ok: false, code: 'exchange' };
				tokens = await readJSON(res);
			} catch {
				return { ok: false, code: 'exchange' };
			}
			if (
				!isRecord(tokens) ||
				typeof tokens.id_token !== 'string' ||
				typeof tokens.access_token !== 'string' ||
				String(tokens.token_type).toLowerCase() !== 'bearer'
			) {
				return { ok: false, code: 'exchange' };
			}
			const claims = await idToken(tokens.id_token, txn);
			if (typeof claims === 'string') return { ok: false, code: claims };
			const sub = claims.sub as string;
			let username = claims.preferred_username;
			// Absent or null groups are unknown, not none: CreateOIDCSession's repeated field could not tell them apart.
			let groups: string[] | null | undefined;
			if (claims.groups !== undefined && claims.groups !== null) {
				groups = stringList(claims.groups);
			} else if (d.userinfo) {
				let info: unknown;
				try {
					const res = await get(d.userinfo, { authorization: `Bearer ${tokens.access_token}` });
					if (res.status !== 200) return { ok: false, code: 'userinfo' };
					info = await readJSON(res);
				} catch {
					return { ok: false, code: 'userinfo' };
				}
				if (!isRecord(info) || typeof info.sub !== 'string' || !same(info.sub, sub)) {
					return { ok: false, code: 'userinfo' };
				}
				if (info.groups !== undefined && info.groups !== null) groups = stringList(info.groups);
				username ??= info.preferred_username;
			}
			if (groups === undefined) return { ok: false, code: 'no_groups' };
			if (groups === null) return { ok: false, code: 'claims' };
			if (
				username !== undefined &&
				(typeof username !== 'string' || Buffer.byteLength(username) > MAX_CLAIM_BYTES)
			) {
				return { ok: false, code: 'claims' };
			}
			return {
				ok: true,
				proven: { issuer: config.issuer, subject: sub, username: username ?? '', groups }
			};
		}
	};
}
