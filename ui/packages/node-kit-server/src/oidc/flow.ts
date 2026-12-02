import { createHash } from 'node:crypto';
import { Code, ConnectError } from '@connectrpc/connect';
import { timestampDate } from '@bufbuild/protobuf/wkt';
import type { Cookies, RequestEvent } from '@sveltejs/kit';
import type { ApiClient } from '../client.js';
import { sessionCookie } from '../cookie.js';
import { lastManagerRefused } from '../errors.js';
import {
	createRelyingParty,
	same,
	type OidcConfig,
	type Purpose,
	type RefusalCode,
	type RelyingParty
} from './relying-party.js';
import { MIN_SEAL_KEY_LENGTH, seal, unseal } from './seal.js';

export type OidcFlowConfig = OidcConfig & {
	/** The tenant's name: the transaction cookie is `__Host-<appName>_oidc`. */
	appName: string;
	/** Seals the transaction cookie; a generated secret of at least 32 characters. */
	sealKey: string;
};

/** Why a callback ended without a session; the UI turns each into its own message. */
export type OidcFailure =
	| 'link_required'
	| 'no_access'
	| 'already_linked'
	| 'last_manager'
	| 'session_ended'
	| 'unavailable'
	/** The provider said nothing of the person's groups, so their roles are unknown: nothing was asked or written. */
	| 'no_groups'
	/** The sign-in was interrupted or replaced (another tab, a replay, an expired or missing transaction): start again. */
	| 'retry'
	| 'failed';

export type OidcOutcome =
	| { ok: true; purpose: Purpose; to: string }
	| { ok: false; purpose: Purpose | null; reason: OidcFailure };

export type OidcFlow = {
	/** Sets the transaction cookie and returns the provider's authorization URL, or null when it cannot be reached. */
	start(event: RequestEvent, purpose: Purpose, returnTo?: string | null): Promise<string | null>;
	/** Completes the flow on the callback: verifies, asks the API for a session, sets the session cookie. */
	callback(event: RequestEvent, api: ApiClient): Promise<OidcOutcome>;
};

type Transaction = {
	v: 1;
	purpose: Purpose;
	state: string;
	nonce: string;
	verifier: string;
	startedAt: number;
	returnTo: string;
	binding: string | null;
	exp: number;
};

const TXN_MAX_AGE_S = 600;
const AUTH_PATH = '/auth';
// __Host-: no Domain and Path=/, so a sibling subdomain cannot plant or overwrite it.
// The callback is a top-level navigation from the provider's site: Lax lets the cookie through on it.
const TXN_ATTRIBUTES = { path: '/', httpOnly: true, secure: true, sameSite: 'lax' } as const;
const MAX_CONSUMED = 10_000;
const RETRY_CODES = new Set<RefusalCode>(['state']);
const UNAVAILABLE_CODES = new Set<RefusalCode>(['discovery', 'jwks']);

const binding = (token: string) => createHash('sha256').update(token, 'utf8').digest('base64url');

/**
 * `value` as a path on `origin`, or `fallback`: a full URL, a protocol-relative or backslash path, a control
 * character or a path under /auth/ is never returned.
 */
export function safeReturnTo(
	value: string | null | undefined,
	origin: string,
	fallback = '/'
): string {
	if (
		!value ||
		value.length > 2048 ||
		!value.startsWith('/') ||
		/^\/[/\\]/.test(value) ||
		value.includes('\\') ||
		[...value].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)
	) {
		return fallback;
	}
	if (!URL.canParse(value, origin)) return fallback;
	const u = new URL(value, origin);
	if (u.origin !== new URL(origin).origin || u.pathname.startsWith(`${AUTH_PATH}/`))
		return fallback;
	return u.pathname + u.search + u.hash;
}

function isTransaction(v: unknown, nowS: number): v is Transaction {
	if (typeof v !== 'object' || v === null) return false;
	const t = v as Record<string, unknown>;
	const str = (x: unknown) => typeof x === 'string' && x !== '';
	return (
		t.v === 1 &&
		(t.purpose === 'login' || t.purpose === 'link') &&
		str(t.state) &&
		str(t.nonce) &&
		str(t.verifier) &&
		typeof t.startedAt === 'number' &&
		typeof t.returnTo === 'string' &&
		(t.binding === null || str(t.binding)) &&
		(t.purpose === 'login' || str(t.binding)) &&
		typeof t.exp === 'number' &&
		t.exp > nowS
	);
}

// One fixed shape: an enumerated code, never a URL, claim, token or value.
function logRefusal(code: RefusalCode | 'transaction' | 'replay' | 'binding' | OidcFailure): void {
	console.warn(JSON.stringify({ level: 'warn', msg: 'sso refused', code }));
}

export function createOidcFlow(
	config: OidcFlowConfig,
	deps: { rp?: RelyingParty; fetch?: typeof globalThis.fetch; now?: () => number } = {}
): OidcFlow {
	if (config.sealKey.length < MIN_SEAL_KEY_LENGTH)
		throw new Error('the seal key must be at least 32 characters');
	const now = deps.now ?? Date.now;
	const rp = deps.rp ?? createRelyingParty(config, { fetch: deps.fetch, now });
	const cookieName = `__Host-${config.appName}_oidc`;
	// Single use: a transaction's state is spent at its first callback, whatever the outcome.
	const consumed = new Map<string, number>();

	const spend = (state: string, exp: number, nowS: number): boolean => {
		if (consumed.has(state)) return false;
		if (consumed.size >= MAX_CONSUMED) {
			for (const [s, e] of consumed) if (e <= nowS) consumed.delete(s);
			// Still full: the oldest go; the provider's single-use code still refuses their replay.
			for (const s of consumed.keys()) {
				if (consumed.size < MAX_CONSUMED) break;
				consumed.delete(s);
			}
		}
		consumed.set(state, exp);
		return true;
	};

	const clear = (cookies: Cookies) => cookies.delete(cookieName, { ...TXN_ATTRIBUTES });

	return {
		async start(event, purpose, returnTo) {
			let bound: string | null = null;
			if (purpose === 'link') {
				const token = sessionCookie.read(event.cookies, config.appName);
				if (token === undefined) return null;
				bound = binding(token);
			}
			const s = await rp.start(purpose);
			if (!s) {
				logRefusal('discovery');
				return null;
			}
			const nowS = Math.floor(now() / 1000);
			const txn: Transaction = {
				v: 1,
				purpose,
				state: s.state,
				nonce: s.nonce,
				verifier: s.verifier,
				startedAt: nowS,
				returnTo: safeReturnTo(returnTo, config.origin, purpose === 'link' ? '/account' : '/'),
				binding: bound,
				exp: nowS + TXN_MAX_AGE_S
			};
			event.cookies.set(cookieName, seal(config.sealKey, txn), {
				...TXN_ATTRIBUTES,
				maxAge: TXN_MAX_AGE_S
			});
			return s.url;
		},

		async callback(event, api) {
			const nowS = Math.floor(now() / 1000);
			const raw = unseal(config.sealKey, event.cookies.get(cookieName));
			clear(event.cookies);
			if (!isTransaction(raw, nowS)) {
				logRefusal('transaction');
				return { ok: false, purpose: null, reason: 'retry' };
			}
			const txn = raw;
			const fail = (
				code: Parameters<typeof logRefusal>[0],
				reason: OidcFailure = 'failed'
			): OidcOutcome => {
				logRefusal(code);
				return { ok: false, purpose: txn.purpose, reason };
			};
			if (!spend(txn.state, txn.exp, nowS)) return fail('replay', 'retry');
			const current = sessionCookie.read(event.cookies, config.appName);
			if (
				txn.purpose === 'link' &&
				(current === undefined || !same(binding(current), txn.binding!))
			) {
				return fail('binding', 'session_ended');
			}
			const r = await rp.finish(event.url, txn);
			if (!r.ok)
				return fail(
					r.code,
					r.code === 'no_groups'
						? 'no_groups'
						: RETRY_CODES.has(r.code)
							? 'retry'
							: UNAVAILABLE_CODES.has(r.code)
								? 'unavailable'
								: 'failed'
				);
			let res;
			try {
				res = await api.forService(event).session.createOIDCSession({
					...r.proven,
					linkSessionToken: txn.purpose === 'link' ? current : ''
				});
			} catch (err) {
				const code = err instanceof ConnectError ? err.code : Code.Unknown;
				if (code === Code.AlreadyExists) {
					return fail(
						txn.purpose === 'link' ? 'already_linked' : 'link_required',
						txn.purpose === 'link' ? 'already_linked' : 'link_required'
					);
				}
				if (code === Code.PermissionDenied) return fail('no_access', 'no_access');
				if (code === Code.Unauthenticated) return fail('session_ended', 'session_ended');
				if (lastManagerRefused(err)) return fail('last_manager', 'last_manager');
				if (code === Code.Unavailable || code === Code.DeadlineExceeded || code === Code.Unknown) {
					return fail('unavailable', 'unavailable');
				}
				return fail('failed');
			}
			if (!res.sessionToken || !res.expiresAt) return fail('failed');
			sessionCookie.set(
				event.cookies,
				res.sessionToken,
				timestampDate(res.expiresAt),
				config.appName
			);
			// A sign-in replaces the browser's session; ending the old one is best effort. A link's was ended by the API.
			if (txn.purpose === 'login' && current !== undefined) {
				await api
					.forService(event)
					.session.signOut({ sessionToken: current })
					.catch(() => {});
			}
			return { ok: true, purpose: txn.purpose, to: txn.returnTo };
		}
	};
}
