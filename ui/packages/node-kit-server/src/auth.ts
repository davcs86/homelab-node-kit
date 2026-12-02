import { Code, ConnectError } from '@connectrpc/connect';
import { timestampDate } from '@bufbuild/protobuf/wkt';
import type { RequestEvent } from '@sveltejs/kit';
import type { Handle } from '@sveltejs/kit/hooks';
import type { ApiClient } from './client.js';
import { sessionCookie } from './cookie.js';
import { toHttpError } from './errors.js';
import type { User } from './gen/nodekit/identity/v1/session_pb.js';

export type { User };

declare global {
	// eslint-disable-next-line @typescript-eslint/no-namespace -- SvelteKit declares App as a namespace
	namespace App {
		interface Locals {
			/** The signed-in user, or null; read from the API once, on first use in a request. */
			user: Promise<User | null>;
		}
	}
}

export const auth = {
	/** Signs in with a password and sets the session cookie; a refusal throws toHttpError's answer. */
	async signIn(
		event: RequestEvent,
		api: ApiClient,
		credentials: { username: string; password: string }
	): Promise<User> {
		const res = await api
			.forService(event)
			.session.signIn({ ...credentials, clientAddress: event.getClientAddress() })
			.catch((err: unknown) => {
				throw toHttpError(err);
			});
		if (!res.sessionToken || !res.expiresAt || !res.user)
			throw toHttpError(new ConnectError('incomplete sign-in response', Code.Internal));
		sessionCookie.set(event.cookies, res.sessionToken, timestampDate(res.expiresAt), api.appName);
		return res.user;
	},

	/** Revokes the session; the cookie is cleared even when the API cannot be reached. */
	async signOut(event: RequestEvent, api: ApiClient): Promise<void> {
		const token = sessionCookie.read(event.cookies, api.appName);
		sessionCookie.clear(event.cookies, api.appName);
		if (token === undefined) return;
		try {
			await api.forService(event).session.signOut({ sessionToken: token });
		} catch {
			// The browser is signed out either way; the session lapses at its expiry.
		}
	},

	/** The signed-in user, or null. An unreachable API throws a 503 and keeps the cookie. */
	async currentUser(event: RequestEvent, api: ApiClient): Promise<User | null> {
		if (sessionCookie.read(event.cookies, api.appName) === undefined) {
			if (event.cookies.get(sessionCookie.name(api.appName)) !== undefined) {
				sessionCookie.clear(event.cookies, api.appName);
			}
			return null;
		}
		try {
			const res = await api.forRequest(event).session.whoAmI({});
			return res.user ?? null;
		} catch (err) {
			if (err instanceof ConnectError && err.code === Code.Unauthenticated) {
				sessionCookie.clear(event.cookies, api.appName);
				return null;
			}
			throw toHttpError(err);
		}
	}
};

/** A `handle` that sets `event.locals.user`, asking the API at most once per request. */
export function sessionHandle(api: ApiClient): Handle {
	return ({ event, resolve }) => {
		let user: Promise<User | null> | undefined;
		Object.defineProperty(event.locals, 'user', {
			configurable: true,
			enumerable: true,
			get: () => (user ??= auth.currentUser(event, api))
		});
		return resolve(event);
	};
}
