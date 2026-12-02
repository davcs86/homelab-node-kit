import type { DescService } from '@bufbuild/protobuf';
import { createClient, type Client, type Interceptor } from '@connectrpc/connect';
import { createConnectTransport } from '@connectrpc/connect-web';
import type { RequestEvent } from '@sveltejs/kit';
import { sessionCookie } from './cookie.js';
import { AccessTokenService, AdminService } from './gen/nodekit/identity/v1/admin_pb.js';
import { SessionService } from './gen/nodekit/identity/v1/session_pb.js';

// A call that takes longer fails as deadline_exceeded, which toHttpError answers with 503.
const API_TIMEOUT_MS = 5000;

export type ApiClientOptions = {
	/** The API's internal listener, for example `http://api:8081`. */
	baseUrl: string;
	internalToken: string;
	/** Names the session cookie, `__Secure-<appName>_session`. */
	appName: string;
	fetch?: typeof globalThis.fetch;
};

export type Clients = {
	session: Client<typeof SessionService>;
	admin: Client<typeof AdminService>;
	accessTokens: Client<typeof AccessTokenService>;
	service<S extends DescService>(desc: S): Client<S>;
};

export type ApiClient = Clients & {
	readonly appName: string;
	/** Clients that also carry the signed-in user's session and the browser's address. */
	forRequest(event: RequestEvent): Clients;
	/** Clients that carry the browser's address but never a session: for the service-only SignIn and SignOut. */
	forService(event: RequestEvent): Clients;
	/** Whether the API's `/healthz` answers 200. */
	apiHealthy(): Promise<boolean>;
};

// set, never append: the API refuses a request with two session or authorization headers.
const withHeaders =
	(headers: Record<string, string>): Interceptor =>
	(next) =>
	(req) => {
		for (const [name, value] of Object.entries(headers)) req.header.set(name, value);
		return next(req);
	};

export function createApiClient(options: ApiClientOptions): ApiClient {
	const baseUrl = options.baseUrl.replace(/\/+$/, '');
	const fetchFn = options.fetch ?? globalThis.fetch;
	const { appName } = options;
	const authorization = `Bearer ${options.internalToken}`;

	const clients = (headers: Record<string, string>): Clients => {
		const transport = createConnectTransport({
			baseUrl,
			fetch: fetchFn,
			defaultTimeoutMs: API_TIMEOUT_MS,
			interceptors: [withHeaders({ ...headers, authorization })]
		});
		return {
			session: createClient(SessionService, transport),
			admin: createClient(AdminService, transport),
			accessTokens: createClient(AccessTokenService, transport),
			service: (desc) => createClient(desc, transport)
		};
	};

	return {
		...clients({}),
		appName,
		forRequest(event) {
			const token = sessionCookie.read(event.cookies, appName);
			return clients({
				'x-client-address': event.getClientAddress(),
				...(token === undefined ? {} : { 'x-session-token': token })
			});
		},
		forService(event) {
			return clients({ 'x-client-address': event.getClientAddress() });
		},
		async apiHealthy() {
			try {
				const res = await fetchFn(`${baseUrl}/healthz`, {
					signal: AbortSignal.timeout(API_TIMEOUT_MS)
				});
				await res.body?.cancel();
				return res.status === 200;
			} catch {
				return false;
			}
		}
	};
}
