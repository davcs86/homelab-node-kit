import type { RequestHandler } from '@sveltejs/kit';
import type { ApiClient } from './client.js';

const NO_STORE = { 'cache-control': 'no-store' };

/** `/healthz`: the UI process is up. `/healthz/api`: the API's `/healthz` answers 200 too. */
export function healthRoutes(api: ApiClient): {
	healthz: RequestHandler;
	healthzApi: RequestHandler;
} {
	return {
		healthz: () => new Response('ok', { headers: NO_STORE }),
		healthzApi: async () =>
			(await api.apiHealthy())
				? new Response('ok', { headers: NO_STORE })
				: new Response('API unavailable', { status: 503, headers: NO_STORE })
	};
}
