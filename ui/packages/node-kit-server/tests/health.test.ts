import type { RequestEvent } from '@sveltejs/kit';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApiClient, healthRoutes } from '../src/index.js';
import { DOWN_URL, INTERNAL_TOKEN, startStubApi } from './stub-api.js';

let stub: Awaited<ReturnType<typeof startStubApi>>;
beforeAll(async () => {
	stub = await startStubApi();
});
afterAll(() => stub.close());

const event = {} as RequestEvent;
const routes = (baseUrl: string) =>
	healthRoutes(createApiClient({ baseUrl, internalToken: INTERNAL_TOKEN, appName: 'reports' }));

describe('healthRoutes', () => {
	it('health routes', async () => {
		const up = routes(stub.baseUrl);
		expect((await up.healthz(event)).status).toBe(200);
		expect((await up.healthzApi(event)).status).toBe(200);

		stub.state.healthy = false;
		expect((await up.healthzApi(event)).status).toBe(503);
		stub.state.healthy = true;

		const down = routes(DOWN_URL);
		expect((await down.healthz(event)).status).toBe(200);
		expect((await down.healthzApi(event)).status).toBe(503);
	});
});
