// SvelteKit refuses to bundle this package into code that runs in the browser.
import '$app/server';

export { loadEnv, type EnvSpec, type EnvVar } from './env.js';
export { originGuard } from './origin.js';
export { sessionCookie } from './cookie.js';
export { createApiClient, type ApiClient, type ApiClientOptions, type Clients } from './client.js';
export { auth, sessionHandle, type User } from './auth.js';
export { healthRoutes } from './health.js';
export { toHttpError, lastManagerRefused } from './errors.js';
export {
	PermNodekitUsersManage,
	PermNodekitUsersRead
} from './gen/nodekit/identity/v1/permissions.gen.js';
