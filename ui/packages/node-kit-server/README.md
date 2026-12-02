# @hom3lab/node-kit-server

The SvelteKit server side of a node-kit tenant UI: it is the only code that talks to the tenant's API on behalf of
a browser. Server-only: it exports nothing under a browser condition and imports `$app/server`, so SvelteKit
refuses to bundle it into client code.

## Setup

The package must be bundled into the server build, so `$app/server` resolves:

```js
// vite.config.js
export default defineConfig({
	plugins: [sveltekit({ adapter: adapter() })],
	ssr: { noExternal: ['@hom3lab/node-kit-server'] }
});
```

```ts
// src/hooks.server.ts
import * as privateEnv from '$app/env/private';
import { sequence } from '@sveltejs/kit/hooks';
import { createApiClient, loadEnv, originGuard, sessionHandle } from '@hom3lab/node-kit-server';

const env = loadEnv<{ apiBaseUrl: string; internalApiToken: string; origin: string }>(
	{
		apiBaseUrl: { name: 'API_BASE_URL', parse: String },
		internalApiToken: { name: 'INTERNAL_API_TOKEN', parse: String },
		origin: { name: 'ORIGIN', parse: String }
	},
	privateEnv
);
export const api = createApiClient({
	baseUrl: env.apiBaseUrl,
	internalToken: env.internalApiToken,
	appName: 'reports'
});
export const handle = sequence(originGuard(env.origin), sessionHandle(api));
```

## Exports

| Export                                                         | What it does                                                                                                                                                                                                                                                                                       |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `loadEnv(spec, env)`                                           | Reads the variables `spec` declares; an empty variable is unset; the error names every missing or refused variable, never a value                                                                                                                                                                  |
| `originGuard(origin)`                                          | `handle`: 400 for a foreign `Origin`, or a foreign or missing `Referer` on a non-GET request without `Origin`                                                                                                                                                                                      |
| `sessionCookie`                                                | `name(appName)`, `set(cookies, token, expiresAt, appName)`, `read(cookies, appName)`, `clear(cookies, appName)`: `__Secure-<appName>_session` (a value that is not a session token reads as none), `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, expiring with the API's session                 |
| `createApiClient({ baseUrl, internalToken, appName, fetch? })` | Connect clients (`session`, `admin`, `accessTokens`, `service(desc)`) that send `Authorization: Bearer <internalToken>`; `forRequest(event)` adds `X-Session-Token` and `X-Client-Address`; `forService(event)` adds `X-Client-Address` only, for `SignIn` and `SignOut`; calls time out after 5 s |
| `auth.signIn`, `auth.signOut`, `auth.currentUser`              | Sign in (sets the cookie; a refusal throws `toHttpError`'s answer, 401 or 429 by status), sign out (clears the cookie even when the API is down), the signed-in user or `null` (an unreachable API is a 503 that keeps the cookie)                                                                 |
| `sessionHandle(api)`                                           | `handle`: `event.locals.user` is a promise of the user, asked of the API once, on first use                                                                                                                                                                                                        |
| `healthRoutes(api)`                                            | `healthz` (the UI is up) and `healthzApi` (the API's `/healthz` answers 200) request handlers                                                                                                                                                                                                      |
| `toHttpError(err)`                                             | The SvelteKit error for a failed call: 400, 401, 403, 429, 503 (unavailable, timeout, network) or 500, with a fixed message                                                                                                                                                                        |
| `lastManagerRefused(err)`                                      | Whether a failed call is the API refusing a change that would leave no enabled user able to manage users                                                                                                                                                                                           |
| `PermNodekitUsersRead`, `PermNodekitUsersManage`               | The kit's user-administration permissions                                                                                                                                                                                                                                                          |

## `event.locals.user`

`sessionHandle` defines `event.locals.user` as a read-only getter: a `Promise<User | null>`, asked of the API once,
on first use. The package declares it in `App.Locals`; a tenant's `app.d.ts` must not redeclare `user` with another
type.

## Tests

From `ui/`:

```sh
pnpm install --frozen-lockfile
pnpm check && pnpm lint && pnpm test
```

The tests run against an in-process stub of the API's `SessionService` and a few `AdminService` and `AccessTokenService` methods.
