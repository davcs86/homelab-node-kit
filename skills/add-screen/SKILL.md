---
name: add-screen
description: Add a page to a node-kit tenant's generated UI (ui/), from route and load function to the generated client call, design-system components and its end-to-end test. Use when a tenant needs a new screen, list, form or detail page.
---

# Add a screen to the UI

The UI in `ui/` is a SvelteKit app. Everything server-side comes from `@hom3lab/node-kit-server`, everything visual
from `@hom3lab/node-kit-ui`. A screen is a route that loads data on the server through the generated client and
renders it with the design system. Files whose first line says `nodekit: generated, do not edit` belong to the kit;
change only the files this skill names.

## Where things go

| What | Where | Owner |
|---|---|---|
| Pages for signed-in people, inside the app shell | `ui/src/routes/(app)/<screen>/` | you |
| Main navigation entries | `ui/src/lib/nav.ts` | you |
| The API client and environment | `ui/src/lib/server/api.ts` (`server()`) | kit |
| TypeScript for your contracts | `ui/src/lib/gen/<pkg>/v1/<pkg>_pb.ts`, from `go tool nodekit gen` | generated |
| End-to-end tests | `ui/e2e/<screen>.spec.ts`; `ui/e2e/env.ts` has the run's accounts and `signIn` | you (env.ts: kit) |
| Visual tests | `ui/e2e/visual/<screen>.visual.spec.ts` | you |

Every path except `/login`, `/logout` and the health routes already redirects an anonymous visitor to `/login`,
and the `(app)` layout gives each page `data.user` (`username`, `roles`) and `data.canReadUsers`. The kit owns
`(app)/account/` (with `account/tokens/`) and `(app)/admin/` (users, roles): put your screens elsewhere.

## Steps

1. **Contract first.** If the screen needs a method the API lacks, add it to `proto/<pkg>/v1/` with its access
   rule, implement it in `api/internal/service/`, then run `go tool nodekit gen`; it regenerates Go and
   `ui/src/lib/gen/`.

2. **Load on the server.** `ui/src/routes/(app)/items/+page.server.ts`:

   ```ts
   import { toHttpError } from '@hom3lab/node-kit-server';
   import { ReportsService } from '../../../lib/gen/reports/v1/reports_pb.js';
   import { server } from '../../../lib/server/api.js';
   import type { PageServerLoad } from './$types';

   export const load: PageServerLoad = async (event) => {
   	try {
   		const res = await server().api.forRequest(event).service(ReportsService).listItems({});
   		return { items: res.items.map(({ id, title }) => ({ id, title })) };
   	} catch (err) {
   		throw toHttpError(err);
   	}
   };
   ```

   `forRequest(event)` sends the signed-in person's session, so the API checks their permission. Return plain
   objects with only the fields the page shows. `toHttpError` turns a failed call into 401, 403, 429, 503 or 500
   with a fixed message; the API's own text never reaches the browser. Never call the API from the browser and
   never read `process.env`: `server()` holds the environment.

3. **Render with the design system.** `ui/src/routes/(app)/items/+page.svelte`:

   ```svelte
   <script lang="ts">
   	import { PageHeader, Table } from '@hom3lab/node-kit-ui';

   	let { data } = $props();
   </script>

   <svelte:head><title>Items</title></svelte:head>

   <PageHeader title="Items" />
   <Table.Root label="Items">
   	<Table.Header>
   		<Table.Row><Table.Head>Title</Table.Head></Table.Row>
   	</Table.Header>
   	<Table.Body>
   		{#each data.items as item (item.id)}
   			<Table.Row><Table.Cell>{item.title}</Table.Cell></Table.Row>
   		{/each}
   	</Table.Body>
   </Table.Root>
   ```

   Use the package's components (`PageHeader`, `Card.*`, `Table.*`, `Field`, `Input`, `Button`, `Alert.*`,
   `Dialog.*`, `Badge`, `FormErrorSummary`) and Tailwind classes that read its tokens (`bg-card`,
   `text-muted-foreground`). Restyle by overriding tokens in `ui/src/routes/layout.css`, never component classes
   or raw colours. Exactly one `h1` per page: `PageHeader` renders it.

4. **Forms.** Write a form action in `+page.server.ts` that calls the API with `forRequest(event)` and returns
   `fail(status, { message })` on error. The page posts to it with `fetch` and the `x-sveltekit-action: true`
   header and reads the answer with `deserialize`, as `routes/(app)/account/+page.svelte` does. Hold the outcome in
   the page: set `busy` while the call runs, reset the success prop (`saved`, `created`) to `false` when it starts,
   set it to `true` only on success, and pass `error` on failure. A form keeps its input until success.

5. **Navigation.** Add `{ href: '/items', label: 'Items' }` to `ui/src/lib/nav.ts`.

6. **Test it.** `ui/e2e/items.spec.ts`:

   ```ts
   import AxeBuilder from '@axe-core/playwright';
   import { expect, test } from '@playwright/test';
   import { person, signIn } from './env';

   test('items lists what the API holds', async ({ page }) => {
   	await signIn(page, person);
   	await page.getByRole('link', { name: 'Items' }).click();
   	await expect(page.getByRole('heading', { level: 1, name: 'Items' })).toBeVisible();
   	expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
   });
   ```

   Create what the test needs through the API, never as a fixed account or a literal password: the run's accounts
   come from `ui/e2e/env.ts`. The API limits failed sign-ins per client address and per username, so a test that
   fails a sign-in on purpose takes its own address and fails with a username no other test fails with:

   ```ts
   import { nobody, ownAddress } from './env';

   test.describe(() => {
   	test.use({ extraHTTPHeaders: ownAddress('items: a wrong password') }); // a label no other test uses
   	test('…', async ({ page }) => {
   		/* sign in as nobody() with any password */
   	});
   });
   ```

   For a visual baseline add `ui/e2e/visual/items.visual.spec.ts`, run `pnpm test:visual:update`, look at the
   images and commit them.

## Check

```sh
cd ui && pnpm check && pnpm test:e2e
```

Both pass: `pnpm test:e2e` starts the API built from this checkout and the UI, and runs every end-to-end test with
its accessibility check. With a visual baseline, `pnpm test:visual` passes too.
