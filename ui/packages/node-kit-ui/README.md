# @hom3lab/node-kit-ui

The design system of a node-kit tenant UI: design tokens, a light and a dark theme, base components and the
user-management screens. Svelte 5 components on bits-ui, Tailwind CSS 4 and lucide icons, following
shadcn-svelte's conventions. Presentational only: components take data as props and report what the user did
through callbacks; nothing here calls an API, fetches data or stores anything except the theme cookie.

Peer dependencies: `svelte` 5 and `@sveltejs/kit` 3. The consuming app needs Tailwind CSS 4 with its Vite plugin.

## Styles

The app's CSS entry (for example `src/routes/layout.css`, imported by the root `+layout.svelte`) adds:

```css
@import 'tailwindcss';
@import '@hom3lab/node-kit-ui/tailwind.css';
```

and `vite.config` runs Tailwind's plugin before SvelteKit's:

```js
import adapter from '@sveltejs/adapter-node';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig({ plugins: [tailwindcss(), sveltekit({ adapter: adapter() })] });
```

Nothing else is needed: `tailwind.css` imports `tokens.css`, maps the tokens onto Tailwind's theme
(`bg-primary`, `text-muted-foreground`, `rounded-lg`, the spacing scale, `font-sans`) and declares an `@source` for
the package's own components, so Tailwind generates their classes from inside `node_modules`.

`@hom3lab/node-kit-ui/tokens.css` alone holds the custom properties, for a stylesheet that does not use Tailwind.

The default fonts are Geist and Geist Mono, falling back to the system fonts. Load them (for example with
`@fontsource-variable/geist`) or set `--font-body` and `--font-code`.

## Tokens

A tenant restyles the kit by overriding tokens after the import, never by targeting component classes:

```css
:root {
	--primary: oklch(0.53 0.17 38);
	--radius: 0.75rem;
}
:root[data-theme='dark'] {
	--primary: oklch(0.78 0.13 55);
}
@media (prefers-color-scheme: dark) {
	:root:not([data-theme='light']) {
		--primary: oklch(0.78 0.13 55);
	}
}
```

A dark override goes in both dark blocks: the first serves an explicit `dark` choice, the second `auto`. Keep each
text and background pair at WCAG AA contrast (4.5:1); the package's defaults are checked by its tests.

| Token                                       | Role                                                                             |
| ------------------------------------------- | -------------------------------------------------------------------------------- |
| `--background`, `--foreground`              | The page and its text                                                            |
| `--card`, `--card-foreground`               | Cards                                                                            |
| `--popover`, `--popover-foreground`         | Dialogs, menus, toasts                                                           |
| `--primary`, `--primary-foreground`         | The main action and its text                                                     |
| `--secondary`, `--secondary-foreground`     | Secondary buttons and badges                                                     |
| `--muted`, `--muted-foreground`             | Quiet surfaces; hints, descriptions and table headers                            |
| `--accent`, `--accent-foreground`           | Hover and highlighted menu items                                                 |
| `--destructive`, `--destructive-foreground` | Errors and destructive actions; text on a destructive fill                       |
| `--border`                                  | Borders and dividers                                                             |
| `--input`                                   | Form control borders (3:1 against the background)                                |
| `--ring`                                    | The focus outline every control shows (3:1 against background, card and popover) |
| `--overlay`                                 | The backdrop behind a dialog                                                     |
| `--radius`                                  | `rounded-sm` to `rounded-xl` derive from it                                      |
| `--space-unit`                              | Tailwind's spacing step (`p-4` is four units)                                    |
| `--control-height`                          | Buttons and inputs (44 px, the minimum target size)                              |
| `--font-body`, `--font-code`                | Body and monospace font stacks                                                   |
| `--font-size-body`, `--line-height-body`    | Body text                                                                        |
| `--heading-weight`                          | Headings (`font-heading`)                                                        |

## Theme

The theme is `light`, `dark` or `auto` (follows `prefers-color-scheme`), stored in the `nodekit_theme` cookie and
applied as `data-theme` on `<html>`. The server renders it, so the page never flashes the wrong theme:

```html
<!-- src/app.html -->
<html lang="en" data-theme="%theme%"></html>
```

```ts
// src/hooks.server.ts
import { readTheme } from '@hom3lab/node-kit-ui';
import type { Handle } from '@sveltejs/kit';

export const handle: Handle = ({ event, resolve }) => {
	const theme = readTheme(event.request.headers.get('cookie') ?? '');
	return resolve(event, { transformPageChunk: ({ html }) => html.replace('%theme%', theme) });
};
```

| Export                       | What it does                                                                   |
| ---------------------------- | ------------------------------------------------------------------------------ |
| `THEMES`, `Theme`            | `['light', 'dark', 'auto']` and its type                                       |
| `THEME_COOKIE`               | `nodekit_theme`                                                                |
| `readTheme(cookieHeader)`    | The theme in a `Cookie` header or `document.cookie`; anything else is `auto`   |
| `parseTheme(value)`          | The theme a value names; anything else is `auto`                               |
| `setTheme(theme)`            | In the browser: stores the cookie (one year, `Secure` on https) and applies it |
| `getTheme()`                 | In the browser: the stored choice                                              |
| `themeCookie(theme, secure)` | The cookie string `setTheme` writes                                            |

## Components

| Component                  | Notes                                                                                                                         |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `Button`, `buttonVariants` | Variants `default`, `secondary`, `outline`, `ghost`, `destructive`, `link`; `href` renders a link                             |
| `Input`, `Label`           |                                                                                                                               |
| `Field`                    | `label`, `hint?`, `error?`; its `children` snippet gets the `id`, `aria-describedby`, `aria-invalid` to spread on the control |
| `FormErrorSummary`         | `errors: { field?, message }[]`; an alert that takes focus and links each error to its field                                  |
| `Card.*`                   | `Root`, `Header`, `Title` (`level`), `Description`, `Content`, `Footer`                                                       |
| `Dialog.*`                 | bits-ui's dialog: `Root`, `Trigger`, `Close`, `Content`, `Header`, `Footer`, `Title`, `Description`                           |
| `Table.*`                  | `Root` (`label` names its scrollable region), `Header`, `Body`, `Row`, `Head`, `Cell`, `Caption`                              |
| `Badge`                    | Variants `default`, `secondary`, `outline`, `destructive`                                                                     |
| `Alert.*`                  | `Root` (`default` is a status, `destructive` an alert), `Title`, `Description`                                                |
| `Spinner`                  | A labelled status                                                                                                             |
| `Toaster`, `toast`         | svelte-sonner, styled with the tokens                                                                                         |
| `PageHeader`               | `title`, `description?`, `actions?` snippet; the page's `h1`                                                                  |
| `AppShell`                 | `appName`, `homeHref?`, `user?`, `nav?` and `actions?` snippets, `onSignOut?`; the skip link and `<main>`                     |
| `cn`                       | Class-name merging for Tailwind                                                                                               |

## Screens

Each screen renders from its props and reports actions through its callbacks; the app makes the API call.
`LoginScreen` is a whole page with its own `<main>`; the others belong inside `AppShell`. Each screen's props type
is exported beside it: `LoginScreenProps`, `AccountScreenProps`, `UsersScreenProps`, `RolesScreenProps`,
`AccessTokensScreenProps`.

| Screen               | Props                                                                                                                                                                                                                                                                                          | Callbacks                                                                                                                                                           |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LoginScreen`        | `appName`, `error?`, `busy?`, `ssoAvailable?`, `passwordAvailable?` (default true; false shows the SSO button only)                                                                                                                                                                            | `onSubmit({ username, password })`, `onSso?()`                                                                                                                      |
| `AccountScreen`      | `user { username, roles }`, `error?`, `busy?`, `saved?`, `passwordChange?` (default true), `ssoLinkAvailable?`, `ssoLinkBusy?`, `ssoLinked?`, `ssoLinkError?`                                                                                                                                  | `onChangePassword({ current, next })`, after checking only that the new password was entered twice the same; `onLinkSso?()`                                         |
| `UsersScreen`        | `users[] { id, username, roles, disabled }`, `roles[]`, `createError?`, `disableError?`, `enableError?`, `assignError?`, `revokeError?`, `resetPasswordError?`, `lockedOut?`, `busy?`, `created?`, `passwordReset?`, `localAccounts?` (default true; false offers enabling and disabling only) | `onCreate({ username, password, roles })`, `onDisable(id)`, `onEnable(id)`, `onAssign({ id, role })`, `onRevoke({ id, role })`, `onResetPassword({ id, password })` |
| `RolesScreen`        | `roles[] { name, permissions[] }` (read-only: roles are defined in code)                                                                                                                                                                                                                       |                                                                                                                                                                     |
| `AccessTokensScreen` | `tokens[] { id, name, scopes, expiresAt }`, `scopes[]`, `createError?`, `revokeError?`, `busy?`, `created? { name, token }`, `revoked?`                                                                                                                                                        | `onCreate({ name, scopes, ttl })` (`ttl` in seconds), `onRevoke(id)`, `onDismissCreated()`                                                                          |

### How screens learn the outcome

A screen never treats a callback's return as success. A form or dialog that submits through a callback keeps its
input, and the dialog stays open, until the app reports the outcome through props:

- `busy`: a call is in flight; submit buttons are disabled.
- `error` (Login, Account), or one error prop per action (Users, AccessTokens): the call failed, and every field
  keeps its value. A per-action error shows only with its action: Users shows `createError` in Add user,
  `resetPasswordError` in Reset password, `assignError` and `revokeError` in the roles dialog, and `disableError`
  and `enableError` on the page; AccessTokens shows `createError` with the new-token form and `revokeError` in the
  revoke dialog.
- `lockedOut` (Users): the last disable or role revocation was refused because no enabled user would be left to
  manage users. It shows its own message, in the roles dialog when that is open and on the page otherwise.
- The success signal for the action: `saved` (Account, change password), `created` and `passwordReset` (Users),
  `revoked` (AccessTokens revoke). Set it to `false` when the call starts and to `true` when it succeeds. The
  change to `true` acts as follows:
  - `saved` empties the three password fields.
  - `created` closes Add user and empties its username, both passwords and its roles.
  - `passwordReset` closes Reset password and empties both passwords.
  - `revoked` closes the revoke dialog.

  On AccessTokens, a new `created` token empties the new-token name and scopes.

- A dialog's password fields are emptied whenever it closes, for any reason: the success signal, Escape or the
  close button. Its other fields stay until it next opens, when Add user starts empty.
- The users list is the only source of the role checkboxes: a click calls `onAssign` or `onRevoke` and the box
  stays as the `users` prop says until the app passes the updated list.
- Direct actions (disable, enable, assign, revoke a role) have no form; the updated `users` prop is their outcome.

`AccessTokensScreen` shows `created.token` only while the prop holds it, with a copy action, and never stores it.
Its Done action calls `onDismissCreated()`; the app then clears `created`.

## Tests

From `ui/`:

```sh
pnpm install --frozen-lockfile
pnpm --filter @hom3lab/node-kit-ui exec playwright install --with-deps chromium
pnpm check && pnpm lint && pnpm test && pnpm build
```

Component tests run in Chromium through Vitest's browser mode, with an axe check in the light and the dark theme.
A machine whose Chromium is not the build the pinned Playwright expects sets `PW_CHROMIUM` to its executable.
