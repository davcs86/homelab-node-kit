import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { createServer } from 'vite';
import { describe, expect, it } from 'vitest';

const root = new URL('..', import.meta.url).pathname;

const EXPORTED = [
	'THEMES',
	'THEME_COOKIE',
	'parseTheme',
	'readTheme',
	'themeCookie',
	'setTheme',
	'getTheme',
	'Alert',
	'AppShell',
	'Badge',
	'Button',
	'Card',
	'Dialog',
	'Field',
	'FormErrorSummary',
	'Input',
	'Label',
	'PageHeader',
	'Spinner',
	'Table',
	'Toaster',
	'toast',
	'LoginScreen',
	'AccountScreen',
	'UsersScreen',
	'RolesScreen',
	'AccessTokensScreen'
];

describe('package', () => {
	it('the package builds and its exports resolve', async () => {
		// Unpacked inside the package, so the tarball's imports resolve to its installed dependencies.
		const dir = mkdtempSync(join(root, '.pack-'));
		try {
			execFileSync('pnpm', ['run', '--silent', 'build'], { cwd: root, stdio: 'pipe' });
			execFileSync('pnpm', ['pack', '--pack-destination', dir], { cwd: root, stdio: 'pipe' });
			execFileSync('sh', ['-c', 'tar -xzf *.tgz'], { cwd: dir });
			const pkgDir = join(dir, 'package');
			const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));

			expect(Object.keys(pkg.exports['.'])).toEqual(['types', 'svelte']);
			for (const target of [
				pkg.exports['.'].types,
				pkg.exports['.'].svelte,
				pkg.exports['./tokens.css'],
				pkg.exports['./tailwind.css']
			]) {
				expect(existsSync(join(pkgDir, target)), target).toBe(true);
			}
			expect(existsSync(join(pkgDir, 'src'))).toBe(false);
			expect(existsSync(join(pkgDir, 'tests'))).toBe(false);

			const server = await createServer({
				root: pkgDir,
				configFile: false,
				logLevel: 'silent',
				plugins: [svelte()],
				server: { middlewareMode: true, hmr: false, watch: null }
			});
			try {
				const mod = await server.ssrLoadModule(join(pkgDir, pkg.exports['.'].svelte));
				expect(Object.keys(mod)).toEqual(expect.arrayContaining(EXPORTED));
				expect(Object.keys(mod.Dialog)).toEqual(
					expect.arrayContaining(['Root', 'Content', 'Title'])
				);
			} finally {
				await server.close();
			}
			const types = readFileSync(join(pkgDir, pkg.exports['.'].types), 'utf8');
			for (const screen of ['Login', 'Account', 'Users', 'Roles', 'AccessTokens']) {
				expect(types).toContain(`${screen}Screen`);
				expect(types).toMatch(new RegExp(`\\btype ${screen}ScreenProps\\b`));
			}
			expect(Object.keys(pkg.peerDependencies).sort()).toEqual(['@sveltejs/kit', 'svelte']);
			expect(readFileSync(join(pkgDir, pkg.exports['./tailwind.css']), 'utf8')).toContain(
				"@import './tokens.css';"
			);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	}, 120_000);
});
