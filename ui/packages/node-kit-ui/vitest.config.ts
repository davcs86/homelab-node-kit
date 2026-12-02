import { svelte } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { playwright } from '@vitest/browser-playwright';
import { defineConfig } from 'vitest/config';

// CI installs Playwright's own Chromium; a machine with another build sets PW_CHROMIUM.
const executablePath = process.env.PW_CHROMIUM || undefined;

export default defineConfig({
	plugins: [tailwindcss(), svelte()],
	test: {
		expect: { requireAssertions: true },
		restoreMocks: true,
		projects: [
			{
				extends: true,
				test: {
					name: 'browser',
					include: ['tests/**/*.browser.test.ts'],
					setupFiles: ['tests/setup.ts'],
					browser: {
						enabled: true,
						headless: true,
						provider: playwright({ launchOptions: { executablePath } }),
						instances: [{ browser: 'chromium' }]
					}
				}
			},
			{
				extends: true,
				test: { name: 'node', environment: 'node', include: ['tests/**/*.node.test.ts'] }
			}
		]
	}
});
