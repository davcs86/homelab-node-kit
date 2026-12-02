import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = new URL('..', import.meta.url).pathname;

// Every condition name used anywhere in an exports map.
function conditions(exports: unknown): string[] {
	if (typeof exports !== 'object' || exports === null) return [];
	return Object.entries(exports).flatMap(([key, value]) => [
		...(key.startsWith('.') ? [] : [key]),
		...conditions(value)
	]);
}

describe('package', () => {
	it('the package exposes no browser entry', () => {
		const dir = mkdtempSync(join(tmpdir(), 'node-kit-server-pack-'));
		try {
			execFileSync('pnpm', ['run', '--silent', 'build'], { cwd: root, stdio: 'pipe' });
			execFileSync('pnpm', ['pack', '--pack-destination', dir], { cwd: root, stdio: 'pipe' });
			execFileSync('sh', ['-c', 'tar -xzf *.tgz'], { cwd: dir });
			const pkg = JSON.parse(readFileSync(join(dir, 'package', 'package.json'), 'utf8'));

			expect([...new Set(conditions(pkg.exports))].sort()).toEqual(['node', 'types']);
			expect(pkg.browser).toBeUndefined();
			const entry = pkg.exports['.'];
			const js = readFileSync(join(dir, 'package', entry.node), 'utf8');
			expect(js).toContain("import '$app/server';");
			expect(readFileSync(join(dir, 'package', entry.types), 'utf8')).toContain('createApiClient');
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	}, 60_000);
});
