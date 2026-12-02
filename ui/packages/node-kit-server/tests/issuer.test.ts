import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { checkIssuer } from '../src/index.js';

describe('checkIssuer', () => {
	it('follows the shared fixture, as go/mcp does for MCP_OAUTH_ISSUER', () => {
		const fixture = JSON.parse(
			readFileSync(new URL('../../../../testdata/issuers.json', import.meta.url), 'utf8')
		) as { accepted: string[]; refused: { case: string; issuer: string }[] };
		expect(fixture.accepted.length).toBeGreaterThan(0);
		expect(fixture.refused.length).toBeGreaterThan(0);
		for (const issuer of fixture.accepted) expect(() => checkIssuer(issuer), issuer).not.toThrow();
		for (const { case: name, issuer } of fixture.refused) {
			expect(() => checkIssuer(issuer), name).toThrow();
		}
	});
});
