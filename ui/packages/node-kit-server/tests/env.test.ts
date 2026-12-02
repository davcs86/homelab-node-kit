import { describe, expect, it } from 'vitest';
import { loadEnv, type EnvSpec } from '../src/index.js';

type Env = { token: string; port: number; scopes?: string };

const spec: EnvSpec<Env> = {
	token: {
		name: 'INTERNAL_API_TOKEN',
		parse: (v) => {
			if (v.length < 32) throw new Error(`too short: ${v}`);
			return v;
		}
	},
	port: { name: 'PORT', parse: Number },
	scopes: { name: 'OIDC_SCOPES', parse: String, optional: true }
};

describe('loadEnv', () => {
	it('loadEnv refuses a missing required variable and never prints a value', () => {
		const secret = 'short-secret-value';
		const load = () => loadEnv(spec, { INTERNAL_API_TOKEN: secret, PORT: '' });
		expect(load).toThrow('invalid environment: INTERNAL_API_TOKEN, PORT');
		try {
			load();
		} catch (e) {
			expect(String(e)).not.toContain(secret);
		}
	});

	it('reads declared variables, allows a missing optional one and ignores undeclared ones', () => {
		const env = loadEnv(spec, {
			INTERNAL_API_TOKEN: 'x'.repeat(32),
			PORT: '3000',
			UNRELATED: 'anything'
		});
		expect(env).toEqual({ token: 'x'.repeat(32), port: 3000, scopes: undefined });
	});
});
