import prettier from 'eslint-config-prettier';
import js from '@eslint/js';
import { defineConfig, globalIgnores } from 'eslint/config';
import globals from 'globals';
import ts from 'typescript-eslint';

export default defineConfig(
	globalIgnores(['**/dist/', '**/src/gen/']),
	js.configs.recommended,
	ts.configs.recommended,
	prettier,
	{
		languageOptions: { globals: { ...globals.node } },
		rules: {
			// typescript-eslint recommends against no-undef on TypeScript projects.
			'no-undef': 'off'
		}
	}
);
