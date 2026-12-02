import { describe, expect, it } from 'vitest';
import { originGuard } from '../src/index.js';
import { fakeEvent } from './stub-api.js';

const guard = originGuard('https://app.example.test/ignored-path');
const resolve = async () => new Response('resolved');
const status = async (method: string, headers: Record<string, string> = {}) =>
	(await guard({ event: fakeEvent({ method, headers }).event, resolve })).status;

describe('originGuard', () => {
	it('originGuard answers 400 to a foreign Origin and passes same-origin', async () => {
		expect(await status('POST', { origin: 'https://evil.example' })).toBe(400);
		expect(await status('GET', { origin: 'https://evil.example' })).toBe(400);
		expect(await status('POST', { origin: 'null' })).toBe(400);
		expect(await status('POST', { origin: 'https://app.example.test' })).toBe(200);
	});

	it('originGuard passes GET without Origin', async () => {
		expect(await status('GET')).toBe(200);
		expect(await status('HEAD')).toBe(200);
	});

	it('checks the Referer of a POST without Origin', async () => {
		expect(await status('POST')).toBe(400);
		expect(await status('POST', { referer: 'https://evil.example/app.example.test' })).toBe(400);
		expect(await status('POST', { referer: 'not a url' })).toBe(400);
		expect(await status('POST', { referer: 'https://app.example.test/login' })).toBe(200);
		for (const method of ['PUT', 'PATCH', 'DELETE', 'patch']) {
			expect(await status(method)).toBe(400);
			expect(await status(method, { referer: 'https://evil.example/' })).toBe(400);
			expect(await status(method, { referer: 'https://app.example.test/x' })).toBe(200);
		}
		expect(await status('get')).toBe(200);
	});

	it('a same-origin Origin decides, whatever the Referer', async () => {
		const headers = { origin: 'https://app.example.test', referer: 'https://evil.example/' };
		expect(await status('POST', headers)).toBe(200);
	});
});
