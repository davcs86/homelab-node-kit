import { Code, ConnectError } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';
import { toHttpError } from '../src/index.js';

describe('toHttpError', () => {
	it('toHttpError never forwards an internal message', () => {
		const cases: [unknown, number][] = [
			[new ConnectError('internal detail', Code.PermissionDenied), 403],
			[new ConnectError('internal detail', Code.Unauthenticated), 401],
			[new ConnectError('internal detail', Code.ResourceExhausted), 429],
			[new ConnectError('internal detail', Code.InvalidArgument), 400],
			[new ConnectError('internal detail', Code.Unavailable), 503],
			[new ConnectError('internal detail', Code.DeadlineExceeded), 503],
			[
				new ConnectError('internal detail', Code.Unknown, undefined, undefined, new TypeError('x')),
				503
			],
			[new ConnectError('internal detail', Code.Internal), 500],
			[new ConnectError('internal detail', Code.NotFound), 404],
			[new ConnectError('internal detail', Code.AlreadyExists), 409],
			[new ConnectError('internal detail', Code.FailedPrecondition), 409],
			[new ConnectError('internal detail', Code.Aborted), 500],
			[new TypeError('internal detail'), 500]
		];
		for (const [err, status] of cases) {
			const http = toHttpError(err);
			expect(http.status).toBe(status);
			expect(JSON.stringify(http.body)).not.toContain('internal detail');
			// Retry timing belongs to the API, so no text names a duration.
			expect(http.body.message).not.toMatch(/second|minute|hour/);
		}
	});
});
