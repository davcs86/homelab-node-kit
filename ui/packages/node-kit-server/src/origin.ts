import type { Handle } from '@sveltejs/kit/hooks';

const sameOrigin = (value: string, origin: string) =>
	URL.canParse(value) && new URL(value).origin === origin;

/**
 * Answers 400 to a request whose `Origin` is not `origin`, or, for a method other than GET and HEAD
 * that has no `Origin`, whose `Referer` is not on `origin`.
 */
export function originGuard(origin: string): Handle {
	if (!URL.canParse(origin)) throw new Error('originGuard: origin must be a URL');
	const expected = new URL(origin).origin;
	return ({ event, resolve }) => {
		const { method, headers } = event.request;
		const sent = headers.get('origin');
		const ok =
			sent !== null
				? sent === expected
				: method === 'GET' ||
					method === 'HEAD' ||
					sameOrigin(headers.get('referer') ?? '', expected);
		if (!ok) return new Response('Bad origin', { status: 400 });
		return resolve(event);
	};
}
