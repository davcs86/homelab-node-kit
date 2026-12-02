import { Code, ConnectError } from '@connectrpc/connect';
import { error, isHttpError, type HttpError } from '@sveltejs/kit';
import { AdminRefusal_Reason, AdminRefusalSchema } from './gen/nodekit/identity/v1/admin_pb.js';

// Fixed texts: the API's own message never reaches the browser.
const ANSWERS: Partial<Record<Code, [number, string]>> = {
	[Code.InvalidArgument]: [400, 'The request is not valid'],
	[Code.NotFound]: [404, 'That no longer exists'],
	[Code.AlreadyExists]: [409, 'That name is already taken'],
	[Code.FailedPrecondition]: [409, 'That is not possible for this account'],
	[Code.Unauthenticated]: [401, 'Sign in to continue'],
	[Code.PermissionDenied]: [403, 'You do not have access to this'],
	[Code.ResourceExhausted]: [429, 'Too many attempts, try again later'],
	[Code.Unavailable]: [503, 'The service is not responding, try again soon'],
	[Code.DeadlineExceeded]: [503, 'The service is not responding, try again soon']
};
const OTHER: [number, string] = [500, 'Something went wrong'];

// fetch rejects with a TypeError when the network fails; Connect reports it as unknown.
const codeOf = (err: ConnectError) =>
	err.code === Code.Unknown && err.cause instanceof TypeError ? Code.Unavailable : err.code;

/** The SvelteKit error to throw for `err`, a failed API call, without the API's message. */
export function toHttpError(err: unknown): HttpError {
	if (isHttpError(err)) return err;
	const [status, message] = (err instanceof ConnectError && ANSWERS[codeOf(err)]) || OTHER;
	try {
		error(status, message);
	} catch (e) {
		return e as HttpError;
	}
}

/** Whether `err` is the API refusing a change that would leave no one able to manage users. */
export function lastManagerRefused(err: unknown): boolean {
	return (
		err instanceof ConnectError &&
		err.code === Code.FailedPrecondition &&
		err.findDetails(AdminRefusalSchema).some((d) => d.reason === AdminRefusal_Reason.LAST_MANAGER)
	);
}
