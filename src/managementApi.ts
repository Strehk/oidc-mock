import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Account, AccountStore } from './accounts.js';
import type { MockConfig } from './config.js';

/**
 * The part of Logto's Management API that manages a user's account, answering with Logto's shapes
 * and error codes, so an app's account management runs against the mock unchanged:
 *
 * - `GET /users/{id}`, `GET /users/{id}/has-password`
 * - `PATCH /users/{id}/password`, `PATCH /users/{id}/password/expiration`, `PATCH /users/{id}/is-suspended`
 * - `GET /users/{id}/mfa-verifications`, `DELETE /users/{id}/mfa-verifications/{verificationId}`
 * - `DELETE /users/{id}/identities/{target}`
 * - `GET /users/{id}/sessions`, `DELETE /users/{id}/sessions/{sessionId}`
 * - `GET /logs?userId=…&page=…&page_size=…`
 * - `GET /sign-in-exp`, only its `passwordExpiration`
 *
 * The caller has already been checked for a bearer token.
 */

export class ManagementApiError extends Error {
	constructor(
		readonly status: number,
		readonly code: string,
		message: string
	) {
		super(message);
	}
}

type Route = {
	method: string;
	path: string[];
	url: URL;
	body: () => Promise<Record<string, unknown>>;
};

export async function handleManagementApi({
	config,
	accounts,
	route,
	res
}: {
	config: MockConfig;
	accounts: AccountStore;
	route: Route;
	res: ServerResponse;
}) {
	const [collection, userId, sub, subId, ...rest] = route.path;
	if (collection === 'logs' && userId === undefined && route.method === 'GET') return logs(accounts, route.url, res);
	if (collection === 'sign-in-exp' && userId === undefined && route.method === 'GET') {
		// the one setting account management depends on; Logto answers the whole sign-in experience
		return json(res, 200, {
			passwordExpiration: config.password_expiration_policy
				? { enabled: true, validPeriodDays: 3650 }
				: { enabled: false }
		});
	}
	if (collection !== 'users' || !userId || rest.length) throw notFound(route);

	const account = accounts.get(userId);
	if (!account) {
		throw new ManagementApiError(404, 'entity.not_exists_with_id', `The user with ID \`${userId}\` does not exist.`);
	}
	const key = `${route.method} ${sub ?? ''}${subId === undefined ? '' : '/:id'}`;

	switch (key) {
		case 'GET ':
			return json(res, 200, userJson(account, route.url.searchParams.has('includeSsoIdentities')));
		case 'GET has-password':
			return json(res, 200, { hasPassword: account.hasPassword });
		case 'PATCH password': {
			const { password } = await route.body();
			if (typeof password !== 'string' || !password) throw invalidInput('password is required.');
			if (subId === undefined) {
				account.hasPassword = true;
				// a new password starts a new expiry period
				account.passwordExpired = false;
				accounts.touch(account);
				return json(res, 200, userJson(account, false));
			}
			throw notFound(route);
		}
		case 'PATCH password/:id': {
			if (subId !== 'expiration') throw notFound(route);
			if (!config.password_expiration_policy) {
				throw new ManagementApiError(
					400,
					'password_policy.expiration_not_enabled',
					'Password expiration policy is not enabled in the sign-in experience settings.'
				);
			}
			const { isExpired } = await route.body();
			if (typeof isExpired !== 'boolean') throw invalidInput('isExpired must be a boolean.');
			account.passwordExpired = isExpired;
			accounts.touch(account);
			return json(res, 200, userJson(account, false));
		}
		case 'PATCH is-suspended': {
			const { isSuspended } = await route.body();
			if (typeof isSuspended !== 'boolean') throw invalidInput('isSuspended must be a boolean.');
			account.isSuspended = isSuspended;
			// Logto signs a suspended user out everywhere
			if (isSuspended) accounts.revokeAllSessions(account);
			accounts.touch(account);
			return json(res, 200, userJson(account, false));
		}
		case 'GET mfa-verifications':
			return json(res, 200, account.mfaVerifications);
		case 'DELETE mfa-verifications/:id': {
			const index = account.mfaVerifications.findIndex((factor) => factor.id === subId);
			if (index < 0) {
				throw new ManagementApiError(404, 'entity.not_found', 'The MFA verification does not exist.');
			}
			account.mfaVerifications.splice(index, 1);
			accounts.touch(account);
			return noContent(res);
		}
		case 'DELETE identities/:id': {
			if (!subId || !(subId in account.identities)) {
				throw new ManagementApiError(404, 'user.identity_not_exist', 'The social identity does not exist.');
			}
			delete account.identities[subId];
			accounts.touch(account);
			return json(res, 200, userJson(account, false));
		}
		case 'GET sessions':
			return json(res, 200, {
				sessions: accounts.activeSessions(account).map((session) => sessionJson(account, session))
			});
		case 'DELETE sessions/:id': {
			if (!subId || !accounts.revokeSession(account, subId)) {
				throw new ManagementApiError(404, 'oidc.session_not_found', 'The session does not exist.');
			}
			return noContent(res);
		}
		default:
			throw notFound(route);
	}
}

function notFound(route: Route) {
	return new ManagementApiError(404, 'oidc_mock.no_endpoint', `${route.method} /${route.path.join('/')} is no endpoint of the mock`);
}

function invalidInput(message: string) {
	return new ManagementApiError(400, 'guard.invalid_input', message);
}

function userJson(account: Account, includeSsoIdentities: boolean) {
	return {
		id: account.id,
		username: account.username,
		primaryEmail: account.primaryEmail,
		primaryPhone: account.primaryPhone,
		name: account.name,
		avatar: account.avatar,
		customData: {},
		identities: account.identities,
		lastSignInAt: account.lastSignInAt,
		createdAt: account.createdAt,
		updatedAt: account.updatedAt,
		profile: account.profile,
		applicationId: null,
		cimdClientId: null,
		isSuspended: account.isSuspended,
		hasPassword: account.hasPassword,
		hasPrimaryEmail: account.primaryEmail !== null,
		hasPrimaryPhone: account.primaryPhone !== null,
		...(includeSsoIdentities ? { ssoIdentities: [] } : {})
	};
}

function sessionJson(account: Account, session: ReturnType<AccountStore['activeSessions']>[number]) {
	return {
		payload: {
			exp: Math.floor(session.expiresAt / 1000),
			iat: session.loginTs,
			jti: session.id,
			uid: session.id,
			kind: 'Session',
			loginTs: session.loginTs,
			accountId: account.id,
			authorizations: { [session.clientId]: { sid: session.id, grantId: session.id, persistsLogout: false } }
		},
		lastSubmission: { interactionEvent: 'SignIn', userId: account.id, verificationRecords: [] },
		clientId: session.clientId,
		accountId: account.id,
		expiresAt: session.expiresAt
	};
}

function logs(accounts: AccountStore, url: URL, res: ServerResponse) {
	const page = Math.max(1, Number(url.searchParams.get('page') ?? 1) || 1);
	const pageSize = Math.min(100, Math.max(1, Number(url.searchParams.get('page_size') ?? 20) || 20));
	const all = accounts
		.logs(url.searchParams.get('userId') ?? undefined)
		.filter((entry) => !url.searchParams.get('logKey') || entry.key === url.searchParams.get('logKey'));
	res.setHeader('Total-Number', String(all.length));
	return json(
		res,
		200,
		all.slice((page - 1) * pageSize, page * pageSize).map((entry) => ({ tenantId: 'default', ...entry }))
	);
}

export function json(res: ServerResponse, status: number, body: unknown) {
	res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
	res.end(JSON.stringify(body));
	return true;
}

function noContent(res: ServerResponse) {
	res.writeHead(204).end();
	return true;
}

export async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
	const chunks: Buffer[] = [];
	for await (const chunk of req) chunks.push(chunk as Buffer);
	const text = Buffer.concat(chunks).toString('utf8');
	try {
		const parsed: unknown = JSON.parse(text || '{}');
		if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
	} catch {
		// falls through
	}
	throw new ManagementApiError(400, 'guard.invalid_input', 'The body is no JSON object.');
}
