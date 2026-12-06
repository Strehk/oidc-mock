import type { IncomingMessage, ServerResponse } from 'node:http';
import { findClient, redirectUriAllowed, type MockClient, type MockConfig } from './config.js';
import type { SigningKey } from './keys.js';
import { loginPage, messagePage, newPasswordPage } from './pages.js';
import { createAccountStore, FORGOT_PASSWORD_LOG_KEY, SIGN_IN_LOG_KEY, type AccountStore } from './accounts.js';
import { handleManagementApi, json as plainJson, ManagementApiError, readJsonBody } from './managementApi.js';
import { sign, verify, verifyAny, withoutReserved, type Grant } from './tokens.js';
import { createHash, timingSafeEqual } from 'node:crypto';

export type ProviderOptions = {
	/** Called on every request, so a watched config applies without a restart. */
	config: () => MockConfig;
	key: SigningKey;
};

export type HandleOptions = {
	/**
	 * Also serve the Logto-style Management API under `<base_path without /oidc>/api`: subject tokens
	 * for impersonation and account management (`managementApi.ts`). It lives outside `base_path`,
	 * so only the back channel turns it on – in the Vite middleware it could shadow the app's own
	 * `/api` routes.
	 */
	managementApi?: boolean;
};

export type Provider = {
	/** Handles the request if its path is below `base_path` and returns whether it did. */
	handle(req: IncomingMessage, res: ServerResponse, options?: HandleOptions): Promise<boolean>;
	metadata(): Record<string, unknown>;
	/** The accounts behind the users, which the Management API changes and sign-in obeys. */
	accounts: AccountStore;
};

class OAuthError extends Error {
	constructor(
		readonly error: string,
		description: string,
		readonly status = 400
	) {
		super(description);
	}
}

/** Metadata fields that go into the access token but are no user claims. */
const tokenMeta = new Set(['client_id', 'scope', 'auth_time', 'azp', 'nonce', 'sid']);

const codeTtl = 120;
/** Logto's subject tokens live for ten minutes as well. */
const subjectTokenTtl = 600;

const tokenExchangeGrant = 'urn:ietf:params:oauth:grant-type:token-exchange';
const tokenTypes = {
	access_token: 'urn:ietf:params:oauth:token-type:access_token',
	id_token: 'urn:ietf:params:oauth:token-type:id_token',
	jwt: 'urn:ietf:params:oauth:token-type:jwt'
};

/** Logto puts its Management API next to the issuer: `<origin>/oidc` → `<origin>/api`. */
function managementApiPath(basePath: string) {
	return basePath.replace(/\/oidc$/, '') + '/api';
}

export function createProvider({ config: getConfig, key }: ProviderOptions): Provider {
	/**
	 * Codes and subject tokens are single-use. Stateless JWTs otherwise, so only redeemed ones need
	 * remembering.
	 */
	const redeemedCodes = new Map<string, number>();
	const accounts = createAccountStore(getConfig);

	function metadata() {
		const config = getConfig();
		const { issuer } = config;
		const claims = new Set(['sub']);
		for (const user of config.users) for (const claim of Object.keys(user.claims)) claims.add(claim);
		return {
			issuer,
			authorization_endpoint: `${issuer}/authorize`,
			token_endpoint: `${issuer}/token`,
			userinfo_endpoint: `${issuer}/userinfo`,
			jwks_uri: `${issuer}/jwks`,
			end_session_endpoint: `${issuer}/end_session`,
			introspection_endpoint: `${issuer}/introspect`,
			revocation_endpoint: `${issuer}/revoke`,
			response_types_supported: ['code'],
			response_modes_supported: ['query'],
			grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials', tokenExchangeGrant],
			subject_types_supported: ['public'],
			id_token_signing_alg_values_supported: ['RS256'],
			token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
			code_challenge_methods_supported: ['S256', 'plain'],
			scopes_supported: ['openid', 'profile', 'email', 'phone', 'address', 'offline_access'],
			claims_supported: [...claims],
			authorization_response_iss_parameter_supported: true
		};
	}

	async function handle(req: IncomingMessage, res: ServerResponse, options: HandleOptions = {}) {
		const config = getConfig();
		const url = new URL(req.url ?? '/', 'http://oidc-mock');
		const base = config.base_path;
		const apiPrefix = `${managementApiPath(base)}/`;
		const managementApi = options.managementApi && url.pathname.startsWith(apiPrefix);
		if (!managementApi && url.pathname !== base && !url.pathname.startsWith(base + '/')) return false;
		if (managementApi) return await serveManagementApi(config, req, res, url, url.pathname.slice(apiPrefix.length));
		const path = url.pathname.slice(base.length) || '/';

		try {
			if (req.method === 'OPTIONS') {
				cors(res);
				res.writeHead(204).end();
				return true;
			}
			const route = `${req.method} ${path}`;
			switch (route) {
				case 'GET /.well-known/openid-configuration':
				case 'GET /.well-known/oauth-authorization-server':
					return json(res, 200, metadata());
				case 'GET /jwks':
					return json(res, 200, { keys: [key.publicJwk] });
				case 'GET /authorize':
					return authorizeGet(config, url.searchParams, res);
				case 'POST /authorize':
					return await authorizePost(config, await readForm(req), res, req.headers["user-agent"]);
				case 'POST /token':
					return await token(config, req, await readForm(req), res);
				case 'GET /userinfo':
				case 'POST /userinfo':
					return await userinfo(config, req, res);
				case 'POST /introspect':
					return await introspect(config, await readForm(req), res);
				case 'POST /revoke':
					cors(res);
					res.writeHead(200).end();
					return true;
				case 'GET /end_session':
				case 'POST /end_session': {
					const params =
						req.method === 'GET' ? url.searchParams : new URLSearchParams(await readBody(req));
					return endSession(params, res);
				}
				default:
					return json(res, 404, { error: 'not_found', error_description: `${route} is no endpoint` });
			}
		} catch (error) {
			if (error instanceof OAuthError) {
				if (error.status === 401) res.setHeader('WWW-Authenticate', 'Basic realm="oidc-mock"');
				return json(res, error.status, { error: error.error, error_description: error.message });
			}
			console.error('[oidc-mock]', error);
			return json(res, 500, { error: 'server_error', error_description: String(error) });
		}
	}

	/** Logto's Management API: subject tokens and account management, behind an M2M bearer token. */
	async function serveManagementApi(
		config: MockConfig,
		req: IncomingMessage,
		res: ServerResponse,
		url: URL,
		path: string
	) {
		try {
			if (path === 'subject-tokens' && req.method === 'POST') return await createSubjectToken(config, req, res);
			if (!(await hasAccessToken(config, req))) {
				res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
				return plainJson(res, 401, { code: 'auth.unauthorized', message: 'Missing or invalid access token.' });
			}
			return await handleManagementApi({
				config,
				accounts,
				route: {
					method: req.method ?? 'GET',
					path: path.split('/').filter(Boolean).map(decodeURIComponent),
					url,
					body: () => readJsonBody(req)
				},
				res
			});
		} catch (error) {
			if (error instanceof ManagementApiError) {
				return plainJson(res, error.status, { code: error.code, message: error.message });
			}
			if (error instanceof OAuthError) {
				return json(res, error.status, { error: error.error, error_description: error.message });
			}
			console.error('[oidc-mock]', error);
			return plainJson(res, 500, { code: 'unknown', message: String(error) });
		}
	}

	async function hasAccessToken(config: MockConfig, req: IncomingMessage) {
		const bearer = req.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1] ?? '';
		return verify(key, 'access', bearer, config.issuer).then(
			() => true,
			() => false
		);
	}

	/** Checks client and redirect URI. Without both there is nowhere safe to send an error. */
	function validateAuthorizeRequest(config: MockConfig, params: Record<string, string>) {
		if (!params.client_id) return 'The request has no client_id.';
		const client = findClient(config, params.client_id);
		if (!client) return `Unknown client_id "${params.client_id}". Add it under "clients" in the config.`;
		if (!params.redirect_uri) return 'The request has no redirect_uri.';
		try {
			new URL(params.redirect_uri);
		} catch {
			return `redirect_uri "${params.redirect_uri}" is no absolute URL.`;
		}
		if (!redirectUriAllowed(client, params.redirect_uri)) {
			return `redirect_uri "${params.redirect_uri}" is not allowed for client "${client.client_id}".`;
		}
		return undefined;
	}

	function authorizeGet(config: MockConfig, search: URLSearchParams, res: ServerResponse) {
		const params = Object.fromEntries(search);
		const invalid = validateAuthorizeRequest(config, params);
		if (invalid) return html(res, 400, messagePage('Invalid request', invalid));

		if (params.response_type !== 'code') {
			return redirectWithError(res, config, params, 'unsupported_response_type', 'Only "code" is supported.');
		}
		if (params.prompt?.split(' ').includes('none')) {
			return redirectWithError(res, config, params, 'login_required', 'oidc-mock keeps no sessions.');
		}
		return html(res, 200, loginPage({ config, params }));
	}

	async function authorizePost(
		config: MockConfig,
		form: URLSearchParams,
		res: ServerResponse,
		userAgent: string | undefined
	) {
		let params: Record<string, string>;
		try {
			params = JSON.parse(form.get('params') ?? '');
		} catch {
			return html(res, 400, messagePage('Invalid request', 'The login form lost its parameters.'));
		}
		const invalid = validateAuthorizeRequest(config, params);
		if (invalid) return html(res, 400, messagePage('Invalid request', invalid));

		let sub: string;
		let claims: Record<string, unknown>;
		let preset: boolean;
		if (form.has('custom')) {
			const customSub = form.get('custom_sub')?.trim() ?? '';
			const customClaims = form.get('custom_claims') ?? '';
			const retry = (error: string) =>
				html(res, 400, loginPage({ config, params, error, customSub, customClaims }));
			if (!config.custom_login) return retry('Custom claims are disabled in the config.');
			let parsed: unknown = {};
			if (customClaims.trim()) {
				try {
					parsed = JSON.parse(customClaims);
				} catch (error) {
					return retry(`The claims are no valid JSON: ${(error as Error).message}`);
				}
			}
			if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
				return retry('The claims must be a JSON object.');
			}
			claims = parsed as Record<string, unknown>;
			sub = customSub || (typeof claims.sub === 'string' ? claims.sub : '');
			if (!sub) return retry('Enter a sub.');
			preset = false;
		} else {
			const user = config.users.find((candidate) => candidate.sub === form.get('sub'));
			if (!user) {
				return html(res, 400, loginPage({ config, params, error: `Unknown user "${form.get('sub')}".` }));
			}
			({ sub, claims } = user);
			preset = true;
		}

		// What the account at the provider says about signing in: suspended, or a new password due
		const account = accounts.ensure(sub, claims);
		const refuse = (reason: string) => {
			accounts.record({
				payload: { key: SIGN_IN_LOG_KEY, result: 'Error', error: reason, userId: sub, applicationId: params.client_id, userAgent }
			});
			return html(res, 403, loginPage({ config, params, error: reason }));
		};
		if (account.isSuspended) return refuse(`The account "${sub}" is suspended.`);
		// Logto's forgot-password flow, started with `first_screen=reset_password`, ends in a new
		// password too; a sign-in follows it here rather than a second visit to the login page
		const reset = params.first_screen === 'reset_password';
		if (reset || (account.hasPassword && account.passwordExpired)) {
			const newPassword = form.get('new_password');
			if (!newPassword) return html(res, 200, newPasswordPage({ fields: [...form], reset }));
			account.hasPassword = true;
			account.passwordExpired = false;
			accounts.touch(account);
			if (reset) {
				accounts.record({
					payload: { key: FORGOT_PASSWORD_LOG_KEY, result: 'Success', userId: sub, applicationId: params.client_id, userAgent }
				});
			}
		}
		const session = accounts.startSession({
			account,
			clientId: params.client_id!,
			ttl: config.tokens.refresh_token_ttl,
			userAgent
		});
		accounts.record({
			payload: {
				key: SIGN_IN_LOG_KEY,
				result: 'Success',
				userId: sub,
				applicationId: params.client_id,
				sessionId: session.id,
				userAgent
			}
		});

		const grant: Grant = {
			sub,
			sid: session.id,
			claims: withoutReserved(claims),
			preset,
			client_id: params.client_id!,
			scope: params.scope ?? '',
			auth_time: Math.floor(Date.now() / 1000),
			nonce: params.nonce,
			redirect_uri: params.redirect_uri,
			code_challenge: params.code_challenge,
			code_challenge_method: params.code_challenge
				? (params.code_challenge_method ?? 'plain')
				: undefined
		};
		const code = await sign(key, 'code', { grant }, {
			issuer: config.issuer,
			audience: grant.client_id,
			subject: sub,
			ttl: codeTtl
		});

		const target = new URL(params.redirect_uri!);
		target.searchParams.set('code', code);
		if (params.state !== undefined) target.searchParams.set('state', params.state);
		target.searchParams.set('iss', config.issuer);
		return redirect(res, target.toString());
	}

	function redirectWithError(
		res: ServerResponse,
		config: MockConfig,
		params: Record<string, string>,
		error: string,
		description: string
	) {
		const target = new URL(params.redirect_uri!);
		target.searchParams.set('error', error);
		target.searchParams.set('error_description', description);
		if (params.state !== undefined) target.searchParams.set('state', params.state);
		target.searchParams.set('iss', config.issuer);
		return redirect(res, target.toString());
	}

	function authenticateClient(config: MockConfig, req: IncomingMessage, form: URLSearchParams): MockClient {
		let clientId = form.get('client_id') ?? undefined;
		let secret = form.get('client_secret') ?? undefined;
		const header = req.headers.authorization;
		if (header?.startsWith('Basic ')) {
			const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
			const colon = decoded.indexOf(':');
			clientId = decodeURIComponent(decoded.slice(0, colon));
			secret = decodeURIComponent(decoded.slice(colon + 1));
		}
		if (!clientId) throw new OAuthError('invalid_client', 'No client_id given.', 401);
		const client = findClient(config, clientId);
		if (!client) throw new OAuthError('invalid_client', `Unknown client_id "${clientId}".`, 401);
		if (client.client_secret !== undefined && !safeEqual(client.client_secret, secret ?? '')) {
			throw new OAuthError('invalid_client', 'Wrong client_secret.', 401);
		}
		return client;
	}

	async function token(config: MockConfig, req: IncomingMessage, form: URLSearchParams, res: ServerResponse) {
		cors(res);
		const client = authenticateClient(config, req, form);
		const grantType = form.get('grant_type');
		if (grantType === 'client_credentials') return await clientCredentials(config, client, form, res);
		if (grantType === tokenExchangeGrant) return await tokenExchange(config, client, form, res);
		let grant: Grant;

		if (grantType === 'authorization_code') {
			const code = form.get('code') ?? '';
			let payload;
			try {
				payload = await verify(key, 'code', code, config.issuer);
			} catch {
				throw new OAuthError('invalid_grant', 'The code is invalid or expired.');
			}
			grant = payload.grant as Grant;
			if (grant.client_id !== client.client_id) {
				throw new OAuthError('invalid_grant', 'The code was issued to another client.');
			}
			pruneRedeemed();
			if (redeemedCodes.has(payload.jti!)) throw new OAuthError('invalid_grant', 'The code was already used.');
			redeemedCodes.set(payload.jti!, payload.exp!);
			if (grant.redirect_uri !== form.get('redirect_uri')) {
				throw new OAuthError('invalid_grant', 'redirect_uri does not match the authorization request.');
			}
			if (grant.code_challenge) {
				const verifier = form.get('code_verifier');
				if (!verifier) throw new OAuthError('invalid_grant', 'code_verifier is missing.');
				const expected =
					grant.code_challenge_method === 'S256'
						? createHash('sha256').update(verifier).digest('base64url')
						: verifier;
				if (expected !== grant.code_challenge) {
					throw new OAuthError('invalid_grant', 'code_verifier does not match the code_challenge.');
				}
			}
		} else if (grantType === 'refresh_token') {
			let payload;
			try {
				payload = await verify(key, 'refresh', form.get('refresh_token') ?? '', config.issuer);
			} catch {
				throw new OAuthError('invalid_grant', 'The refresh token is invalid or expired.');
			}
			grant = payload.grant as Grant;
			if (grant.client_id !== client.client_id) {
				throw new OAuthError('invalid_grant', 'The refresh token was issued to another client.');
			}
			if (grant.sid && accounts.isRevoked(grant.sid)) {
				throw new OAuthError('invalid_grant', 'The session of the refresh token was revoked.');
			}
			if (accounts.get(grant.sub)?.isSuspended) {
				throw new OAuthError('invalid_grant', `The account "${grant.sub}" is suspended.`);
			}
			// Edits in the YAML apply on the next refresh, not only on the next login.
			if (grant.preset) {
				const user = config.users.find((candidate) => candidate.sub === grant.sub);
				if (!user) throw new OAuthError('invalid_grant', `User "${grant.sub}" was removed from the config.`);
				grant = { ...grant, claims: withoutReserved(user.claims) };
			}
			grant = { ...grant, nonce: undefined };
		} else {
			throw new OAuthError('unsupported_grant_type', `grant_type "${grantType}" is not supported.`);
		}

		const scopes = grant.scope.split(' ').filter(Boolean);
		const common = { issuer: config.issuer, audience: client.client_id, subject: grant.sub };
		const response: Record<string, unknown> = {
			token_type: 'Bearer',
			expires_in: config.tokens.access_token_ttl,
			scope: grant.scope,
			access_token: await sign(
				key,
				'access',
				{ ...grant.claims, client_id: client.client_id, scope: grant.scope, auth_time: grant.auth_time },
				{ ...common, ttl: config.tokens.access_token_ttl }
			)
		};
		if (scopes.includes('openid')) {
			response.id_token = await sign(
				key,
				'id',
				{ ...grant.claims, azp: client.client_id, auth_time: grant.auth_time, nonce: grant.nonce },
				{ ...common, ttl: config.tokens.id_token_ttl }
			);
		}
		if (scopes.includes('offline_access')) {
			const { redirect_uri, code_challenge, code_challenge_method, ...kept } = grant;
			response.refresh_token = await sign(key, 'refresh', { grant: kept }, {
				...common,
				ttl: config.tokens.refresh_token_ttl
			});
		}
		res.setHeader('Cache-Control', 'no-store');
		return json(res, 200, response);
	}

	/** Machine-to-machine: the client is the subject, there is no user and no id token. */
	async function clientCredentials(config: MockConfig, client: MockClient, form: URLSearchParams, res: ServerResponse) {
		const scope = form.get('scope') ?? '';
		res.setHeader('Cache-Control', 'no-store');
		return json(res, 200, {
			token_type: 'Bearer',
			expires_in: config.tokens.access_token_ttl,
			scope,
			access_token: await sign(key, 'access', { client_id: client.client_id, scope }, {
				issuer: config.issuer,
				audience: requestedAudience(form) ?? client.client_id,
				subject: client.client_id,
				ttl: config.tokens.access_token_ttl
			})
		});
	}

	/**
	 * Logto's `POST /api/subject-tokens`: mints a short-lived token for any user, to be exchanged
	 * at the token endpoint – that is how Logto does impersonation. Needs an access token from the
	 * mock (typically from `client_credentials`), like the real one needs an M2M token.
	 */
	async function createSubjectToken(config: MockConfig, req: IncomingMessage, res: ServerResponse) {
		if (!(await hasAccessToken(config, req))) {
			res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
			return json(res, 401, { error: 'invalid_token', error_description: 'Missing or invalid access token.' });
		}
		let body: { userId?: unknown; context?: unknown };
		try {
			body = JSON.parse((await readBody(req)) || '{}');
		} catch {
			throw new OAuthError('invalid_request', 'The body is no valid JSON.');
		}
		if (typeof body.userId !== 'string' || !body.userId) throw new OAuthError('invalid_request', 'userId is missing.');

		// Users outside the YAML are fine: they may have signed in with custom claims, which the mock
		// does not keep. Their exchanged token then carries only the sub.
		const preset = config.users.some((user) => user.sub === body.userId);
		const subjectToken = await sign(key, 'subject', { preset, context: body.context ?? {} }, {
			issuer: config.issuer,
			audience: config.issuer,
			subject: body.userId,
			ttl: subjectTokenTtl
		});
		return json(res, 201, { subjectToken, expiresIn: subjectTokenTtl });
	}

	/**
	 * RFC 8693 token exchange. The subject token is one from `/api/subject-tokens` (impersonation,
	 * the Logto way) or any access or id token the mock issued (delegation). An `actor_token` adds
	 * the `act` claim.
	 */
	async function tokenExchange(config: MockConfig, client: MockClient, form: URLSearchParams, res: ServerResponse) {
		const subjectToken = form.get('subject_token');
		if (!subjectToken) throw new OAuthError('invalid_request', 'subject_token is missing.');
		const subject = await readExchangedToken(config, subjectToken, form.get('subject_token_type'), 'subject');

		let act = subject.act;
		const actorToken = form.get('actor_token');
		if (actorToken) {
			const actor = await readExchangedToken(config, actorToken, form.get('actor_token_type'), 'actor');
			act = { sub: actor.sub, ...(act ? { act } : {}) };
		}

		const scope = form.get('scope') ?? subject.scope ?? '';
		res.setHeader('Cache-Control', 'no-store');
		return json(res, 200, {
			issued_token_type: tokenTypes.access_token,
			token_type: 'Bearer',
			expires_in: config.tokens.access_token_ttl,
			scope,
			access_token: await sign(
				key,
				'access',
				{ ...subject.claims, client_id: client.client_id, scope, ...(act ? { act } : {}) },
				{
					issuer: config.issuer,
					audience: requestedAudience(form) ?? client.client_id,
					subject: subject.sub,
					ttl: config.tokens.access_token_ttl
				}
			)
		});
	}

	/** Resolves a subject or actor token of a token exchange to its sub and user claims. */
	async function readExchangedToken(
		config: MockConfig,
		token: string,
		type: string | null,
		role: 'subject' | 'actor'
	): Promise<{ sub: string; claims: Record<string, unknown>; scope?: string; act?: unknown }> {
		if (!type) throw new OAuthError('invalid_request', `${role}_token_type is missing.`);
		if (!Object.values(tokenTypes).includes(type)) {
			throw new OAuthError('invalid_request', `${role}_token_type "${type}" is not supported.`);
		}

		if (role === 'subject') {
			const minted = await verify(key, 'subject', token, config.issuer).catch(() => undefined);
			if (minted) {
				pruneRedeemed();
				if (redeemedCodes.has(minted.jti!)) throw new OAuthError('invalid_grant', 'The subject token was already used.');
				redeemedCodes.set(minted.jti!, minted.exp!);
				const sub = minted.sub!;
				// Claims come from the YAML at exchange time, like on refresh.
				const user = minted.preset ? config.users.find((candidate) => candidate.sub === sub) : undefined;
				if (minted.preset && !user) throw new OAuthError('invalid_grant', `User "${sub}" was removed from the config.`);
				return { sub, claims: user ? withoutReserved(user.claims) : {} };
			}
		}

		for (const kind of ['access', 'id'] as const) {
			const payload = await verify(key, kind, token, config.issuer).catch(() => undefined);
			if (!payload) continue;
			const { act, scope, ...rest } = withoutReserved(payload);
			const claims = Object.fromEntries(
				Object.entries(rest).filter(([claim]) => !tokenMeta.has(claim) && claim !== 'at_hash')
			);
			return { sub: payload.sub!, claims, scope: typeof scope === 'string' ? scope : undefined, act };
		}
		throw new OAuthError('invalid_grant', `The ${role}_token is invalid or expired.`);
	}

	async function userinfo(config: MockConfig, req: IncomingMessage, res: ServerResponse) {
		cors(res);
		const header = req.headers.authorization;
		let accessToken = header?.match(/^Bearer\s+(.+)$/i)?.[1];
		if (!accessToken && req.method === 'POST') accessToken = (await readForm(req)).get('access_token') ?? undefined;
		try {
			const payload = await verify(key, 'access', accessToken ?? '', config.issuer);
			const claims = Object.fromEntries(
				Object.entries(withoutReserved(payload)).filter(([claim]) => !tokenMeta.has(claim))
			);
			return json(res, 200, { ...claims, sub: payload.sub });
		} catch {
			res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
			return json(res, 401, { error: 'invalid_token', error_description: 'Missing or invalid access token.' });
		}
	}

	async function introspect(config: MockConfig, form: URLSearchParams, res: ServerResponse) {
		cors(res);
		const result = await verifyAny(key, form.get('token') ?? '', config.issuer);
		if (!result) return json(res, 200, { active: false });
		const { grant, ...payload } = result.payload;
		const refresh = result.kind === 'refresh' ? (grant as Grant) : undefined;
		return json(res, 200, {
			...payload,
			...(refresh ? { client_id: refresh.client_id, scope: refresh.scope } : {}),
			active: true,
			token_type: result.kind === 'refresh' ? 'refresh_token' : 'Bearer'
		});
	}

	function endSession(params: URLSearchParams, res: ServerResponse) {
		const target = params.get('post_logout_redirect_uri');
		if (target) {
			try {
				const url = new URL(target);
				const state = params.get('state');
				if (state !== null) url.searchParams.set('state', state);
				return redirect(res, url.toString());
			} catch {
				return html(res, 400, messagePage('Invalid request', 'post_logout_redirect_uri is no absolute URL.'));
			}
		}
		return html(res, 200, messagePage('Signed out', 'You can close this page.'));
	}

	function pruneRedeemed() {
		const now = Date.now() / 1000;
		for (const [jti, exp] of redeemedCodes) if (exp < now) redeemedCodes.delete(jti);
	}

	return { handle, metadata, accounts };
}

/** RFC 8707 `resource` (what Logto uses) or RFC 8693 `audience` – the access token's `aud`. */
function requestedAudience(form: URLSearchParams) {
	return form.get('resource') ?? form.get('audience') ?? undefined;
}

function safeEqual(a: string, b: string) {
	const left = Buffer.from(a);
	const right = Buffer.from(b);
	return left.length === right.length && timingSafeEqual(left, right);
}

function cors(res: ServerResponse) {
	res.setHeader('Access-Control-Allow-Origin', '*');
	res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
	res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
}

function json(res: ServerResponse, status: number, body: unknown) {
	cors(res);
	res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
	res.end(JSON.stringify(body));
	return true;
}

function html(res: ServerResponse, status: number, body: string) {
	res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
	res.end(body);
	return true;
}

function redirect(res: ServerResponse, location: string) {
	res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
	res.end();
	return true;
}

async function readBody(req: IncomingMessage) {
	const chunks: Buffer[] = [];
	for await (const chunk of req) chunks.push(chunk as Buffer);
	return Buffer.concat(chunks).toString('utf8');
}

async function readForm(req: IncomingMessage) {
	const body = await readBody(req);
	if (req.headers['content-type']?.includes('application/json')) {
		const parsed = JSON.parse(body || '{}') as Record<string, unknown>;
		return new URLSearchParams(Object.entries(parsed).map(([k, v]) => [k, String(v)]));
	}
	return new URLSearchParams(body);
}
