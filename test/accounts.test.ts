import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import * as client from 'openid-client';
import { startServer, type MockServer } from '../src/index.js';

const redirectUri = 'http://app.test/callback';

let mock: MockServer;
let config: client.Configuration;
let m2mToken: string;

beforeAll(async () => {
	mock = await startServer({
		inline: {
			port: 0,
			users: [
				{
					sub: 'alice',
					claims: { email: 'alice@example.org', given_name: 'Alice', preferred_username: 'alice' },
					account: {
						mfa: [{ type: 'WebAuthn', name: 'Laptop' }, { type: 'Totp' }, { type: 'BackupCode', remain_codes: 7 }],
						identities: { google: { user_id: 'g-1' } }
					}
				},
				{ sub: 'bob', claims: { email: 'bob@example.org' }, account: { password: false } },
				{ sub: 'carol', claims: { email: 'carol@example.org' } },
				{ sub: 'dave', claims: { email: 'dave@example.org' }, account: { suspended: true } }
			]
		}
	});
	config = await client.discovery(new URL(mock.discoveryUrl), 'app', undefined, client.None(), {
		execute: [client.allowInsecureRequests]
	});
	const token = await fetch(`${mock.issuer}/token`, {
		method: 'POST',
		body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'm2m', resource: 'https://default.logto.app/api' })
	});
	m2mToken = ((await token.json()) as { access_token: string }).access_token;
});

afterAll(() => mock.close());

function api(path: string, init: { method?: string; body?: unknown; token?: string } = {}) {
	return fetch(new URL(`/api${path}`, mock.issuer), {
		method: init.method ?? 'GET',
		headers: {
			Authorization: `Bearer ${init.token ?? m2mToken}`,
			...(init.body === undefined ? {} : { 'Content-Type': 'application/json' })
		},
		body: init.body === undefined ? undefined : JSON.stringify(init.body)
	});
}

/** Signs `sub` in through the login page; `form` adds fields to the submission. */
async function signIn(
	sub: string,
	form: Record<string, string> = {},
	extra: Record<string, string> = {}
) {
	const verifier = client.randomPKCECodeVerifier();
	const authorizeUrl = client.buildAuthorizationUrl(config, {
		redirect_uri: redirectUri,
		scope: 'openid offline_access',
		code_challenge: await client.calculatePKCECodeChallenge(verifier),
		code_challenge_method: 'S256',
		...extra
	});
	const html = await (await fetch(authorizeUrl)).text();
	const params = html
		.match(/name="params" value="([^"]+)"/)![1]!
		.replaceAll('&quot;', '"')
		.replaceAll('&amp;', '&')
		.replaceAll('&#39;', "'");
	const submit = await fetch(authorizeUrl.origin + authorizeUrl.pathname, {
		method: 'POST',
		headers: { 'User-Agent': 'TestBrowser/1.0' },
		body: new URLSearchParams({ params, sub, ...form }),
		redirect: 'manual'
	});
	const location = submit.headers.get('location');
	const tokens = location
		? await client.authorizationCodeGrant(config, new URL(location), { pkceCodeVerifier: verifier })
		: undefined;
	return { submit, tokens, params };
}

describe('management API: accounts', () => {
	test('needs a bearer token', async () => {
		expect((await api('/users/alice', { token: 'nope' })).status).toBe(401);
	});

	test('reads a user in Logto shape', async () => {
		const res = await api('/users/alice?includeSsoIdentities=true');
		expect(res.status).toBe(200);
		expect(await res.json()).toMatchObject({
			id: 'alice',
			username: 'alice',
			primaryEmail: 'alice@example.org',
			isSuspended: false,
			hasPassword: true,
			identities: { google: { userId: 'g-1', details: {} } },
			ssoIdentities: []
		});
		expect(await (await api('/users/bob/has-password')).json()).toEqual({ hasPassword: false });
	});

	test('an unknown user answers Logto’s not-found code', async () => {
		const res = await api('/users/nobody');
		expect(res.status).toBe(404);
		expect(((await res.json()) as { code: string }).code).toBe('entity.not_exists_with_id');
	});

	test('lists and deletes second factors', async () => {
		const factors = (await (await api('/users/alice/mfa-verifications')).json()) as { id: string; type: string; name?: string; remainCodes?: number }[];
		expect(factors.map((factor) => factor.type)).toEqual(['WebAuthn', 'Totp', 'BackupCode']);
		expect(factors[0]!.name).toBe('Laptop');
		expect(factors[2]!.remainCodes).toBe(7);

		expect((await api(`/users/alice/mfa-verifications/${factors[1]!.id}`, { method: 'DELETE' })).status).toBe(204);
		expect((await api(`/users/alice/mfa-verifications/${factors[1]!.id}`, { method: 'DELETE' })).status).toBe(404);
		const left = (await (await api('/users/alice/mfa-verifications')).json()) as { type: string }[];
		expect(left.map((factor) => factor.type)).toEqual(['WebAuthn', 'BackupCode']);
	});

	test('unlinks a social identity', async () => {
		expect((await api('/users/alice/identities/google', { method: 'DELETE' })).status).toBe(200);
		expect((await api('/users/alice/identities/google', { method: 'DELETE' })).status).toBe(404);
		expect(((await (await api('/users/alice')).json()) as { identities: object }).identities).toEqual({});
	});

	test('validates bodies', async () => {
		expect((await api('/users/alice/is-suspended', { method: 'PATCH', body: { isSuspended: 'yes' } })).status).toBe(400);
		expect((await api('/users/alice/password', { method: 'PATCH', body: {} })).status).toBe(400);
	});
});

describe('sign-in obeys the account', () => {
	test('a suspended account cannot sign in and the log says so', async () => {
		const { submit } = await signIn('dave');
		expect(submit.status).toBe(403);
		expect(await submit.text()).toContain('suspended');
		const logs = (await (await api('/logs?userId=dave')).json()) as { key: string; payload: { result: string } }[];
		expect(logs[0]).toMatchObject({ key: 'Interaction.SignIn.Submit', payload: { result: 'Error' } });
	});

	test('sign-in starts a session and logs it; revoking it ends the refresh token', async () => {
		const { tokens } = await signIn('carol');
		const { sessions } = (await (await api('/users/carol/sessions')).json()) as { sessions: { payload: { uid: string } }[] };
		expect(sessions).toHaveLength(1);

		const logs = await api('/logs?userId=carol&page=1&page_size=10');
		expect(logs.headers.get('total-number')).toBe('1');
		expect(((await logs.json()) as { payload: object }[])[0]!.payload).toMatchObject({
			result: 'Success',
			userAgent: 'TestBrowser/1.0'
		});
		expect(((await (await api('/users/carol')).json()) as { lastSignInAt: number }).lastSignInAt).toBeNumber();

		await client.refreshTokenGrant(config, tokens!.refresh_token!);
		const sessionId = sessions[0]!.payload.uid;
		expect((await api(`/users/carol/sessions/${sessionId}`, { method: 'DELETE' })).status).toBe(204);
		expect((await api(`/users/carol/sessions/${sessionId}`, { method: 'DELETE' })).status).toBe(404);
		await expect(client.refreshTokenGrant(config, tokens!.refresh_token!)).rejects.toMatchObject({ error: 'invalid_grant' });
	});

	test('suspending signs out everywhere; unsuspending lets the person in again', async () => {
		const { tokens } = await signIn('bob');
		expect((await api('/users/bob/is-suspended', { method: 'PATCH', body: { isSuspended: true } })).status).toBe(200);
		expect(((await (await api('/users/bob/sessions')).json()) as { sessions: unknown[] }).sessions).toEqual([]);
		await expect(client.refreshTokenGrant(config, tokens!.refresh_token!)).rejects.toMatchObject({ error: 'invalid_grant' });
		expect((await signIn('bob')).submit.status).toBe(403);

		await api('/users/bob/is-suspended', { method: 'PATCH', body: { isSuspended: false } });
		expect((await signIn('bob')).submit.status).toBe(302);
	});

	test('an expired password asks for a new one before signing in', async () => {
		expect((await api('/users/carol/password', { method: 'PATCH', body: { password: 'Temp-1234' } })).status).toBe(200);
		const expired = await api('/users/carol/password/expiration', { method: 'PATCH', body: { isExpired: true } });
		expect(expired.status).toBe(200);

		const first = await signIn('carol');
		expect(first.submit.status).toBe(200);
		expect(await first.submit.text()).toContain('Set a new password');

		const second = await signIn('carol', { new_password: 'Mine-5678' });
		expect(second.submit.status).toBe(302);
		expect(second.tokens!.claims()!.sub).toBe('carol');
		// once is enough
		expect((await signIn('carol')).submit.status).toBe(302);
	});
});

describe("Logto's forgot-password screen", () => {
	test('first_screen=reset_password asks for a new password, then signs in and logs it', async () => {
		const reset = { first_screen: 'reset_password', login_hint: 'alice@example.org' };
		const first = await signIn('alice', {}, reset);
		expect(first.submit.status).toBe(200);
		expect(await first.submit.text()).toContain('Choose a new password');

		const second = await signIn('alice', { new_password: 'Fresh-4321' }, reset);
		expect(second.submit.status).toBe(302);
		expect(second.tokens!.claims()!.sub).toBe('alice');

		const logs = (await (await api('/logs?userId=alice')).json()) as { key: string }[];
		expect(logs.map((log) => log.key)).toContain('Interaction.ForgotPassword.Submit');
	});
});

describe('password expiration policy', () => {
	test('switched off, expiring a password is refused like Logto does', async () => {
		const strict = await startServer({
			inline: { port: 0, password_expiration_policy: false, users: [{ sub: 'eve' }] }
		});
		try {
			const token = await fetch(`${strict.issuer}/token`, {
				method: 'POST',
				body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'm2m' })
			});
			const { access_token } = (await token.json()) as { access_token: string };
			const res = await fetch(new URL('/api/users/eve/password/expiration', strict.issuer), {
				method: 'PATCH',
				headers: { Authorization: `Bearer ${access_token}`, 'Content-Type': 'application/json' },
				body: JSON.stringify({ isExpired: true })
			});
			expect(res.status).toBe(400);
			expect(((await res.json()) as { message: string }).message).toContain('not enabled');
			const experience = await fetch(new URL('/api/sign-in-exp', strict.issuer), {
				headers: { Authorization: `Bearer ${access_token}` }
			});
			expect(await experience.json()).toEqual({ passwordExpiration: { enabled: false } });
		} finally {
			await strict.close();
		}
	});
});
