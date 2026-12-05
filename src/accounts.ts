import { randomUUID } from 'node:crypto';
import type { MockConfig, MockUser } from './config.js';

/**
 * The accounts behind the users, as Logto keeps them: password state, suspension, second factors,
 * linked logins, sessions and a sign-in log. In memory only – a restart starts from the YAML again.
 *
 * An account is created from its YAML user the first time anything reads it, so later edits of
 * that user's `account` block apply after a restart. Users who signed in with custom claims get
 * a blank account at sign-in.
 */

export type MfaVerification = {
	id: string;
	type: 'Totp' | 'WebAuthn' | 'BackupCode';
	createdAt: string;
	lastUsedAt?: string;
	name?: string;
	agent?: string;
	remainCodes?: number;
};

export type Session = {
	id: string;
	clientId: string;
	/** Unix seconds, like Logto's `loginTs`. */
	loginTs: number;
	/** Unix milliseconds. */
	expiresAt: number;
	userAgent?: string;
};

export type Account = {
	id: string;
	username: string | null;
	primaryEmail: string | null;
	primaryPhone: string | null;
	name: string | null;
	avatar: string | null;
	profile: Record<string, unknown>;
	identities: Record<string, { userId: string; details: Record<string, unknown> }>;
	hasPassword: boolean;
	passwordExpired: boolean;
	isSuspended: boolean;
	mfaVerifications: MfaVerification[];
	sessions: Map<string, Session>;
	lastSignInAt: number | null;
	createdAt: number;
	updatedAt: number;
};

export type LogEntry = {
	id: string;
	key: string;
	payload: {
		key: string;
		result: 'Success' | 'Error';
		error?: string;
		userId: string;
		applicationId?: string;
		sessionId?: string;
		ip?: string;
		userAgent?: string;
	};
	createdAt: number;
};

/** What the log calls a sign-in, as Logto does. */
export const SIGN_IN_LOG_KEY = 'Interaction.SignIn.Submit';
export const FORGOT_PASSWORD_LOG_KEY = 'Interaction.ForgotPassword.Submit';

/** The newest entries the log keeps, so a long-running mock does not grow without bound. */
const MAX_LOG_ENTRIES = 5000;

export type AccountStore = ReturnType<typeof createAccountStore>;

export function createAccountStore(getConfig: () => MockConfig) {
	const accounts = new Map<string, Account>();
	const revokedSessions = new Set<string>();
	const log: LogEntry[] = [];

	/** The account of `sub`; undefined for a sub that is neither in the YAML nor ever signed in. */
	function get(sub: string): Account | undefined {
		const known = accounts.get(sub);
		if (known) return known;
		const user = getConfig().users.find((candidate) => candidate.sub === sub);
		if (!user) return undefined;
		const account = fromUser(user.sub, user.claims, user.account);
		accounts.set(sub, account);
		return account;
	}

	/** The account of `sub`, created blank from the claims of a custom sign-in if there is none. */
	function ensure(sub: string, claims: Record<string, unknown>): Account {
		const existing = get(sub);
		if (existing) return existing;
		const account = fromUser(sub, claims, undefined);
		accounts.set(sub, account);
		return account;
	}

	function touch(account: Account) {
		account.updatedAt = Date.now();
	}

	function startSession({
		account,
		clientId,
		ttl,
		userAgent
	}: {
		account: Account;
		clientId: string;
		/** Seconds, the refresh token's lifetime. */
		ttl: number;
		userAgent?: string;
	}) {
		const now = Date.now();
		const session: Session = {
			id: randomUUID(),
			clientId,
			loginTs: Math.floor(now / 1000),
			expiresAt: now + ttl * 1000,
			userAgent
		};
		account.sessions.set(session.id, session);
		account.lastSignInAt = now;
		return session;
	}

	/** Ends a session: refresh tokens issued in it stop working. */
	function revokeSession(account: Account, sessionId: string) {
		if (!account.sessions.delete(sessionId)) return false;
		revokedSessions.add(sessionId);
		return true;
	}

	function revokeAllSessions(account: Account) {
		for (const sessionId of [...account.sessions.keys()]) revokeSession(account, sessionId);
	}

	function isRevoked(sessionId: string) {
		return revokedSessions.has(sessionId);
	}

	/** The account's sessions that have not expired yet. */
	function activeSessions(account: Account) {
		const now = Date.now();
		for (const [id, session] of account.sessions) if (session.expiresAt < now) account.sessions.delete(id);
		return [...account.sessions.values()];
	}

	function record(entry: Omit<LogEntry, 'id' | 'createdAt' | 'key'>) {
		log.push({ ...entry, id: randomUUID().slice(0, 21), key: entry.payload.key, createdAt: Date.now() });
		if (log.length > MAX_LOG_ENTRIES) log.splice(0, log.length - MAX_LOG_ENTRIES);
	}

	/** The log, newest first, optionally of one user. */
	function logs(userId?: string) {
		return log.filter((entry) => !userId || entry.payload.userId === userId).reverse();
	}

	return {
		get,
		ensure,
		touch,
		startSession,
		revokeSession,
		revokeAllSessions,
		isRevoked,
		activeSessions,
		record,
		logs
	};
}

function fromUser(sub: string, claims: Record<string, unknown>, seed: MockUser['account'] | undefined): Account {
	const text = (value: unknown) => (typeof value === 'string' && value ? value : null);
	const now = Date.now();
	const createdAt = new Date(now).toISOString();
	const name =
		text(claims.name) ??
		(text([claims.given_name, claims.family_name].filter((part) => typeof part === 'string').join(' ').trim()) ||
			null);
	return {
		id: sub,
		username: seed?.username ?? text(claims.preferred_username) ?? text(claims.username),
		primaryEmail: text(claims.email),
		primaryPhone: text(claims.phone_number),
		name,
		avatar: text(claims.picture),
		profile: {
			...(text(claims.given_name) ? { givenName: claims.given_name } : {}),
			...(text(claims.family_name) ? { familyName: claims.family_name } : {}),
			...(text(claims.locale) ? { locale: claims.locale } : {})
		},
		identities: Object.fromEntries(
			Object.entries(seed?.identities ?? {}).map(([target, identity]) => [
				target,
				{ userId: identity.user_id, details: identity.details }
			])
		),
		hasPassword: seed?.password ?? true,
		passwordExpired: seed?.password_expired ?? false,
		isSuspended: seed?.suspended ?? false,
		mfaVerifications: (seed?.mfa ?? []).map((factor) => ({
			id: randomUUID().slice(0, 21),
			type: factor.type,
			createdAt,
			...(factor.name ? { name: factor.name } : {}),
			...(factor.agent ? { agent: factor.agent } : {}),
			...(factor.type === 'BackupCode' ? { remainCodes: factor.remain_codes ?? 10 } : {})
		})),
		sessions: new Map(),
		lastSignInAt: null,
		createdAt: now,
		updatedAt: now
	};
}
