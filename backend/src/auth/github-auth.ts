import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  GitHubAuthenticatedUser,
  GitHubOrgMembership,
  GitHubOrgRole,
} from '../../../packages/shared/src/index.ts';

// Auto-load .env if available in Node 20.12+ / 24+
function loadProjectEnv(): void {
  const possiblePaths = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(process.cwd(), '../.env'),
    path.resolve(import.meta.dirname, '../../../.env'),
  ];
  for (const p of possiblePaths) {
    if (fs.existsSync(p)) {
      if (typeof process.loadEnvFile === 'function') {
        try {
          process.loadEnvFile(p);
          break;
        } catch {
          // ignore
        }
      }
    }
  }
}
loadProjectEnv();

export interface GitHubAuthConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  sessionSecret: string;
  enforceStrictAuth: boolean;
}

export interface PendingGitHubPkceChallenge {
  state: string;
  codeVerifier: string;
  codeChallenge: string;
  redirectAfterLogin: string;
  createdAt: number;
}

export interface GitHubOAuthExchangePayload {
  githubUserId: number;
  login: string;
  displayName: string;
  email: string;
  avatarUrl: string;
  accessToken: string;
  refreshToken?: string;
  scopes: string[];
  organizations: GitHubOrgMembership[];
  activeOrgLogin?: string;
  issuedAt?: number;
  expiresAt?: number;
  refreshTokenExpiresAt?: number;
}

interface SignedSessionEnvelope {
  user: GitHubAuthenticatedUser;
  encryptedGitHubToken: string;
  encryptedRefreshToken?: string;
  tokenExpiresAt?: number;
  refreshTokenExpiresAt?: number;
}

export class GitHubAuthenticationError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode = 401, code = 'GITHUB_AUTH_FAILED') {
    super(message);
    this.name = 'GitHubAuthenticationError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export class OrgBoundaryForbiddenError extends Error {
  public readonly statusCode = 403;
  public readonly code = 'GITHUB_ORG_BOUNDARY_FORBIDDEN';

  constructor(login: string, requestedOrg: string, memberOrgs: string[]) {
    super(
      `GitHub Organization boundary violation: user '@${login}' is not a member of organization '${requestedOrg}' (verified orgs: [${memberOrgs.join(', ')}]).`
    );
    this.name = 'OrgBoundaryForbiddenError';
  }
}

export class GitHubOrgRoleForbiddenError extends Error {
  public readonly statusCode = 403;
  public readonly code = 'GITHUB_ORG_ROLE_FORBIDDEN';

  constructor(
    orgLogin: string,
    requiredRoles: GitHubOrgRole[],
    actualRole: GitHubOrgRole
  ) {
    super(
      `Insufficient GitHub Organization permissions in '${orgLogin}'. Required one of [${requiredRoles.join(', ')}], but user has '${actualRole}'.`
    );
    this.name = 'GitHubOrgRoleForbiddenError';
  }
}

function base64UrlEncode(buf: Buffer): string {
  return buf
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

/**
 * Maps a GitHub Organization membership role string (`admin`, `security_manager`, `member`)
 * to BlastSurface's `GitHubOrgRole`.
 */
export function mapGitHubMembershipRole(
  githubRole: 'admin' | 'security_manager' | 'member' | string
): GitHubOrgRole {
  if (githubRole === 'admin' || githubRole === 'ORG_ADMIN') {
    return 'ORG_ADMIN';
  }
  if (githubRole === 'security_manager' || githubRole === 'SECURITY_LEAD') {
    return 'SECURITY_LEAD';
  }
  return 'MEMBER';
}

/**
 * GitHub App User-to-Server OAuth Service with PKCE, AES-256-GCM Delegated User Token Encryption,
 * and GitHub Organization Boundary Enforcement.
 */
export class GitHubAuthService {
  public readonly config: GitHubAuthConfig;
  private readonly pendingChallenges = new Map<
    string,
    PendingGitHubPkceChallenge
  >();
  public activeDemoUser: GitHubAuthenticatedUser;
  public activeDemoUserAccessToken = 'ghu_delegated_demo_token_alex_chen_2026';

  constructor(config?: Partial<GitHubAuthConfig>) {
    this.config = {
      clientId:
        config?.clientId ??
        process.env.GITHUB_CLIENT_ID ??
        'Iv1.blastsurface-github-app',
      clientSecret:
        config?.clientSecret ??
        process.env.GITHUB_CLIENT_SECRET ??
        'github-app-client-secret-placeholder',
      redirectUri:
        config?.redirectUri ??
        process.env.GITHUB_OAUTH_REDIRECT_URI ??
        'http://localhost:4000/api/auth/github/callback',
      sessionSecret:
        config?.sessionSecret ??
        process.env.SESSION_SECRET ??
        'blastsurface-session-hmac-secret-key-2026',
      enforceStrictAuth:
        config?.enforceStrictAuth ??
        process.env.ENFORCE_STRICT_GITHUB_AUTH === 'true',
    };

    this.resetDemoUser();
  }

  public resetDemoUser(): void {
    const nowSec = Math.floor(Date.now() / 1000);
    this.activeDemoUser = {
      githubUserId: 104422,
      login: 'alex-chen-secops',
      displayName: 'Alex Chen',
      email: 'alex.chen@acme-sec.io',
      avatarUrl: 'https://avatars.githubusercontent.com/u/104422?v=4',
      activeOrgLogin: 'acme-sec-org',
      activeOrgRole: 'ORG_ADMIN',
      organizations: [
        {
          githubOrgId: 900100,
          orgLogin: 'acme-sec-org',
          displayName: 'Acme Security Engineering',
          avatarUrl: 'https://avatars.githubusercontent.com/u/900100?v=4',
          role: 'ORG_ADMIN',
          copilotEnabled: true,
        },
        {
          githubOrgId: 900200,
          orgLogin: 'fintech-labs-org',
          displayName: 'FinTech Labs Cloud',
          avatarUrl: 'https://avatars.githubusercontent.com/u/900200?v=4',
          role: 'SECURITY_LEAD',
          copilotEnabled: true,
        },
      ],
      delegatedScopes: ['read:org', 'repo', 'security_events'],
      authenticatedVia: 'GITHUB_APP_USER_TO_SERVER',
      issuedAt: nowSec - 300,
      expiresAt: nowSec + 28800,
      isDemoUser: true,
    };
    this.activeDemoUserAccessToken = 'ghu_delegated_demo_token_alex_chen_2026';
  }

  /**
   * Returns whether a real GitHub App is configured via environment variables.
   */
  public isConfigured(): boolean {
    const cid = (this.config.clientId ?? '').trim();
    const csec = (this.config.clientSecret ?? '').trim();
    const appId = (process.env.GITHUB_APP_ID ?? '').trim();
    const hasRealOAuth =
      cid.length > 0 &&
      cid !== 'Iv1.blastsurface-github-app' &&
      csec.length > 0 &&
      csec !== 'github-app-client-secret-placeholder';
    const hasAppCreds =
      appId.length > 0 && Boolean(process.env.GITHUB_PRIVATE_KEY);
    return hasRealOAuth || hasAppCreds;
  }

  /**
   * Returns whether real User-to-Server OAuth parameters (Client ID and Secret) are present.
   */
  public isRealOAuthReady(): boolean {
    const cid = (this.config.clientId ?? '').trim();
    const csec = (this.config.clientSecret ?? '').trim();
    return (
      cid.length > 0 &&
      cid !== 'Iv1.blastsurface-github-app' &&
      csec.length > 0 &&
      csec !== 'github-app-client-secret-placeholder'
    );
  }

  /**
   * Generates a PKCE S256 challenge and CSRF state for GitHub App User-to-Server OAuth login.
   */
  public createAuthorizationRequest(redirectAfterLogin = '/'): {
    authorizationUrl: string;
    state: string;
    codeChallenge: string;
    codeVerifier: string;
  } {
    const state = base64UrlEncode(crypto.randomBytes(24));
    const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
    const codeChallenge = base64UrlEncode(
      crypto.createHash('sha256').update(codeVerifier).digest()
    );

    this.pendingChallenges.set(state, {
      state,
      codeVerifier,
      codeChallenge,
      redirectAfterLogin,
      createdAt: Date.now(),
    });

    const params = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      scope: 'read:org repo security_events',
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      allow_signup: 'false',
    });

    const authorizationUrl = `https://github.com/login/oauth/authorize?${params.toString()}`;

    return {
      authorizationUrl,
      state,
      codeChallenge,
      codeVerifier,
    };
  }

  /**
   * Encrypts a user's GitHub access token using AES-256-GCM so it can be safely stored in the session
   * and used for delegated interactive UI operations.
   */
  public encryptUserGitHubToken(plainAccessToken: string): string {
    const key = crypto
      .createHash('sha256')
      .update(this.config.sessionSecret)
      .digest();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([
      cipher.update(plainAccessToken, 'utf8'),
      cipher.final(),
    ]);
    const authTag = cipher.getAuthTag();
    return `${base64UrlEncode(iv)}.${base64UrlEncode(authTag)}.${base64UrlEncode(encrypted)}`;
  }

  /**
   * Decrypts a user's AES-256-GCM encrypted GitHub access token for delegated Octokit API calls.
   */
  public decryptUserGitHubToken(encryptedToken: string): string {
    const parts = encryptedToken.split('.');
    if (parts.length !== 3) {
      throw new GitHubAuthenticationError(
        'Malformed encrypted GitHub user token.',
        401,
        'GITHUB_TOKEN_MALFORMED'
      );
    }
    const [ivB64, tagB64, cipherB64] = parts;
    const key = crypto
      .createHash('sha256')
      .update(this.config.sessionSecret)
      .digest();
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      key,
      base64UrlDecode(ivB64)
    );
    decipher.setAuthTag(base64UrlDecode(tagB64));
    const decrypted = Buffer.concat([
      decipher.update(base64UrlDecode(cipherB64)),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  }

  /**
   * Creates a signed GitHub OAuth grant token for testing/development callback verification.
   */
  public createSignedGitHubGrantToken(payload: GitHubOAuthExchangePayload): string {
    const nowSec = Math.floor(Date.now() / 1000);
    const fullPayload: GitHubOAuthExchangePayload = {
      ...payload,
      issuedAt: payload.issuedAt ?? nowSec,
      expiresAt: payload.expiresAt ?? nowSec + 3600,
    };
    const headerB64 = base64UrlEncode(
      Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'GH_GRANT' }), 'utf8')
    );
    const payloadB64 = base64UrlEncode(
      Buffer.from(JSON.stringify(fullPayload), 'utf8')
    );
    const sigB64 = base64UrlEncode(
      crypto
        .createHmac('sha256', this.config.sessionSecret)
        .update(`${headerB64}.${payloadB64}`)
        .digest()
    );
    return `${headerB64}.${payloadB64}.${sigB64}`;
  }

  /**
   * Validates a signed GitHub OAuth grant token, checks org memberships, and returns the user + access token.
   */
  public validateGitHubGrantToken(
    grantToken: string,
    options?: { nowSeconds?: number }
  ): { user: GitHubAuthenticatedUser; accessToken: string } {
    const parts = grantToken.split('.');
    if (parts.length !== 3) {
      throw new GitHubAuthenticationError(
        'Malformed GitHub OAuth grant token.',
        401,
        'GITHUB_MALFORMED_GRANT'
      );
    }
    const [headerB64, payloadB64, sigB64] = parts;
    const expectedSig = base64UrlEncode(
      crypto
        .createHmac('sha256', this.config.sessionSecret)
        .update(`${headerB64}.${payloadB64}`)
        .digest()
    );

    const sigBuf = Buffer.from(sigB64, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (
      sigBuf.length !== expBuf.length ||
      !crypto.timingSafeEqual(sigBuf, expBuf)
    ) {
      throw new GitHubAuthenticationError(
        'Invalid GitHub OAuth grant signature.',
        401,
        'GITHUB_INVALID_SIGNATURE'
      );
    }

    const payload = JSON.parse(
      base64UrlDecode(payloadB64).toString('utf8')
    ) as GitHubOAuthExchangePayload;

    const nowSec = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
    if ((payload.expiresAt ?? 0) <= nowSec) {
      throw new GitHubAuthenticationError(
        'GitHub OAuth grant token has expired.',
        401,
        'GITHUB_TOKEN_EXPIRED'
      );
    }

    if (!payload.organizations || payload.organizations.length === 0) {
      throw new GitHubAuthenticationError(
        'Authenticated GitHub user does not belong to any authorized GitHub Organization.',
        403,
        'GITHUB_NO_ORG_MEMBERSHIP'
      );
    }

    const preferredOrg =
      payload.organizations.find((o) => o.orgLogin === payload.activeOrgLogin) ??
      payload.organizations[0];

    const user: GitHubAuthenticatedUser = {
      githubUserId: payload.githubUserId,
      login: payload.login,
      displayName: payload.displayName,
      email: payload.email,
      avatarUrl: payload.avatarUrl,
      activeOrgLogin: preferredOrg.orgLogin,
      activeOrgRole: preferredOrg.role,
      organizations: payload.organizations,
      delegatedScopes:
        payload.scopes.length > 0
          ? payload.scopes
          : ['read:org', 'repo', 'security_events'],
      authenticatedVia: 'GITHUB_APP_USER_TO_SERVER',
      issuedAt: payload.issuedAt ?? nowSec,
      expiresAt: payload.expiresAt ?? nowSec + 28800,
      hasRefreshToken: Boolean(payload.refreshToken),
      refreshTokenExpiresAt: payload.refreshTokenExpiresAt,
    };

    return {
      user,
      accessToken: payload.accessToken,
      refreshToken: payload.refreshToken,
      refreshTokenExpiresAt: payload.refreshTokenExpiresAt,
    };
  }

  /**
   * Validates the GitHub OAuth callback `state` and creates an encrypted user session.
   */
  public verifyCallbackAndCreateSession(params: {
    state: string;
    grantToken: string;
    codeVerifier?: string;
    nowSeconds?: number;
  }): {
    user: GitHubAuthenticatedUser;
    sessionToken: string;
    delegatedAccessToken: string;
  } {
    const pending = this.pendingChallenges.get(params.state);
    if (!pending) {
      throw new GitHubAuthenticationError(
        'Invalid or expired GitHub OAuth state parameter (CSRF check failed).',
        401,
        'GITHUB_INVALID_STATE'
      );
    }

    // Consume state immediately (single-use)
    this.pendingChallenges.delete(params.state);

    if (Date.now() - pending.createdAt > 10 * 60 * 1000) {
      throw new GitHubAuthenticationError(
        'GitHub OAuth PKCE challenge expired.',
        401,
        'GITHUB_CHALLENGE_EXPIRED'
      );
    }

    if (params.codeVerifier) {
      const computedChallenge = base64UrlEncode(
        crypto.createHash('sha256').update(params.codeVerifier).digest()
      );
      if (computedChallenge !== pending.codeChallenge) {
        throw new GitHubAuthenticationError(
          'GitHub OAuth PKCE code_verifier does not match code_challenge.',
          401,
          'GITHUB_PKCE_MISMATCH'
        );
      }
    }

    const { user, accessToken, refreshToken, refreshTokenExpiresAt } =
      this.validateGitHubGrantToken(params.grantToken, {
        nowSeconds: params.nowSeconds,
      });

    const sessionToken = this.signSessionToken(user, accessToken, {
      plainRefreshToken: refreshToken,
      tokenExpiresAt: user.expiresAt,
      refreshTokenExpiresAt,
    });
    return { user, sessionToken, delegatedAccessToken: accessToken };
  }

  /**
   * Exchanges an authorization code for a GitHub User Access Token via https://github.com/login/oauth/access_token
   * and fetches the user profile and organization memberships from the GitHub REST API.
   */
  public async exchangeCodeAndFetchUser(params: {
    code: string;
    state: string;
  }): Promise<{
    user: GitHubAuthenticatedUser;
    accessToken: string;
    sessionToken: string;
  }> {
    const pending = this.pendingChallenges.get(params.state);
    if (!pending) {
      throw new GitHubAuthenticationError(
        'Invalid or expired GitHub OAuth state parameter (CSRF check failed).',
        401,
        'GITHUB_INVALID_STATE'
      );
    }
    this.pendingChallenges.delete(params.state);

    const tokenResp = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          client_id: this.config.clientId,
          client_secret: this.config.clientSecret,
          code: params.code,
          redirect_uri: this.config.redirectUri,
          code_verifier: pending.codeVerifier,
        }),
      }
    );

    const responseText = await tokenResp.text();
    let tokenData: {
      access_token?: string;
      expires_in?: number;
      refresh_token?: string;
      refresh_token_expires_in?: number;
      error?: string;
      error_description?: string;
      error_uri?: string;
      scope?: string;
      token_type?: string;
    } = {};

    try {
      tokenData = JSON.parse(responseText);
    } catch {
      const searchParams = new URLSearchParams(responseText);
      if (searchParams.has('access_token')) {
        tokenData = {
          access_token: searchParams.get('access_token') ?? undefined,
          expires_in: searchParams.has('expires_in')
            ? Number(searchParams.get('expires_in'))
            : undefined,
          refresh_token: searchParams.get('refresh_token') ?? undefined,
          refresh_token_expires_in: searchParams.has('refresh_token_expires_in')
            ? Number(searchParams.get('refresh_token_expires_in'))
            : undefined,
          error: searchParams.get('error') ?? undefined,
          error_description: searchParams.get('error_description') ?? undefined,
        };
      }
    }

    if (!tokenResp.ok || tokenData.error || !tokenData.access_token) {
      const detailedMsg =
        tokenData.error_description ||
        tokenData.error ||
        responseText ||
        `status ${tokenResp.status}`;
      console.error(
        `[GitHub OAuth] Token exchange failed (${tokenResp.status}):`,
        responseText
      );
      throw new GitHubAuthenticationError(
        `GitHub OAuth token exchange failed with status ${tokenResp.status}: ${detailedMsg}`,
        tokenResp.status || 400,
        'GITHUB_OAUTH_EXCHANGE_ERROR'
      );
    }

    const accessToken = tokenData.access_token;
    const expiresInSec =
      typeof tokenData.expires_in === 'number' ? tokenData.expires_in : 28800;
    const refreshToken = tokenData.refresh_token;
    const refreshTokenExpiresInSec =
      typeof tokenData.refresh_token_expires_in === 'number'
        ? tokenData.refresh_token_expires_in
        : 15811200;

    const userResp = await fetch('https://api.github.com/user', {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'User-Agent': 'BlastSurface-App',
        Accept: 'application/vnd.github+json',
      },
    });

    if (!userResp.ok) {
      throw new GitHubAuthenticationError(
        `Failed to retrieve GitHub user profile (status ${userResp.status})`,
        userResp.status
      );
    }

    const userData = (await userResp.json()) as {
      id: number;
      login: string;
      name?: string | null;
      email?: string | null;
      avatar_url: string;
    };

    let orgsData: Array<{
      id: number;
      login: string;
      role?: string;
      avatar_url: string;
    }> = [];
    try {
      const orgsResp = await fetch('https://api.github.com/user/orgs', {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'User-Agent': 'BlastSurface-App',
          Accept: 'application/vnd.github+json',
        },
      });
      if (orgsResp.ok) {
        orgsData = (await orgsResp.json()) as any[];
      }
    } catch {
      // ignore
    }

    const personalOrg: GitHubOrgMembership = {
      githubOrgId: userData.id,
      orgLogin: userData.login,
      displayName: `${userData.name || userData.login} (Personal Account)`,
      avatarUrl: userData.avatar_url,
      role: 'ORG_ADMIN',
      copilotEnabled: true,
      isPersonalAccount: true,
    };

    const orgMemberships: GitHubOrgMembership[] = orgsData.map((o) => ({
      githubOrgId: o.id,
      orgLogin: o.login,
      displayName: o.login,
      avatarUrl: o.avatar_url,
      role: (o.role === 'admin'
        ? 'ORG_ADMIN'
        : 'SECURITY_LEAD') as GitHubOrgRole,
      copilotEnabled: true,
      isPersonalAccount: false,
    }));

    const organizations: GitHubOrgMembership[] = [personalOrg, ...orgMemberships];

    const nowSec = Math.floor(Date.now() / 1000);
    const tokenExpiresAt = nowSec + expiresInSec;
    const refreshTokenExpiresAt = refreshToken
      ? nowSec + refreshTokenExpiresInSec
      : undefined;

    const user: GitHubAuthenticatedUser = {
      githubUserId: userData.id,
      login: userData.login,
      displayName: userData.name || userData.login,
      email: userData.email || `${userData.login}@users.noreply.github.com`,
      avatarUrl: userData.avatar_url,
      activeOrgLogin: organizations[0].orgLogin,
      activeOrgRole: organizations[0].role,
      organizations,
      delegatedScopes: (tokenData.scope ?? 'read:org,repo,security_events')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      authenticatedVia: 'GITHUB_APP_USER_TO_SERVER',
      issuedAt: nowSec,
      expiresAt: tokenExpiresAt,
      isDemoUser: false,
      hasRefreshToken: Boolean(refreshToken),
      refreshTokenExpiresAt,
    };

    const sessionToken = this.signSessionToken(user, accessToken, {
      plainRefreshToken: refreshToken,
      tokenExpiresAt,
      refreshTokenExpiresAt,
    });
    return { user, accessToken, sessionToken, refreshToken };
  }

  /**
   * Signs a session token containing the authenticated GitHub user, their AES-256-GCM encrypted GitHub access token,
   * and optional encrypted refresh token with expiry timestamps.
   */
  public signSessionToken(
    user: GitHubAuthenticatedUser,
    plainGitHubAccessToken = this.activeDemoUserAccessToken,
    options?: {
      plainRefreshToken?: string;
      tokenExpiresAt?: number;
      refreshTokenExpiresAt?: number;
    }
  ): string {
    const envelope: SignedSessionEnvelope = {
      user,
      encryptedGitHubToken: this.encryptUserGitHubToken(plainGitHubAccessToken),
      encryptedRefreshToken: options?.plainRefreshToken
        ? this.encryptUserGitHubToken(options.plainRefreshToken)
        : undefined,
      tokenExpiresAt: options?.tokenExpiresAt ?? user.expiresAt,
      refreshTokenExpiresAt:
        options?.refreshTokenExpiresAt ?? user.refreshTokenExpiresAt,
    };
    const payloadB64 = base64UrlEncode(
      Buffer.from(JSON.stringify(envelope), 'utf8')
    );
    const sigB64 = base64UrlEncode(
      crypto
        .createHmac('sha256', this.config.sessionSecret)
        .update(payloadB64)
        .digest()
    );
    return `${payloadB64}.${sigB64}`;
  }

  /**
   * Verifies a session token and returns both the `GitHubAuthenticatedUser` and their decrypted GitHub access token.
   */
  public verifySessionTokenWithAccess(token: string): {
    user: GitHubAuthenticatedUser;
    githubAccessToken: string;
    githubRefreshToken?: string;
    tokenExpiresAt?: number;
    refreshTokenExpiresAt?: number;
  } {
    const parts = token.split('.');
    if (parts.length !== 2) {
      throw new GitHubAuthenticationError(
        'Malformed session token.',
        401,
        'SESSION_MALFORMED'
      );
    }
    const [payloadB64, sigB64] = parts;
    const expectedSig = base64UrlEncode(
      crypto
        .createHmac('sha256', this.config.sessionSecret)
        .update(payloadB64)
        .digest()
    );

    const sigBuf = Buffer.from(sigB64, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (
      sigBuf.length !== expBuf.length ||
      !crypto.timingSafeEqual(sigBuf, expBuf)
    ) {
      throw new GitHubAuthenticationError(
        'Invalid session token signature.',
        401,
        'SESSION_INVALID_SIGNATURE'
      );
    }

    const envelope = JSON.parse(
      base64UrlDecode(payloadB64).toString('utf8')
    ) as SignedSessionEnvelope;

    const nowSec = Math.floor(Date.now() / 1000);
    const tokenExpiresAt = envelope.tokenExpiresAt ?? envelope.user.expiresAt;
    const hasRefreshToken = Boolean(envelope.encryptedRefreshToken);

    // If access token has expired and there is NO refresh token, reject immediately
    if (tokenExpiresAt <= nowSec && !hasRefreshToken) {
      throw new GitHubAuthenticationError(
        'Session token expired.',
        401,
        'SESSION_EXPIRED'
      );
    }

    const githubAccessToken = this.decryptUserGitHubToken(
      envelope.encryptedGitHubToken
    );
    const githubRefreshToken = envelope.encryptedRefreshToken
      ? this.decryptUserGitHubToken(envelope.encryptedRefreshToken)
      : undefined;

    return {
      user: envelope.user,
      githubAccessToken,
      githubRefreshToken,
      tokenExpiresAt,
      refreshTokenExpiresAt: envelope.refreshTokenExpiresAt,
    };
  }

  /**
   * Refreshes an expiring or expired user-to-server GitHub access token using the refresh token.
   * Rotates both the access token and the refresh token as per GitHub App specifications.
   */
  public async refreshUserAccessToken(
    refreshToken: string,
    user: GitHubAuthenticatedUser
  ): Promise<{
    user: GitHubAuthenticatedUser;
    accessToken: string;
    refreshToken: string;
    sessionToken: string;
  }> {
    if (!refreshToken || refreshToken.trim() === '') {
      throw new GitHubAuthenticationError(
        'No GitHub refresh token available. Please sign in again.',
        401,
        'GITHUB_NO_REFRESH_TOKEN'
      );
    }

    const tokenResp = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          client_id: this.config.clientId,
          client_secret: this.config.clientSecret,
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
        }),
      }
    );

    const responseText = await tokenResp.text();
    let tokenData: {
      access_token?: string;
      expires_in?: number;
      refresh_token?: string;
      refresh_token_expires_in?: number;
      error?: string;
      error_description?: string;
    } = {};

    try {
      tokenData = JSON.parse(responseText);
    } catch {
      const searchParams = new URLSearchParams(responseText);
      if (searchParams.has('access_token')) {
        tokenData = {
          access_token: searchParams.get('access_token') ?? undefined,
          expires_in: searchParams.has('expires_in')
            ? Number(searchParams.get('expires_in'))
            : undefined,
          refresh_token: searchParams.get('refresh_token') ?? undefined,
          refresh_token_expires_in: searchParams.has('refresh_token_expires_in')
            ? Number(searchParams.get('refresh_token_expires_in'))
            : undefined,
          error: searchParams.get('error') ?? undefined,
          error_description: searchParams.get('error_description') ?? undefined,
        };
      }
    }

    if (!tokenResp.ok || tokenData.error || !tokenData.access_token) {
      const detailedMsg =
        tokenData.error_description ||
        tokenData.error ||
        responseText ||
        `status ${tokenResp.status}`;
      console.error(
        `[GitHub OAuth] Token refresh failed (${tokenResp.status}):`,
        responseText
      );
      throw new GitHubAuthenticationError(
        `GitHub token refresh failed: ${detailedMsg}. Please sign in again.`,
        401,
        'GITHUB_REFRESH_TOKEN_EXPIRED'
      );
    }

    const newAccessToken = tokenData.access_token;
    const newRefreshToken = tokenData.refresh_token || refreshToken;
    const nowSec = Math.floor(Date.now() / 1000);
    const expiresInSec =
      typeof tokenData.expires_in === 'number' ? tokenData.expires_in : 28800;
    const refreshTokenExpiresInSec =
      typeof tokenData.refresh_token_expires_in === 'number'
        ? tokenData.refresh_token_expires_in
        : 15811200;

    const tokenExpiresAt = nowSec + expiresInSec;
    const refreshTokenExpiresAt = nowSec + refreshTokenExpiresInSec;

    const updatedUser: GitHubAuthenticatedUser = {
      ...user,
      expiresAt: tokenExpiresAt,
      hasRefreshToken: true,
      refreshTokenExpiresAt,
    };

    const sessionToken = this.signSessionToken(updatedUser, newAccessToken, {
      plainRefreshToken: newRefreshToken,
      tokenExpiresAt,
      refreshTokenExpiresAt,
    });

    return {
      user: updatedUser,
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
      sessionToken,
    };
  }

  /**
   * Resolves a session token, decrypts the delegated GitHub access token,
   * and automatically refreshes the token using the refresh token if expired or expiring soon.
   */
  public async resolveSessionAndEnsureFreshToken(token: string): Promise<{
    user: GitHubAuthenticatedUser;
    githubAccessToken: string;
    refreshedSessionToken: string | null;
  }> {
    const parts = token.split('.');
    if (parts.length !== 2) {
      throw new GitHubAuthenticationError(
        'Malformed session token.',
        401,
        'SESSION_MALFORMED'
      );
    }
    const [payloadB64, sigB64] = parts;
    const expectedSig = base64UrlEncode(
      crypto
        .createHmac('sha256', this.config.sessionSecret)
        .update(payloadB64)
        .digest()
    );

    const sigBuf = Buffer.from(sigB64, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (
      sigBuf.length !== expBuf.length ||
      !crypto.timingSafeEqual(sigBuf, expBuf)
    ) {
      throw new GitHubAuthenticationError(
        'Invalid session token signature.',
        401,
        'SESSION_INVALID_SIGNATURE'
      );
    }

    const envelope = JSON.parse(
      base64UrlDecode(payloadB64).toString('utf8')
    ) as SignedSessionEnvelope;

    const nowSec = Math.floor(Date.now() / 1000);
    const tokenExpiresAt = envelope.tokenExpiresAt ?? envelope.user.expiresAt;
    const isTokenExpired = tokenExpiresAt <= nowSec;
    const isExpiringSoon = tokenExpiresAt <= nowSec + 60; // Refresh 60s ahead of hard expiry

    if (isExpiringSoon && envelope.encryptedRefreshToken) {
      // Check if refresh token itself has expired
      if (
        envelope.refreshTokenExpiresAt &&
        envelope.refreshTokenExpiresAt <= nowSec
      ) {
        throw new GitHubAuthenticationError(
          'GitHub refresh token has expired. Please sign in again.',
          401,
          'GITHUB_REFRESH_TOKEN_EXPIRED'
        );
      }

      const plainRefreshToken = this.decryptUserGitHubToken(
        envelope.encryptedRefreshToken
      );

      try {
        const refreshed = await this.refreshUserAccessToken(
          plainRefreshToken,
          envelope.user
        );
        return {
          user: refreshed.user,
          githubAccessToken: refreshed.accessToken,
          refreshedSessionToken: refreshed.sessionToken,
        };
      } catch (err) {
        if (isTokenExpired) {
          throw err;
        }
        // If not strictly expired yet, fall through to use existing token for this turn
      }
    }

    if (isTokenExpired) {
      throw new GitHubAuthenticationError(
        'GitHub session token expired. Please sign in again.',
        401,
        'SESSION_EXPIRED'
      );
    }

    const githubAccessToken = this.decryptUserGitHubToken(
      envelope.encryptedGitHubToken
    );

    return {
      user: envelope.user,
      githubAccessToken,
      refreshedSessionToken: null,
    };
  }

  public verifySessionToken(token: string): GitHubAuthenticatedUser {
    return this.verifySessionTokenWithAccess(token).user;
  }

  /**
   * Enforces that the authenticated user is a verified member of `orgLogin`.
   */
  public assertOrgMembership(
    user: GitHubAuthenticatedUser,
    orgLogin: string
  ): GitHubOrgMembership {
    const membership = user.organizations.find((o) => o.orgLogin === orgLogin);
    if (!membership) {
      throw new OrgBoundaryForbiddenError(
        user.login,
        orgLogin,
        user.organizations.map((o) => o.orgLogin)
      );
    }
    return membership;
  }

  /**
   * Enforces that the authenticated user belongs to `orgLogin` AND holds one of `allowedRoles` in that organization.
   */
  public assertOrgRole(
    user: GitHubAuthenticatedUser,
    orgLogin: string,
    allowedRoles: GitHubOrgRole[]
  ): GitHubOrgMembership {
    const membership = this.assertOrgMembership(user, orgLogin);
    if (!allowedRoles.includes(membership.role)) {
      throw new GitHubOrgRoleForbiddenError(
        orgLogin,
        allowedRoles,
        membership.role
      );
    }
    return membership;
  }

  /**
   * Switches the user's active GitHub Organization context (verifying membership first).
   */
  public switchActiveOrganization(
    user: GitHubAuthenticatedUser,
    targetOrgLogin: string,
    githubAccessToken = this.activeDemoUserAccessToken,
    options?: {
      plainRefreshToken?: string;
      tokenExpiresAt?: number;
      refreshTokenExpiresAt?: number;
    }
  ): { user: GitHubAuthenticatedUser; sessionToken: string } {
    const membership = this.assertOrgMembership(user, targetOrgLogin);
    const updatedUser: GitHubAuthenticatedUser = {
      ...user,
      activeOrgLogin: membership.orgLogin,
      activeOrgRole: membership.role,
    };
    if (user.login === this.activeDemoUser.login) {
      this.activeDemoUser = updatedUser;
    }
    return {
      user: updatedUser,
      sessionToken: this.signSessionToken(updatedUser, githubAccessToken, options),
    };
  }
}

/**
 * Verifies GitHub Webhook HMAC-SHA256 signatures (`X-Hub-Signature-256`) using timingSafeEqual.
 */
export function verifyGitHubWebhookSignature(
  rawBody: string,
  signatureHeader: string | undefined,
  webhookSecret: string
): boolean {
  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) {
    return false;
  }
  const expected = `sha256=${crypto
    .createHmac('sha256', webhookSecret)
    .update(rawBody, 'utf8')
    .digest('hex')}`;

  const actualBuf = Buffer.from(signatureHeader, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

/**
 * Standard HTTP security headers for API responses.
 */
export function getSecurityHeaders(): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Content-Security-Policy':
      "default-src 'self'; frame-ancestors 'none'; base-uri 'self'",
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  };
}
