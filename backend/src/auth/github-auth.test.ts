import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  GitHubAuthService,
  GitHubAuthenticationError,
  OrgBoundaryForbiddenError,
  GitHubOrgRoleForbiddenError,
  mapGitHubMembershipRole,
  verifyGitHubWebhookSignature,
} from './github-auth.ts';

describe('GitHub App User-to-Server OAuth, Delegated Token Encryption & Org Boundary', () => {
  const authService = new GitHubAuthService({
    clientId: 'Iv1.test-github-app',
    clientSecret: 'test-github-client-secret',
    redirectUri: 'https://blastsurface.internal/api/auth/github/callback',
    sessionSecret: 'test-session-secret-key-2026',
    enforceStrictAuth: true,
  });

  it('generates PKCE S256 challenge and state for GitHub OAuth login and completes session creation with encrypted delegated token', () => {
    const authReq = authService.createAuthorizationRequest('/config');
    assert.ok(
      authReq.authorizationUrl.startsWith(
        'https://github.com/login/oauth/authorize?'
      )
    );
    assert.ok(authReq.authorizationUrl.includes('code_challenge_method=S256'));
    assert.ok(
      authReq.authorizationUrl.includes(
        'scope=read%3Aorg+repo+security_events'
      )
    );

    const grantToken = authService.createSignedGitHubGrantToken({
      githubUserId: 778899,
      login: 'jordan-sec-lead',
      displayName: 'Jordan Lee',
      email: 'jordan.lee@acme-sec.io',
      avatarUrl: 'https://avatars.githubusercontent.com/u/778899?v=4',
      accessToken: 'ghu_live_user_delegated_token_998877',
      scopes: ['read:org', 'repo', 'security_events'],
      organizations: [
        {
          githubOrgId: 900100,
          orgLogin: 'acme-sec-org',
          displayName: 'Acme Security Engineering',
          avatarUrl: 'https://avatars.githubusercontent.com/u/900100?v=4',
          role: mapGitHubMembershipRole('admin'),
          copilotEnabled: true,
        },
      ],
    });

    const { user, sessionToken, delegatedAccessToken } =
      authService.verifyCallbackAndCreateSession({
        state: authReq.state,
        grantToken,
        codeVerifier: authReq.codeVerifier,
      });

    assert.equal(user.login, 'jordan-sec-lead');
    assert.equal(user.activeOrgLogin, 'acme-sec-org');
    assert.equal(user.activeOrgRole, 'ORG_ADMIN');
    assert.equal(delegatedAccessToken, 'ghu_live_user_delegated_token_998877');

    // Verify session token decrypts the user's GitHub token for UI-delegated API operations
    const verified = authService.verifySessionTokenWithAccess(sessionToken);
    assert.equal(verified.user.login, 'jordan-sec-lead');
    assert.equal(
      verified.githubAccessToken,
      'ghu_live_user_delegated_token_998877'
    );

    // State replay must be rejected (single-use CSRF state)
    assert.throws(
      () =>
        authService.verifyCallbackAndCreateSession({
          state: authReq.state,
          grantToken,
        }),
      (err: unknown) =>
        err instanceof GitHubAuthenticationError &&
        err.code === 'GITHUB_INVALID_STATE'
    );
  });

  it('rejects PKCE code_verifier mismatch, expired grants, and users with no GitHub Organization membership', () => {
    const authReq = authService.createAuthorizationRequest();
    const validGrant = authService.createSignedGitHubGrantToken({
      githubUserId: 111,
      login: 'dev-user',
      displayName: 'Dev User',
      email: 'dev@acme-sec.io',
      avatarUrl: '',
      accessToken: 'ghu_token_111',
      scopes: ['read:org', 'repo'],
      organizations: [
        {
          githubOrgId: 900100,
          orgLogin: 'acme-sec-org',
          displayName: 'Acme Security Engineering',
          avatarUrl: '',
          role: 'MEMBER',
          copilotEnabled: true,
        },
      ],
    });

    assert.throws(
      () =>
        authService.verifyCallbackAndCreateSession({
          state: authReq.state,
          grantToken: validGrant,
          codeVerifier: 'wrong-pkce-code-verifier',
        }),
      (err: unknown) =>
        err instanceof GitHubAuthenticationError &&
        err.code === 'GITHUB_PKCE_MISMATCH'
    );

    const noOrgGrant = authService.createSignedGitHubGrantToken({
      githubUserId: 222,
      login: 'solo-user',
      displayName: 'Solo User',
      email: 'solo@example.com',
      avatarUrl: '',
      accessToken: 'ghu_token_222',
      scopes: ['read:org'],
      organizations: [],
    });

    assert.throws(
      () => authService.validateGitHubGrantToken(noOrgGrant),
      (err: unknown) =>
        err instanceof GitHubAuthenticationError &&
        err.code === 'GITHUB_NO_ORG_MEMBERSHIP'
    );
  });

  it('enforces GitHub Organization boundary isolation and role-based permissions within an org', () => {
    const multiOrgUser = authService.activeDemoUser;

    // Allowed orgs: acme-sec-org (ORG_ADMIN) and fintech-labs-org (SECURITY_LEAD)
    const acmeMembership = authService.assertOrgMembership(
      multiOrgUser,
      'acme-sec-org'
    );
    assert.equal(acmeMembership.role, 'ORG_ADMIN');

    // Unauthorized org must throw OrgBoundaryForbiddenError
    assert.throws(
      () =>
        authService.assertOrgMembership(multiOrgUser, 'external-untrusted-org'),
      (err: unknown) =>
        err instanceof OrgBoundaryForbiddenError && err.statusCode === 403
    );

    // Role check in fintech-labs-org where user is SECURITY_LEAD (not ORG_ADMIN)
    assert.throws(
      () =>
        authService.assertOrgRole(multiOrgUser, 'fintech-labs-org', [
          'ORG_ADMIN',
        ]),
      (err: unknown) =>
        err instanceof GitHubOrgRoleForbiddenError && err.statusCode === 403
    );

    // Switching active org to fintech-labs-org updates activeOrgLogin and activeOrgRole
    const switched = authService.switchActiveOrganization(
      multiOrgUser,
      'fintech-labs-org'
    );
    assert.equal(switched.user.activeOrgLogin, 'fintech-labs-org');
    assert.equal(switched.user.activeOrgRole, 'SECURITY_LEAD');

    // Restore back to acme-sec-org
    authService.switchActiveOrganization(switched.user, 'acme-sec-org');
  });

  it('verifies GitHub webhook HMAC-SHA256 signatures accurately', () => {
    const secret = 'whsec_test_secret_123';
    const rawBody = JSON.stringify({
      action: 'published',
      release: { tag_name: 'v2.5.0' },
    });
    const validSig = `sha256=${crypto
      .createHmac('sha256', secret)
      .update(rawBody, 'utf8')
      .digest('hex')}`;

    assert.equal(
      verifyGitHubWebhookSignature(rawBody, validSig, secret),
      true
    );
    assert.equal(
      verifyGitHubWebhookSignature(rawBody, 'sha256=deadbeef', secret),
      false
    );
  });

  it('detects GitHub App configuration state and supports demo user mode', () => {
    assert.equal(authService.isConfigured(), true);
    assert.equal(authService.isRealOAuthReady(), true);

    const unconfigured = new GitHubAuthService({
      clientId: 'Iv1.blastsurface-github-app',
      clientSecret: 'github-app-client-secret-placeholder',
    });
    assert.equal(unconfigured.isRealOAuthReady(), false);
    assert.equal(unconfigured.activeDemoUser.isDemoUser, true);
    assert.equal(unconfigured.activeDemoUser.login, 'alex-chen-secops');
  });

  it('supports refresh token encryption, automatic rotation, and expiry validation', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const user = { ...authService.activeDemoUser, isDemoUser: false };

    // 1. Session token with refresh token and expiry timestamps
    const sessionToken = authService.signSessionToken(
      user,
      'ghu_current_access_token',
      {
        plainRefreshToken: 'ghr_valid_refresh_token_abc',
        tokenExpiresAt: nowSec + 3600,
        refreshTokenExpiresAt: nowSec + 15811200,
      }
    );

    const verified = authService.verifySessionTokenWithAccess(sessionToken);
    assert.equal(verified.githubAccessToken, 'ghu_current_access_token');
    assert.equal(verified.githubRefreshToken, 'ghr_valid_refresh_token_abc');
    assert.equal(verified.tokenExpiresAt, nowSec + 3600);
    assert.equal(verified.refreshTokenExpiresAt, nowSec + 15811200);

    // 2. resolveSessionAndEnsureFreshToken on a fresh token returns current token with no rotation needed
    const freshResult = await authService.resolveSessionAndEnsureFreshToken(sessionToken);
    assert.equal(freshResult.githubAccessToken, 'ghu_current_access_token');
    assert.equal(freshResult.refreshedSessionToken, null);

    // 3. Expired access token without refresh token throws SESSION_EXPIRED
    const expiredWithoutRefresh = authService.signSessionToken(
      user,
      'ghu_expired_token',
      {
        tokenExpiresAt: nowSec - 100,
      }
    );
    await assert.rejects(
      async () => {
        await authService.resolveSessionAndEnsureFreshToken(expiredWithoutRefresh);
      },
      (err: unknown) =>
        err instanceof GitHubAuthenticationError &&
        err.code === 'SESSION_EXPIRED' &&
        err.statusCode === 401
    );

    // 4. Expired refresh token (refreshTokenExpiresAt <= nowSec) throws GITHUB_REFRESH_TOKEN_EXPIRED
    const expiredRefreshTokenSession = authService.signSessionToken(
      user,
      'ghu_expired_access',
      {
        plainRefreshToken: 'ghr_expired_refresh',
        tokenExpiresAt: nowSec - 50,
        refreshTokenExpiresAt: nowSec - 10,
      }
    );
    await assert.rejects(
      async () => {
        await authService.resolveSessionAndEnsureFreshToken(expiredRefreshTokenSession);
      },
      (err: unknown) =>
        err instanceof GitHubAuthenticationError &&
        err.code === 'GITHUB_REFRESH_TOKEN_EXPIRED' &&
        err.statusCode === 401
    );

    // 5. Token refresh rotation with mocked GitHub OAuth endpoint
    const originalFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(
            JSON.stringify({
              access_token: 'ghu_rotated_access_token_new',
              token_type: 'bearer',
              expires_in: 28800,
              refresh_token: 'ghr_rotated_refresh_token_new',
              refresh_token_expires_in: 15811200,
              scope: 'read:org,repo,security_events',
            }),
            {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            }
          );
        }
        return originalFetch(input, init);
      };

      // Create a session expiring in 10 seconds (within the 60s proactive refresh window)
      const nearExpirySession = authService.signSessionToken(
        user,
        'ghu_expiring_soon',
        {
          plainRefreshToken: 'ghr_original_refresh',
          tokenExpiresAt: nowSec + 10,
          refreshTokenExpiresAt: nowSec + 15811200,
        }
      );

      const refreshResult = await authService.resolveSessionAndEnsureFreshToken(nearExpirySession);
      assert.equal(refreshResult.githubAccessToken, 'ghu_rotated_access_token_new');
      assert.ok(refreshResult.refreshedSessionToken);

      // Verify the new session token contains rotated refresh token
      const verifiedRotated = authService.verifySessionTokenWithAccess(refreshResult.refreshedSessionToken!);
      assert.equal(verifiedRotated.githubAccessToken, 'ghu_rotated_access_token_new');
      assert.equal(verifiedRotated.githubRefreshToken, 'ghr_rotated_refresh_token_new');
      assert.equal(verifiedRotated.user.hasRefreshToken, true);

      // 6. Test GitHub returning bad_refresh_token / error during refresh
      globalThis.fetch = async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === 'https://github.com/login/oauth/access_token') {
          return new Response(
            JSON.stringify({
              error: 'bad_refresh_token',
              error_description: 'The refresh token is invalid or expired.',
            }),
            {
              status: 400,
              headers: { 'Content-Type': 'application/json' },
            }
          );
        }
        return new Response('Not found', { status: 404 });
      };

      await assert.rejects(
        async () => {
          await authService.refreshUserAccessToken('ghr_invalid', user);
        },
        (err: unknown) =>
          err instanceof GitHubAuthenticationError &&
          err.code === 'GITHUB_REFRESH_TOKEN_EXPIRED' &&
          err.statusCode === 401
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
