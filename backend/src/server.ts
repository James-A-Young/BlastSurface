import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { URL } from 'node:url';
import type {
  GitHubAuthenticatedUser,
  GitHubOrgRole,
} from '../../packages/shared/src/index.ts';
import {
  BlastSurfaceEngine,
  CopilotApiError,
  CopilotCooldownActiveError,
  CopilotOrgNotEnabledError,
  GitHubAuthenticationError,
  GitHubOrgRoleForbiddenError,
  OrgBoundaryForbiddenError,
} from './app.ts';
import {
  getSecurityHeaders,
  verifyGitHubWebhookSignature,
} from './auth/github-auth.ts';
import { BlastSurfaceStore } from './db/store.ts';

// Auto-load .env if available
function loadProjectEnv(): void {
  const possiblePaths = [
    path.resolve(process.cwd(), '.env'),
    path.resolve(process.cwd(), '../.env'),
    path.resolve(import.meta.dirname, '../../.env'),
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

const defaultStorePath =
  process.env.STORE_DATA_PATH ||
  (process.env.DATA_DIR
    ? path.resolve(process.env.DATA_DIR, 'blastsurface-store.json')
    : path.resolve(process.cwd(), 'data/blastsurface-store.json'));

export const engine = new BlastSurfaceEngine(
  new BlastSurfaceStore({ persistPath: defaultStorePath })
);
await engine.initialize();

const handleGracefulShutdown = () => {
  try {
    engine.store.persistSync();
  } catch (err) {
    console.error('[BlastSurface] Error during shutdown store save:', err);
  }
};
process.on('SIGINT', () => {
  handleGracefulShutdown();
  process.exit(0);
});
process.on('SIGTERM', () => {
  handleGracefulShutdown();
  process.exit(0);
});
process.on('beforeExit', () => {
  handleGracefulShutdown();
});

async function readRawBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function readJsonBody(
  req: http.IncomingMessage
): Promise<Record<string, unknown>> {
  const raw = await readRawBody(req);
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>
): void {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':
      'Content-Type, Authorization, X-GitHub-Org, X-Hub-Signature-256',
    ...getSecurityHeaders(),
    ...(extraHeaders ?? {}),
  });
  res.end(JSON.stringify(payload));
}

async function resolveRequestUserAndToken(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  appEngine: BlastSurfaceEngine
): Promise<{ user: GitHubAuthenticatedUser; githubAccessToken: string }> {
  const authHeader = req.headers.authorization;
  let sessionToken: string | null = null;

  if (authHeader && authHeader.startsWith('Bearer ')) {
    sessionToken = authHeader.slice('Bearer '.length).trim();
  } else if (req.headers.cookie) {
    const match = req.headers.cookie.match(/(?:^|;\s*)bs_session=([^;]+)/);
    if (match?.[1]) {
      sessionToken = decodeURIComponent(match[1]);
    }
  }

  if (sessionToken) {
    const resolved =
      await appEngine.githubAuth.resolveSessionAndEnsureFreshToken(
        sessionToken
      );
    if (resolved.refreshedSessionToken) {
      res.setHeader(
        'Set-Cookie',
        `bs_session=${encodeURIComponent(
          resolved.refreshedSessionToken
        )}; Path=/; HttpOnly; SameSite=Lax`
      );
      res.setHeader(
        'X-Refreshed-Session-Token',
        resolved.refreshedSessionToken
      );
    }
    return {
      user: resolved.user,
      githubAccessToken: resolved.githubAccessToken,
    };
  }

  if (appEngine.githubAuth.config.enforceStrictAuth) {
    throw new GitHubAuthenticationError(
      'GitHub OAuth / App User-to-Server authentication required.',
      401,
      'GITHUB_UNAUTHENTICATED'
    );
  }

  return {
    user: appEngine.githubAuth.activeDemoUser,
    githubAccessToken: appEngine.githubAuth.activeDemoUserAccessToken,
  };
}

export function createHttpHandler(appEngine: BlastSurfaceEngine = engine) {
  return async (
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> => {
    if (req.method === 'OPTIONS') {
      sendJson(res, 204, {});
      return;
    }

    const parsedUrl = new URL(req.url ?? '/', 'http://localhost:4000');
    const pathname = parsedUrl.pathname;
    const method = req.method ?? 'GET';

    try {
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'ok',
          service: '@blast-surface/backend',
          authProvider: 'GITHUB_APP_USER_TO_SERVER',
          timestamp: new Date().toISOString(),
        });
        return;
      }

      // GitHub App User-to-Server OAuth Login Endpoint
      if (method === 'GET' && pathname === '/api/auth/github/login') {
        const redirectAfter =
          parsedUrl.searchParams.get('redirect') ?? '/';
        const challenge =
          appEngine.githubAuth.createAuthorizationRequest(redirectAfter);

        const accept = req.headers.accept ?? '';
        const isBrowserNavigation =
          accept.includes('text/html') ||
          parsedUrl.searchParams.get('direct') === 'true' ||
          req.headers['sec-fetch-dest'] === 'document';

        if (isBrowserNavigation) {
          res.writeHead(302, {
            Location: challenge.authorizationUrl,
          });
          res.end();
          return;
        }

        sendJson(res, 200, {
          provider: 'GITHUB_APP_USER_TO_SERVER',
          clientId: appEngine.githubAuth.config.clientId,
          authorizationUrl: challenge.authorizationUrl,
          state: challenge.state,
          codeChallenge: challenge.codeChallenge,
          codeChallengeMethod: 'S256',
          scopes: ['read:org', 'repo', 'security_events'],
        });
        return;
      }

      // GitHub App User-to-Server OAuth Callback (Browser GET Redirect from GitHub)
      if (method === 'GET' && pathname === '/api/auth/github/callback') {
        const code = parsedUrl.searchParams.get('code');
        const state = parsedUrl.searchParams.get('state');
        const error = parsedUrl.searchParams.get('error');
        const errorDesc = parsedUrl.searchParams.get('error_description');

        if (error || !code || !state) {
          const reason = encodeURIComponent(
            errorDesc || error || 'Missing authorization code from GitHub'
          );
          res.writeHead(302, { Location: `/?auth_error=${reason}` });
          res.end();
          return;
        }

        try {
          const result = await appEngine.githubAuth.exchangeCodeAndFetchUser({
            code,
            state,
          });
          res.writeHead(302, {
            Location: '/',
            'Set-Cookie': `bs_session=${encodeURIComponent(
              result.sessionToken
            )}; Path=/; HttpOnly; SameSite=Lax`,
          });
          res.end();
          return;
        } catch (err) {
          const msg = encodeURIComponent(
            err instanceof Error ? err.message : 'GitHub OAuth exchange failed'
          );
          res.writeHead(302, { Location: `/?auth_error=${msg}` });
          res.end();
          return;
        }
      }

      // GitHub App User-to-Server OAuth Callback Endpoint (Programmatic POST for Tests)
      if (method === 'POST' && pathname === '/api/auth/github/callback') {
        const body = await readJsonBody(req);
        const state = String(body.state ?? '');
        const grantToken = String(body.grantToken ?? body.grant_token ?? '');
        const codeVerifier =
          typeof body.codeVerifier === 'string' ? body.codeVerifier : undefined;
        const session = appEngine.githubAuth.verifyCallbackAndCreateSession({
          state,
          grantToken,
          codeVerifier,
        });
        appEngine.githubAuth.activeDemoUser = session.user;
        appEngine.githubAuth.activeDemoUserAccessToken =
          session.delegatedAccessToken;
        sendJson(
          res,
          200,
          {
            authenticated: true,
            user: session.user,
            sessionToken: session.sessionToken,
          },
          {
            'Set-Cookie': `bs_session=${encodeURIComponent(session.sessionToken)}; HttpOnly; Path=/; SameSite=Lax; Secure`,
          }
        );
        return;
      }

      // Switch to Demo User explicitly
      if (method === 'POST' && pathname === '/api/auth/demo-login') {
        if (appEngine.githubAuth.config.enforceStrictAuth) {
          sendJson(res, 403, {
            error:
              'Demo mode is disabled because ENFORCE_STRICT_GITHUB_AUTH is enabled.',
            code: 'DEMO_MODE_DISABLED',
          });
          return;
        }
        appEngine.githubAuth.resetDemoUser();
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Set-Cookie':
            'bs_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax',
        });
        res.end(
          JSON.stringify({
            authenticated: true,
            isDemoUser: true,
            user: appEngine.githubAuth.activeDemoUser,
          })
        );
        return;
      }

      // Clear Session / Logout
      if (method === 'POST' && pathname === '/api/auth/logout') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Set-Cookie':
            'bs_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax',
        });
        res.end(JSON.stringify({ loggedOut: true }));
        return;
      }

      // Auth Status Check
      if (method === 'GET' && pathname === '/api/auth/status') {
        const { user } = await resolveRequestUserAndToken(req, res, appEngine);
        sendJson(res, 200, {
          isGitHubAppConfigured: appEngine.githubAuth.isConfigured(),
          gitHubAppId: process.env.GITHUB_APP_ID ?? null,
          isDemoUser: Boolean(user.isDemoUser),
          hasRefreshToken: Boolean(user.hasRefreshToken),
          expiresInSeconds: Math.max(
            0,
            user.expiresAt - Math.floor(Date.now() / 1000)
          ),
          user,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        const { user } = await resolveRequestUserAndToken(req, res, appEngine);
        sendJson(res, 200, { user });
        return;
      }

      // Explicit Token Refresh Endpoint
      if (method === 'POST' && pathname === '/api/auth/refresh') {
        const { user } = await resolveRequestUserAndToken(req, res, appEngine);
        sendJson(res, 200, {
          authenticated: true,
          user,
        });
        return;
      }

      // Switch Active GitHub Organization Boundary
      if (method === 'POST' && pathname === '/api/auth/switch-org') {
        const { user, githubAccessToken } = await resolveRequestUserAndToken(
          req,
          res,
          appEngine
        );
        const body = await readJsonBody(req);
        const targetOrgLogin = String(
          body.orgLogin ?? user.activeOrgLogin
        ).trim();
        const switched = appEngine.githubAuth.switchActiveOrganization(
          user,
          targetOrgLogin,
          githubAccessToken
        );
        sendJson(
          res,
          200,
          {
            user: switched.user,
            sessionToken: switched.sessionToken,
            organizationConfig: appEngine.getOrganizationConfig(
              switched.user.activeOrgLogin
            ),
          },
          {
            'Set-Cookie': `bs_session=${encodeURIComponent(switched.sessionToken)}; HttpOnly; Path=/; SameSite=Lax; Secure`,
          }
        );
        return;
      }

      // Switch GitHub Organization Role (Demo/Testing helper)
      if (method === 'POST' && pathname === '/api/auth/switch-role') {
        const { user } = await resolveRequestUserAndToken(req, res, appEngine);
        const body = await readJsonBody(req);
        const role = String(body.role ?? 'ORG_ADMIN') as GitHubOrgRole;
        const allowed: GitHubOrgRole[] = [
          'ORG_ADMIN',
          'SECURITY_LEAD',
          'MEMBER',
        ];
        if (allowed.includes(role)) {
          appEngine.githubAuth.activeDemoUser = {
            ...user,
            activeOrgRole: role,
            organizations: user.organizations.map((o) =>
              o.orgLogin === user.activeOrgLogin ? { ...o, role } : o
            ),
          };
        }
        sendJson(res, 200, { user: appEngine.githubAuth.activeDemoUser });
        return;
      }

      // Authenticate request and verify GitHub Organization boundary for all protected API endpoints
      const { user: currentUser, githubAccessToken } =
        await resolveRequestUserAndToken(req, res, appEngine);

      const requestedOrgHeader = req.headers['x-github-org'];
      const activeOrgLogin =
        typeof requestedOrgHeader === 'string' && requestedOrgHeader.trim()
          ? requestedOrgHeader.trim()
          : parsedUrl.searchParams.get('orgLogin') ??
            currentUser.activeOrgLogin;

      // Enforce that the authenticated GitHub user is a member of the target GitHub Organization boundary
      appEngine.githubAuth.assertOrgMembership(currentUser, activeOrgLogin);

      if (method === 'GET' && pathname === '/api/dashboard/overview') {
        const productId = parsedUrl.searchParams.get('productId') ?? undefined;
        const overview = await appEngine.getDashboardOverview(
          productId,
          activeOrgLogin,
          currentUser,
          githubAccessToken
        );
        sendJson(res, 200, overview);
        return;
      }

      // Shared GitHub Organization Configuration Side — GET
      if (method === 'GET' && pathname === '/api/org-config') {
        const orgConfig = appEngine.getOrganizationConfig(activeOrgLogin);
        const discovered =
          await appEngine.discoverOrganizationRepositoriesWithUserToken({
            orgLogin: activeOrgLogin,
            userLogin: currentUser.login,
            githubAccessToken,
          });
        sendJson(res, 200, {
          organizationConfig: orgConfig,
          discoveredRepositories: discovered.repositories,
        });
        return;
      }

      // Shared GitHub Organization Configuration Side — PATCH
      if (method === 'PATCH' && pathname === '/api/org-config') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const updated = await appEngine.updateOrganizationConfig(
          activeOrgLogin,
          currentUser.login,
          body as never
        );
        sendJson(res, 200, { organizationConfig: updated });
        return;
      }

      // Discover & Sync GitHub Organization Repositories Using the Logged-In User's GitHub Access Token
      if (method === 'POST' && pathname === '/api/org-config/discover-repos') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const discovered =
          await appEngine.discoverOrganizationRepositoriesWithUserToken({
            orgLogin: activeOrgLogin,
            userLogin: currentUser.login,
            githubAccessToken,
            forceRefresh: true,
          });
        sendJson(res, 200, discovered);
        return;
      }

      // Complete First-Use Admin Onboarding Wizard for the active GitHub Organization
      if (
        method === 'POST' &&
        pathname === '/api/org-config/complete-onboarding'
      ) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const updatedConfig = await appEngine.completeOrganizationOnboarding(
          activeOrgLogin,
          currentUser.login
        );
        sendJson(res, 200, { organizationConfig: updatedConfig });
        return;
      }

      // Create a Customer & Environment Deployment in the active GitHub Organization
      if (method === 'POST' && pathname === '/api/customer-deployments') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const created = await appEngine.createCustomerAndDeployment(
          activeOrgLogin,
          {
            customerName: String(body.customerName ?? ''),
            tier: body.tier as never,
            contactEmails: Array.isArray(body.contactEmails)
              ? (body.contactEmails as string[])
              : [],
            productId: String(body.productId ?? ''),
            environment: (body.environment as never) ?? 'PRODUCTION',
            trackingMode: (body.trackingMode as never) ?? 'LATEST',
            pinnedReleaseTag:
              typeof body.pinnedReleaseTag === 'string'
                ? body.pinnedReleaseTag
                : null,
            useProductDefaultMitigations:
              body.useProductDefaultMitigations !== false,
            mitigationOverrides: body.mitigationOverrides as never,
          }
        );
        sendJson(res, 201, created);
        return;
      }

      // Create a new Product inside the active GitHub Organization
      if (method === 'POST' && pathname === '/api/products') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const created = await appEngine.createProduct(
          activeOrgLogin,
          body as never
        );
        sendJson(res, 201, created);
        return;
      }

      // Onboard or Assign a GitHub Repository to a Product in the active GitHub Organization
      if (method === 'POST' && pathname === '/api/repositories/assign-product') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const repo = await appEngine.onboardOrAssignRepositoryToProduct(
          activeOrgLogin,
          {
            githubId: Number(body.githubId),
            name: typeof body.name === 'string' ? body.name : undefined,
            productId: String(body.productId ?? ''),
          },
          githubAccessToken
        );
        sendJson(res, 200, repo);
        return;
      }

      // Scan SBOM for all repositories assigned to a Product
      if (
        method === 'POST' &&
        pathname.startsWith('/api/products/') &&
        pathname.endsWith('/scan-sbom')
      ) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const productId = pathname.slice(
          '/api/products/'.length,
          -('/scan-sbom'.length)
        );
        const product = appEngine.store.products.get(productId);
        if (!product || product.orgLogin !== activeOrgLogin) {
          sendJson(res, 404, {
            error: `Product not found or not in organization: ${productId}`,
          });
          return;
        }

        const productRepos = Array.from(appEngine.store.repositories.values()).filter(
          (r) => r.productId === product.id
        );
        const results = [];
        for (const pRepo of productRepos) {
          const resScan = await appEngine.sbomWorker.ingestRepositorySbom({
            repositoryId: pRepo.id,
            gitRef: 'latest',
            githubAccessToken,
          });
          results.push(resScan);
        }

        const updatedTree = appEngine.getProductDependencyTree(
          product.id,
          activeOrgLogin
        );
        sendJson(res, 200, {
          productId: product.id,
          scannedRepositoriesCount: productRepos.length,
          results,
          dependencyTree: updatedTree,
        });
        return;
      }

      // Toggle Org Copilot setting
      if (method === 'POST' && pathname === '/api/settings/org-copilot') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const enabled = Boolean(body.enabled);
        await appEngine.updateOrganizationConfig(
          activeOrgLogin,
          currentUser.login,
          { copilotEnabled: enabled }
        );
        sendJson(res, 200, {
          orgCopilotEnabled: appEngine.store.orgCopilotEnabled,
        });
        return;
      }

      // Get Product Dependency Tree (Software vs Container, direct vs transitive drill-down)
      const depTreeMatch = pathname.match(
        /^\/api\/products\/([^/]+)\/dependency-tree$/
      );
      if (method === 'GET' && depTreeMatch) {
        appEngine.githubAuth.assertOrgMembership(currentUser, activeOrgLogin);
        const depTree = appEngine.getProductDependencyTree(
          depTreeMatch[1],
          activeOrgLogin
        );
        sendJson(res, 200, depTree);
        return;
      }

      // Update Product configuration & default mitigations
      const productMatch = pathname.match(/^\/api\/products\/([^/]+)$/);
      if (method === 'PATCH' && productMatch) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const updated = await appEngine.updateProductConfig(
          productMatch[1],
          body as never
        );
        sendJson(res, 200, updated);
        return;
      }

      // Update Customer Environment Deployment (LATEST vs PINNED_TAG + Mitigation overrides)
      const depMatch = pathname.match(/^\/api\/customer-deployments\/([^/]+)$/);
      if (method === 'PATCH' && depMatch) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const updated = await appEngine.updateCustomerDeployment(
          depMatch[1],
          body as never
        );
        sendJson(res, 200, updated);
        return;
      }

      // Generate & optionally send 1-per-Customer Consolidated Security Comm
      const commMatch = pathname.match(
        /^\/api\/customers\/([^/]+)\/consolidated-comm$/
      );
      if (method === 'POST' && commMatch) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const comm = await appEngine.generateAndOptionallySendCustomerComm({
          customerId: commMatch[1],
          productIds: Array.isArray(body.productIds)
            ? (body.productIds as string[])
            : [],
          placeholders: body.placeholders as never,
          sendViaResend: Boolean(body.sendViaResend),
          customMarkdownBody:
            typeof body.customMarkdownBody === 'string'
              ? body.customMarkdownBody
              : undefined,
        });
        sendJson(res, 200, comm);
        return;
      }

      // Finding Details
      const findingDetailMatch = pathname.match(/^\/api\/findings\/([^/]+)$/);
      if (method === 'GET' && findingDetailMatch) {
        sendJson(
          res,
          200,
          appEngine.getFindingDetails(findingDetailMatch[1])
        );
        return;
      }

      // Manual Org-Billed GitHub Copilot True-Risk Evaluation (uses delegated user context in UI)
      const copilotMatch = pathname.match(
        /^\/api\/findings\/([^/]+)\/analyze-copilot$/
      );
      if (method === 'POST' && copilotMatch) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const orgMembership = currentUser.organizations.find(
          (o) => o.orgLogin.toLowerCase() === activeOrgLogin.toLowerCase()
        );
        const doc = await appEngine.copilotAnalyzer.analyzeFinding({
          findingId: copilotMatch[1],
          manualInvocation: body.manualInvocation !== false,
          githubAccessToken,
          isPersonalAccount: orgMembership?.isPersonalAccount ?? false,
          customOverride: body.customOverride as never,
        });
        console.log('Copilot analysis document:', doc);
        await appEngine.riskEvaluator.reEvaluateAll();
        sendJson(res, 200, {
          analysis: doc,
          finding: appEngine.store.findings.get(copilotMatch[1]),
          delegatedGitHubUser: currentUser.login,
        });
        return;
      }

      // Trigger Deterministic Patcher (PR or Issue using user's GitHub access when invoked from UI)
      const remediateMatch = pathname.match(
        /^\/api\/findings\/([^/]+)\/remediate$/
      );
      if (method === 'POST' && remediateMatch) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const resPatch =
          await appEngine.patcher.remediateFindingIfThresholdMet(
            remediateMatch[1]
          );
        sendJson(res, 200, {
          ...resPatch,
          delegatedGitHubUser: currentUser.login,
        });
        return;
      }

      // Add Governance Comment
      const commentMatch = pathname.match(
        /^\/api\/findings\/([^/]+)\/comments$/
      );
      if (method === 'POST' && commentMatch) {
        const body = await readJsonBody(req);
        const id = `comment-${Date.now()}`;
        const record = {
          id,
          findingId: commentMatch[1],
          author:
            typeof body.author === 'string' && body.author
              ? body.author
              : `@${currentUser.login} (${currentUser.activeOrgRole})`,
          body: String(body.body ?? ''),
          createdAt: new Date(),
        };
        appEngine.store.comments.set(id, record);
        sendJson(res, 201, record);
        return;
      }

      // Add Governance Waiver
      const waiverMatch = pathname.match(/^\/api\/findings\/([^/]+)\/waivers$/);
      if (method === 'POST' && waiverMatch) {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const id = `waiver-${Date.now()}`;
        const days = Number(body.durationDays ?? 30);
        const record = {
          id,
          findingId: waiverMatch[1],
          approvedBy:
            typeof body.approvedBy === 'string' && body.approvedBy
              ? body.approvedBy
              : `@${currentUser.login}`,
          reason: String(
            body.reason ?? 'Compensating controls verified in production.'
          ),
          expiresAt: new Date(Date.now() + days * 24 * 60 * 60 * 1000),
          active: true,
          createdAt: new Date(),
        };
        appEngine.store.waivers.set(id, record);
        const finding = appEngine.store.findings.get(waiverMatch[1]);
        if (finding) finding.status = 'WAIVED';
        await appEngine.riskEvaluator.reEvaluateAll({
          triggerAutoRemediation: false,
        });
        sendJson(res, 201, record);
        return;
      }

      // Async SBOM Scan Worker Trigger
      if (method === 'POST' && pathname === '/api/workers/sbom-scan') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const repositoryId = String(body.repositoryId ?? 'repo-pay-api');
        const gitRef =
          typeof body.gitRef === 'string' ? body.gitRef : 'latest';
        const result = await appEngine.sbomWorker.ingestRepositorySbom({
          repositoryId,
          gitRef,
          githubAccessToken,
        });
        sendJson(res, 200, {
          ...result,
          delegatedGitHubUser: currentUser.login,
        });
        return;
      }

      // Global Deduplicated Threat Feeds Worker Trigger
      if (method === 'POST' && pathname === '/api/workers/sync-feeds') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const result =
          await appEngine.threatFeedsWorker.syncGlobalFeedsAndReEvaluate(
            body as never
          );
        sendJson(res, 200, result);
        return;
      }

      // Global Threat Feed Status, Settings & Sync History
      if (method === 'GET' && pathname === '/api/global-feeds') {
        sendJson(res, 200, appEngine.getGlobalFeedStatus());
        return;
      }

      if (method === 'PATCH' && pathname === '/api/global-feeds/settings') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const body = await readJsonBody(req);
        const updated = appEngine.updateGlobalFeedSettings(body as never);
        sendJson(res, 200, updated);
        return;
      }

      // Explore & Search Global Vulnerability Catalog
      if (method === 'GET' && pathname === '/api/vulnerabilities/search') {
        const q = parsedUrl.searchParams.get('q') ?? undefined;
        const inCisaKev = parsedUrl.searchParams.get('inCisaKev') === 'true';
        const minCvssParam = parsedUrl.searchParams.get('minCvss');
        const minEpssParam = parsedUrl.searchParams.get('minEpss');
        const ecosystem = parsedUrl.searchParams.get('ecosystem') ?? undefined;
        const page = Number(parsedUrl.searchParams.get('page') ?? '1');
        const pageSize = Number(parsedUrl.searchParams.get('pageSize') ?? '20');

        const result = appEngine.searchGlobalVulnerabilities(activeOrgLogin, {
          q,
          inCisaKev,
          minCvss: minCvssParam ? Number(minCvssParam) : undefined,
          minEpss: minEpssParam ? Number(minEpssParam) : undefined,
          ecosystem,
          page: Number.isFinite(page) ? page : 1,
          pageSize: Number.isFinite(pageSize) ? pageSize : 20,
        });
        sendJson(res, 200, result);
        return;
      }

      // Live OSV.dev Lookup by CVE or GHSA ID
      if (method === 'GET' && pathname === '/api/vulnerabilities/lookup') {
        const id = parsedUrl.searchParams.get('id') ?? '';
        if (!id.trim()) {
          sendJson(res, 400, { error: 'Query parameter "id" is required.' });
          return;
        }
        const item = await appEngine.lookupLiveOsvVulnerability(id);
        if (!item) {
          sendJson(res, 404, { error: `Vulnerability "${id}" not found on OSV.dev.` });
          return;
        }
        sendJson(res, 200, { item });
        return;
      }

      // Post-Fix Retention Janitor Worker Trigger
      if (method === 'POST' && pathname === '/api/workers/retention-cleanup') {
        appEngine.githubAuth.assertOrgRole(currentUser, activeOrgLogin, [
          'ORG_ADMIN',
          'SECURITY_LEAD',
        ]);
        const result = appEngine.retentionWorker.purgeExpiredPatchedFindings();
        sendJson(res, 200, result);
        return;
      }

      // GitHub Push / PR Webhook Listener with HMAC-SHA256 verification
      if (method === 'POST' && pathname === '/api/webhooks/github') {
        const rawBody = await readRawBody(req);
        const sigHeader = req.headers['x-hub-signature-256'] as
          | string
          | undefined;
        const secret = process.env.GITHUB_WEBHOOK_SECRET;
        if (
          sigHeader &&
          !verifyGitHubWebhookSignature(
            rawBody,
            sigHeader,
            secret ?? 'whsec_blastsurface_secret'
          )
        ) {
          sendJson(res, 401, {
            error: 'Invalid GitHub webhook HMAC-SHA256 signature.',
            code: 'WEBHOOK_INVALID_SIGNATURE',
          });
          return;
        }
        const body = rawBody
          ? (JSON.parse(rawBody) as Record<string, unknown>)
          : {};
        const repoId = String(body.repositoryId ?? 'repo-pay-api');
        const gitRef =
          typeof body.gitRef === 'string' ? body.gitRef : 'latest';
        const sbomRes = await appEngine.sbomWorker.ingestRepositorySbom({
          repositoryId: repoId,
          gitRef,
        });
        sendJson(res, 200, { webhookProcessed: true, sbomResult: sbomRes });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      if (
        err instanceof CopilotApiError ||
        err instanceof CopilotOrgNotEnabledError ||
        err instanceof CopilotCooldownActiveError ||
        err instanceof GitHubAuthenticationError ||
        err instanceof OrgBoundaryForbiddenError ||
        err instanceof GitHubOrgRoleForbiddenError
      ) {
        if (err instanceof GitHubAuthenticationError) {
          res.setHeader(
            'Set-Cookie',
            'bs_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax'
          );
          sendJson(res, err.statusCode, {
            error: err.message,
            code: err.code,
            authRequired: true,
            loginUrl: '/api/auth/github/login',
          });
          return;
        }
        sendJson(res, err.statusCode, {
          error: err.message,
          code: err.code,
        });
        return;
      }
      sendJson(res, 500, {
        error: err instanceof Error ? err.message : 'Internal server error',
      });
    }
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 4000);
  const host = process.env.HOST ?? '0.0.0.0';
  const server = http.createServer(createHttpHandler(engine));
  server.listen(port, host, () => {
    console.log(
      `[BlastSurface Backend] Listening on http://${host}:${port}`
    );
  });
}
