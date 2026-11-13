import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { BlastSurfaceEngine } from './app.ts';
import { BlastSurfaceStore } from './db/store.ts';
import { createHttpHandler } from './server.ts';

describe('BlastSurface HTTP REST API, GitHub Login, Org Boundary & Shared Org Configuration Tests', () => {
  it('serves dashboard overview, shared GitHub Org configuration, user-delegated repo discovery, customer tag pinning, and 1-per-customer consolidated comms', async () => {
    const store = new BlastSurfaceStore();
    const testEngine = new BlastSurfaceEngine(store);
    testEngine.githubAuth.config.enforceStrictAuth = false;
    await testEngine.initialize();

    const server = http.createServer(createHttpHandler(testEngine));
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve)
    );
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. GET /api/dashboard/overview + check security headers
      const overviewRes = await fetch(`${baseUrl}/api/dashboard/overview`);
      assert.equal(overviewRes.status, 200);
      assert.equal(overviewRes.headers.get('x-frame-options'), 'DENY');
      assert.equal(
        overviewRes.headers.get('x-content-type-options'),
        'nosniff'
      );

      const overviewData = (await overviewRes.json()) as {
        currentUser: {
          login: string;
          activeOrgLogin: string;
          authenticatedVia: string;
        };
        organizationConfig: { orgLogin: string; copilotCooldownDays?: number };
        discoveredRepositories: Array<{
          githubId: number;
          name: string;
          onboardedRepositoryId: string | null;
        }>;
        productRollups: Array<{ productId: string; maxRiskScore: number }>;
        customers: Array<{ customerId: string; maxRiskScore: number }>;
        blastRadius: unknown[];
        velocity: unknown[];
      };
      assert.equal(
        overviewData.currentUser.authenticatedVia,
        'GITHUB_APP_USER_TO_SERVER'
      );
      assert.equal(overviewData.currentUser.activeOrgLogin, 'acme-sec-org');
      assert.equal(overviewData.organizationConfig.orgLogin, 'acme-sec-org');
      assert.ok(overviewData.discoveredRepositories.length >= 7);
      assert.equal(overviewData.productRollups.length, 3);
      assert.equal(overviewData.customers.length, 3);
      assert.equal(overviewData.velocity.length, 12);

      // 2. PATCH /api/org-config (shared across all members of the GitHub Organization)
      const patchOrgRes = await fetch(`${baseUrl}/api/org-config`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          defaultCopilotCooldownDays: 45,
          defaultRetentionMonthsAfterFix: 9,
          defaultAdminEmails: ['secops@acme-sec.io', 'platform-leads@acme-sec.io'],
        }),
      });
      assert.equal(patchOrgRes.status, 200);
      const patchedOrg = (await patchOrgRes.json()) as {
        organizationConfig: {
          defaultCopilotCooldownDays: number;
          defaultRetentionMonthsAfterFix: number;
          defaultAdminEmails: string[];
        };
      };
      assert.equal(
        patchedOrg.organizationConfig.defaultCopilotCooldownDays,
        45
      );
      assert.equal(
        patchedOrg.organizationConfig.defaultRetentionMonthsAfterFix,
        9
      );

      // 3. POST /api/org-config/discover-repos (uses logged-in user's delegated GitHub access token)
      const discoverRes = await fetch(
        `${baseUrl}/api/org-config/discover-repos`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
        }
      );
      assert.equal(discoverRes.status, 200);
      const discoverData = (await discoverRes.json()) as {
        delegatedTokenUsed: boolean;
        authenticatedAsUser: string;
        repositories: Array<{ githubId: number; name: string }>;
      };
      assert.equal(discoverData.delegatedTokenUsed, true);
      assert.equal(discoverData.authenticatedAsUser, 'alex-chen-secops');
      assert.ok(
        discoverData.repositories.some(
          (r) => r.name === 'fraud-scoring-engine'
        )
      );

      // 4. POST /api/repositories/assign-product (onboard discovered repo to a Product)
      const assignRes = await fetch(
        `${baseUrl}/api/repositories/assign-product`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            githubId: 100401,
            name: 'fraud-scoring-engine',
            productId: 'prod-payments',
          }),
        }
      );
      assert.equal(assignRes.status, 200);
      const assignedRepo = (await assignRes.json()) as {
        name: string;
        productId: string;
      };
      assert.equal(assignedRepo.name, 'fraud-scoring-engine');
      assert.equal(assignedRepo.productId, 'prod-payments');

      // 5. PATCH /api/customer-deployments/:id (pin customer deployment to tag v2.4.0)
      const patchDepRes = await fetch(
        `${baseUrl}/api/customer-deployments/dep-nova-pay-prod`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            trackingMode: 'PINNED_TAG',
            pinnedReleaseTag: 'v2.4.0',
          }),
        }
      );
      assert.equal(patchDepRes.status, 200);
      const patchedDep = (await patchDepRes.json()) as {
        trackingMode: string;
        pinnedReleaseTag: string;
      };
      assert.equal(patchedDep.trackingMode, 'PINNED_TAG');
      assert.equal(patchedDep.pinnedReleaseTag, 'v2.4.0');

      // 6. POST /api/customers/:id/consolidated-comm
      const commRes = await fetch(
        `${baseUrl}/api/customers/cust-nhs-health/consolidated-comm`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            productIds: ['prod-identity', 'prod-analytics'],
            sendViaResend: true,
          }),
        }
      );
      assert.equal(commRes.status, 200);
      const commData = (await commRes.json()) as {
        customerId: string;
        selectedProductIds: string[];
        resendEmailId: string;
        markdownBody: string;
      };
      assert.equal(commData.customerId, 'cust-nhs-health');
      assert.equal(commData.selectedProductIds.length, 2);
      assert.ok(commData.resendEmailId);
      assert.ok(commData.markdownBody.includes('ZeroTrust Identity Fabric'));

      // 6b. Product Dependency Tree endpoint (Software vs Container breakdown, direct-first hierarchy)
      const depTreeRes = await fetch(
        `${baseUrl}/api/products/prod-payments/dependency-tree`,
        {
          headers: { 'X-GitHub-Org': 'acme-sec-org' },
        }
      );
      assert.equal(depTreeRes.status, 200);
      const depTreeData = (await depTreeRes.json()) as {
        productId: string;
        stats: {
          totalDirectSoftware: number;
          totalTransitiveSoftware: number;
          totalDirectContainers: number;
          totalTransitiveContainers: number;
        };
        softwareTree: Array<{
          name: string;
          isDirect: boolean;
          category: string;
          children: Array<{ name: string; isDirect: boolean }>;
        }>;
        containerTree: Array<{
          name: string;
          isDirect: boolean;
          category: string;
          children: Array<{ name: string; findings: Array<{ vulnerabilityId: string }> }>;
        }>;
      };
      assert.equal(depTreeData.productId, 'prod-payments');
      assert.ok(depTreeData.stats.totalDirectSoftware >= 3);
      assert.ok(depTreeData.stats.totalDirectContainers >= 1);
      assert.ok(depTreeData.softwareTree.length >= 3);
      assert.ok(depTreeData.containerTree.length >= 1);
      const expressNode = depTreeData.softwareTree.find((n) => n.name === 'express');
      assert.ok(expressNode);
      assert.equal(expressNode.isDirect, true);
      assert.ok(expressNode.children.length >= 3);

      const containerNode = depTreeData.containerTree.find((n) => n.name.includes('node:20.11'));
      assert.ok(containerNode);
      assert.equal(containerNode.isDirect, true);
      assert.ok(containerNode.children.length >= 3);

      // 7. First-Use Admin Onboarding: create Product, create Customer Deployment, and complete onboarding for fintech-labs-org
      const createProdRes = await fetch(`${baseUrl}/api/products`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-GitHub-Org': 'fintech-labs-org',
        },
        body: JSON.stringify({
          name: 'FinTech OpenBanking Core',
          description: 'OpenBanking OAuth & ISO20022 settlement gateway',
        }),
      });
      assert.equal(createProdRes.status, 201);
      const createdProd = (await createProdRes.json()) as { id: string };

      const createCustDepRes = await fetch(
        `${baseUrl}/api/customer-deployments`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-GitHub-Org': 'fintech-labs-org',
          },
          body: JSON.stringify({
            customerName: 'Sterling Wealth Partners',
            tier: 'ENTERPRISE',
            contactEmails: ['security@sterlingwealth.example.com'],
            productId: createdProd.id,
            environment: 'STAGING',
            trackingMode: 'PINNED_TAG',
            pinnedReleaseTag: 'v5.1.0',
          }),
        }
      );
      assert.equal(createCustDepRes.status, 201);
      const createdCustDep = (await createCustDepRes.json()) as {
        deployment: {
          environment: string;
          effectiveMitigationScore: number;
          pinnedReleaseTag: string;
        };
      };
      assert.equal(createdCustDep.deployment.environment, 'STAGING');
      assert.equal(createdCustDep.deployment.effectiveMitigationScore, 0);
      assert.equal(createdCustDep.deployment.pinnedReleaseTag, 'v5.1.0');

      const completeOnboardRes = await fetch(
        `${baseUrl}/api/org-config/complete-onboarding`,
        {
          method: 'POST',
          headers: { 'X-GitHub-Org': 'fintech-labs-org' },
        }
      );
      assert.equal(completeOnboardRes.status, 200);
      const completedOnboardData = (await completeOnboardRes.json()) as {
        organizationConfig: { onboardingCompleted: boolean };
      };
      assert.equal(
        completedOnboardData.organizationConfig.onboardingCompleted,
        true
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('completes GitHub App OAuth PKCE flow, enforces GitHub Organization boundary isolation (403), enforces MEMBER role restrictions (403), and verifies GitHub Webhook HMAC-SHA256', async () => {
    const store = new BlastSurfaceStore();
    const testEngine = new BlastSurfaceEngine(store);
    testEngine.githubAuth.config.enforceStrictAuth = false;
    await testEngine.initialize();

    const server = http.createServer(createHttpHandler(testEngine));
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve)
    );
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. Start GitHub OAuth login challenge
      const loginRes = await fetch(`${baseUrl}/api/auth/github/login`);
      assert.equal(loginRes.status, 200);
      const loginData = (await loginRes.json()) as {
        state: string;
        authorizationUrl: string;
      };
      assert.ok(
        loginData.authorizationUrl.includes('github.com/login/oauth/authorize')
      );

      // 2. Complete GitHub callback with a read-only MEMBER role in acme-sec-org
      const grantToken = testEngine.githubAuth.createSignedGitHubGrantToken({
        githubUserId: 556677,
        login: 'readonly-dev',
        displayName: 'Read Only Dev',
        email: 'readonly@acme-sec.io',
        avatarUrl: 'https://avatars.githubusercontent.com/u/556677?v=4',
        accessToken: 'ghu_readonly_user_token_556677',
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
      const callbackRes = await fetch(`${baseUrl}/api/auth/github/callback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ state: loginData.state, grantToken }),
      });
      assert.equal(callbackRes.status, 200);
      const callbackData = (await callbackRes.json()) as {
        sessionToken: string;
      };

      // 3. Verify GitHub Organization boundary blocks access to an org the user does not belong to
      const crossOrgForbiddenRes = await fetch(
        `${baseUrl}/api/org-config`,
        {
          headers: {
            Authorization: `Bearer ${callbackData.sessionToken}`,
            'X-GitHub-Org': 'untrusted-external-org',
          },
        }
      );
      assert.equal(crossOrgForbiddenRes.status, 403);

      // 4. Verify MEMBER role CAN view GET /api/org-config (200), but receives 403 Forbidden when attempting to configure or scan
      const memberViewRes = await fetch(`${baseUrl}/api/org-config`, {
        headers: {
          Authorization: `Bearer ${callbackData.sessionToken}`,
        },
      });
      assert.equal(memberViewRes.status, 200);

      const forbiddenScanRes = await fetch(
        `${baseUrl}/api/org-config/discover-repos`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${callbackData.sessionToken}`,
          },
        }
      );
      assert.equal(forbiddenScanRes.status, 403);

      const forbiddenRes = await fetch(
        `${baseUrl}/api/findings/finding-1/waivers`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${callbackData.sessionToken}`,
          },
          body: JSON.stringify({ reason: 'Unauthorized attempt' }),
        }
      );
      assert.equal(forbiddenRes.status, 403);

      // 5. Verify GitHub Webhook rejects invalid HMAC-SHA256 signature with 401
      const badWebhookRes = await fetch(`${baseUrl}/api/webhooks/github`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Hub-Signature-256': 'sha256=invalid_hmac_signature',
        },
        body: JSON.stringify({ repositoryId: 'repo-pay-api' }),
      });
      assert.equal(badWebhookRes.status, 401);

      // 6. Verify GitHub Webhook accepts valid HMAC-SHA256 signature
      const payload = JSON.stringify({ repositoryId: 'repo-pay-api' });
      const webhookSecret =
        process.env.GITHUB_WEBHOOK_SECRET || 'whsec_blastsurface_secret';
      const validSig = `sha256=${crypto
        .createHmac('sha256', webhookSecret)
        .update(payload, 'utf8')
        .digest('hex')}`;
      const goodWebhookRes = await fetch(`${baseUrl}/api/webhooks/github`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Hub-Signature-256': validSig,
        },
        body: payload,
      });
      assert.equal(goodWebhookRes.status, 200);

      // 7. Test direct browser redirect on GET /api/auth/github/login
      const directLoginRes = await fetch(`${baseUrl}/api/auth/github/login`, {
        headers: { Accept: 'text/html' },
        redirect: 'manual',
      });
      assert.equal(directLoginRes.status, 302);
      assert.ok(
        directLoginRes.headers.get('location')?.includes('github.com/login/oauth/authorize')
      );

      // 8. Test GET /api/auth/status and POST /api/auth/demo-login
      const statusRes = await fetch(`${baseUrl}/api/auth/status`);
      assert.equal(statusRes.status, 200);
      const statusData = (await statusRes.json()) as { isDemoUser: boolean };
      assert.equal(typeof statusData.isDemoUser, 'boolean');

      const demoLoginRes = await fetch(`${baseUrl}/api/auth/demo-login`, {
        method: 'POST',
      });
      assert.equal(demoLoginRes.status, 200);
      const demoData = (await demoLoginRes.json()) as { isDemoUser: boolean; user: { login: string } };
      assert.equal(demoData.isDemoUser, true);
      assert.equal(demoData.user.login, 'alex-chen-secops');

      // 9. Test expired session token handling on protected endpoints
      const nowSec = Math.floor(Date.now() / 1000);
      const expiredSessionToken = testEngine.githubAuth.signSessionToken(
        { ...testEngine.githubAuth.activeDemoUser, isDemoUser: false },
        'ghu_expired_token',
        { tokenExpiresAt: nowSec - 120 }
      );

      const expiredReqRes = await fetch(`${baseUrl}/api/dashboard/overview`, {
        headers: {
          Cookie: `bs_session=${expiredSessionToken}`,
        },
      });
      assert.equal(expiredReqRes.status, 401);
      const expiredBody = (await expiredReqRes.json()) as {
        error: string;
        code: string;
        authRequired: boolean;
        loginUrl: string;
      };
      assert.equal(expiredBody.authRequired, true);
      assert.equal(expiredBody.loginUrl, '/api/auth/github/login');
      assert.equal(expiredBody.code, 'SESSION_EXPIRED');

      // Verify Set-Cookie clears the session cookie
      const setCookie = expiredReqRes.headers.get('set-cookie');
      assert.ok(setCookie);
      assert.ok(setCookie.includes('bs_session='));
      assert.ok(setCookie.includes('Expires=Thu, 01 Jan 1970'));

      // 10. Test POST /api/auth/refresh without refresh token returns 401 GITHUB_NO_REFRESH_TOKEN
      const refreshFailRes = await fetch(`${baseUrl}/api/auth/refresh`, {
        method: 'POST',
        headers: {
          Cookie: `bs_session=${expiredSessionToken}`,
        },
      });
      assert.equal(refreshFailRes.status, 401);
      const refreshFailBody = (await refreshFailRes.json()) as {
        authRequired: boolean;
        loginUrl: string;
      };
      assert.equal(refreshFailBody.authRequired, true);
      assert.equal(refreshFailBody.loginUrl, '/api/auth/github/login');

      // 11. Test GET /api/global-feeds, PATCH /api/global-feeds/settings, and GET /api/vulnerabilities/search
      const feedsRes = await fetch(`${baseUrl}/api/global-feeds`);
      assert.equal(feedsRes.status, 200);
      const feedsData = (await feedsRes.json()) as {
        settings: {
          osvEnabled: boolean;
          epssEnabled: boolean;
          cisaKevEnabled: boolean;
          syncIntervalHours: number;
        };
        metrics: { uniqueGlobalCvesCount: number; cisaKevCount: number };
      };
      assert.equal(feedsData.settings.osvEnabled, true);
      assert.ok(feedsData.metrics.uniqueGlobalCvesCount > 0);

      const patchFeedsRes = await fetch(`${baseUrl}/api/global-feeds/settings`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          cisaKevEnabled: false,
          syncIntervalHours: 12,
        }),
      });
      assert.equal(patchFeedsRes.status, 200);
      const patchedFeedsData = (await patchFeedsRes.json()) as {
        settings: { cisaKevEnabled: boolean; syncIntervalHours: number };
      };
      assert.equal(patchedFeedsData.settings.cisaKevEnabled, false);
      assert.equal(patchedFeedsData.settings.syncIntervalHours, 12);

      const searchVulnRes = await fetch(
        `${baseUrl}/api/vulnerabilities/search?inCisaKev=true&minCvss=7`
      );
      assert.equal(searchVulnRes.status, 200);
      const searchVulnData = (await searchVulnRes.json()) as {
        total: number;
        items: Array<{
          id: string;
          inCisaKev: boolean;
          cvssBaseScore: number;
          affectedPackages: unknown[];
        }>;
      };
      assert.ok(searchVulnData.total > 0);
      assert.ok(
        searchVulnData.items.every(
          (v) => v.inCisaKev === true && v.cvssBaseScore >= 7
        )
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
