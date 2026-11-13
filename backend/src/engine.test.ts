import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  BlastSurfaceEngine,
  CopilotApiError,
  CopilotCooldownActiveError,
  CopilotOrgNotEnabledError,
} from './app.ts';
import { BlastSurfaceStore } from './db/store.ts';
import type { GitHubOctokitClientLike } from './patcher/remediation-orchestrator.ts';

describe('BlastSurface Backend — Ingestion, Enrichment, Patcher, Copilot & Customer Comms', () => {
  it('rolls up repositories into top-level Products and computes Customer Maximum Risk Scores (with 0.0 non-prod mitigation)', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    const overview = await engine.getDashboardOverview();
    assert.ok(overview.productRollups.length >= 3);

    // Check Customer deployments: STAGING environment must have 0.0 effectiveMitigationScore
    const meridian = overview.customers.find(
      (c) => c.customerId === 'cust-hsbc-fin'
    )!;
    assert.ok(meridian);
    const stagingDep = meridian.deployments.find(
      (d) => d.environment === 'STAGING'
    )!;
    assert.equal(stagingDep.effectiveMitigationScore, 0.0);

    // Customer maxRiskScore equals the maximum across its deployed environments
    const maxAcrossEnvs = Math.max(
      ...meridian.deployments.map((d) => d.maxRiskScore)
    );
    assert.equal(meridian.maxRiskScore, maxAcrossEnvs);

    // Pinned release tag v2.4.0 exposes CVE-2022-23529 on Meridian's PRODUCTION payments deployment
    const pinnedProdDep = meridian.deployments.find(
      (d) => d.deploymentId === 'dep-meridian-pay-prod'
    )!;
    assert.ok(pinnedProdDep);
    assert.equal(pinnedProdDep.trackingMode, 'PINNED_TAG');
    assert.equal(pinnedProdDep.pinnedReleaseTag, 'v2.4.0');
  });

  it('uses async-only GitHub SBOM endpoints (generate-report + fetch-report) and deduplicates packages globally', async () => {
    const store = new BlastSurfaceStore();
    const calledRoutes: string[] = [];
    const mockOctokit: GitHubOctokitClientLike = {
      async request(route, params) {
        calledRoutes.push(route);
        if (route.includes('generate-report')) {
          return { status: 201, data: { report_id: 'async-sbom-777' } };
        }
        if (route.includes('fetch-report')) {
          return {
            status: 200,
            data: {
              status: 'COMPLETE',
              sbom: {
                spdxVersion: 'SPDX-2.3',
                dataLicense: 'CC0-1.0',
                SPDXID: 'SPDXRef-DOCUMENT',
                name: 'test-sbom',
                creationInfo: {
                  created: new Date().toISOString(),
                  creators: ['GitHub'],
                },
                packages: [
                  {
                    SPDXID: 'SPDXRef-1',
                    name: 'express',
                    versionInfo: '4.18.2', // Already exists in global catalog!
                  },
                  {
                    SPDXID: 'SPDXRef-2',
                    name: 'minimist',
                    versionInfo: '1.2.5', // New global package
                  },
                ],
              },
            },
          };
        }
        return { status: 200, data: { sha: 'abc1234', number: 555, html_url: 'https://github.com/acme/repo/pull/555' } };
      },
    };

    const engine = new BlastSurfaceEngine(store, mockOctokit);
    await engine.initialize();

    const pkgCountBefore = store.packages.size;
    const sbomRes = await engine.sbomWorker.ingestRepositorySbom({
      repositoryId: 'repo-pay-api',
      gitRef: 'latest',
    });

    assert.equal(sbomRes.reportId, 'async-sbom-777');
    assert.equal(sbomRes.newGlobalPackagesAdded, 1); // Only minimist@1.2.5 added; express@4.18.2 deduplicated
    assert.equal(store.packages.size, pkgCountBefore + 1);
    assert.ok(
      calledRoutes.some((r) =>
        r.includes('/dependency-graph/sbom/generate-report')
      )
    );
    assert.ok(
      calledRoutes.some((r) =>
        r.includes('/dependency-graph/sbom/fetch-report')
      )
    );
  });

  it('continuously re-evaluates lower-scored findings when EPSS or KEV updates and triggers PR-only when auto-fix exists vs Issue when no auto-fix exists', async () => {
    const store = new BlastSurfaceStore();
    const octokitCalls: Array<{ route: string; params?: Record<string, unknown> }> = [];
    const mockOctokit: GitHubOctokitClientLike = {
      async request(route, params) {
        octokitCalls.push({ route, params });
        if (route === 'GET /repos/{owner}/{repo}/git/ref/heads/{ref}') {
          return { status: 200, data: { object: { sha: 'base-sha-111' } } };
        }
        if (route === 'POST /repos/{owner}/{repo}/pulls') {
          return {
            status: 201,
            data: {
              number: 701,
              html_url: 'https://github.com/acme-sec-org/payments-gateway-api/pull/701',
            },
          };
        }
        if (route === 'POST /repos/{owner}/{repo}/issues') {
          return {
            status: 201,
            data: {
              number: 901,
              html_url: 'https://github.com/acme-sec-org/saml-xml-parser-service/issues/901',
            },
          };
        }
        return { status: 200, data: { sha: 'commit-sha-222' } };
      },
    };

    const engine = new BlastSurfaceEngine(store, mockOctokit);
    await engine.initialize();

    // Find open lower-scored finding for CVE-2024-29041 (Express 4.18.2, initial score < 7.0)
    const expressFinding = Array.from(store.findings.values()).find(
      (f) =>
        f.vulnerabilityId === 'CVE-2024-29041' &&
        f.repositoryId === 'repo-pay-api' &&
        f.status === 'OPEN'
    )!;
    assert.ok(expressFinding);
    assert.ok(expressFinding.riskScore < 7.0);

    // Simulate global CISA KEV + EPSS feed update that escalates CVE-2024-29041
    const syncRes = await engine.threatFeedsWorker.syncGlobalFeedsAndReEvaluate({
      epssDeltas: [
        {
          cveId: 'CVE-2024-29041',
          epssProbability: 0.96,
          epssPercentile: 0.995,
        },
      ],
      cisaKevEntries: [
        {
          cveID: 'CVE-2024-29041',
          dateAdded: '2026-11-10',
        },
        {
          cveID: 'CVE-2024-51999',
          dateAdded: '2026-11-10',
        },
      ],
    });

    assert.ok(
      syncRes.reEvaluation.newlyEscalatedFindingIds.includes(expressFinding.id)
    );
    // Because express has fixedVersion = 4.19.2, it must open a PR (and NOT an Issue)
    assert.equal(expressFinding.status, 'PR_OPENED');
    assert.equal(
      expressFinding.remediationBranch,
      'security/patch-express-4.19.2'
    );
    assert.equal(expressFinding.remediationIssueUrl, null);
    assert.ok(
      octokitCalls.some((c) => c.route === 'POST /repos/{owner}/{repo}/pulls')
    );

    // Verify finding with NO auto-fix (CVE-2024-51999 in @legacy/soap-bridge) opened an Issue and assigned Copilot
    const noFixFinding = Array.from(store.findings.values()).find(
      (f) => f.vulnerabilityId === 'CVE-2024-51999'
    )!;
    assert.equal(noFixFinding.status, 'ISSUE_OPENED');
    assert.equal(noFixFinding.remediationPrUrl, null);
    assert.ok(noFixFinding.remediationIssueUrl);
    assert.equal(noFixFinding.copilotAssignedToIssue, true);
  });

  it('enforces GitHub Org Copilot entitlement check and cooldown guardrail for AI True-Risk analysis', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    const targetFinding = Array.from(store.findings.values())[0]!;

    // 1. When org Copilot is disabled, throws CopilotOrgNotEnabledError
    store.orgCopilotEnabled = false;
    await assert.rejects(
      () =>
        engine.copilotAnalyzer.analyzeFinding({
          findingId: targetFinding.id,
          manualInvocation: true,
        }),
      (err: unknown) => err instanceof CopilotOrgNotEnabledError
    );

    // 2. Re-enable org Copilot -> manual invocation succeeds and generates structured doc
    store.orgCopilotEnabled = true;
    const analysis = await engine.copilotAnalyzer.analyzeFinding({
      findingId: targetFinding.id,
      manualInvocation: true,
      customOverride: {
        pathsNotUsed: true,
        pathNotExposed: true,
        aiRiskModifier: 1.4,
      },
    });
    assert.equal(analysis.pathsNotUsed, true);
    assert.equal(analysis.pathNotExposed, true);
    assert.equal(analysis.aiRiskModifier, 1.4);

    // 3. Automated invocation immediately afterwards is blocked by cooldown guardrail to save tokens
    await assert.rejects(
      () =>
        engine.copilotAnalyzer.analyzeFinding({
          findingId: targetFinding.id,
          manualInvocation: false,
        }),
      (err: unknown) => err instanceof CopilotCooldownActiveError
    );
  });

  it('generates 1 Consolidated Non-Technical Customer Comm per Customer across selected Products without leaking internal repo names', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    const comm = await engine.generateAndOptionallySendCustomerComm({
      customerId: 'cust-hsbc-fin',
      productIds: ['prod-payments', 'prod-identity'],
      placeholders: {
        patchTimelineWindow: 'Friday, Nov 13, 2026 (02:00 UTC Maintenance Window)',
        targetReleaseVersion: 'BlastPay v3.2.1 & ZeroTrust v4.0.2',
        customerNextSteps: 'Update pinned v2.4.0 deployment tag to v3.2.1 once published.',
      },
      sendViaResend: true,
    });

    assert.equal(comm.customerId, 'cust-hsbc-fin');
    assert.equal(comm.selectedProductIds.length, 2);
    assert.ok(comm.markdownBody.includes('BlastPay Core Gateway'));
    assert.ok(comm.markdownBody.includes('ZeroTrust Identity Fabric'));
    assert.ok(
      comm.markdownBody.includes(
        'Friday, Nov 13, 2026 (02:00 UTC Maintenance Window)'
      )
    );
    // Must NOT leak internal repository names
    assert.ok(!comm.markdownBody.includes('payments-gateway-api'));
    assert.ok(!comm.markdownBody.includes('settlement-ledger-worker'));
    assert.ok(!comm.markdownBody.includes('saml-xml-parser-service'));
    assert.ok(comm.sentAt);
    assert.ok(comm.resendEmailId);
  });

  it('purges resolved PATCHED vulnerability findings older than N months via the Retention Janitor Worker', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    assert.ok(store.findings.has('finding-patched-stale-8mo'));
    assert.ok(store.findings.has('finding-patched-recent'));

    const cleanupRes = engine.retentionWorker.purgeExpiredPatchedFindings();
    assert.equal(cleanupRes.purgedFindingsCount, 1);
    assert.deepEqual(cleanupRes.purgedFindingIds, [
      'finding-patched-stale-8mo',
    ]);
    assert.equal(store.findings.has('finding-patched-stale-8mo'), false);
    assert.equal(store.findings.has('finding-patched-recent'), true);
  });

  it('strictly isolates demo data to acme-sec-org and treats personal account as an organization with zero demo leaks', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    // 1. Overview for demo org (acme-sec-org) contains demo products, repos, customers
    const demoOverview = await engine.getDashboardOverview(
      undefined,
      'acme-sec-org',
      engine.githubAuth.activeDemoUser
    );
    assert.equal(demoOverview.products.length, 3);
    assert.equal(demoOverview.repositories.length, 5);
    assert.equal(demoOverview.customers.length, 3);
    assert.ok(demoOverview.productRollups.length >= 3);

    // 2. Real user logged into personal account 'octocat-dev'
    const realUser = {
      githubUserId: 583231,
      login: 'octocat-dev',
      displayName: 'The Octocat',
      email: 'octocat@github.example.com',
      avatarUrl: 'https://avatars.githubusercontent.com/u/583231?v=4',
      activeOrgLogin: 'octocat-dev',
      activeOrgRole: 'ORG_ADMIN' as const,
      organizations: [
        {
          githubOrgId: 583231,
          orgLogin: 'octocat-dev',
          displayName: 'The Octocat (Personal Account)',
          avatarUrl: 'https://avatars.githubusercontent.com/u/583231?v=4',
          role: 'ORG_ADMIN' as const,
          copilotEnabled: true,
          isPersonalAccount: true,
        },
      ],
      delegatedScopes: ['read:org', 'repo', 'security_events'],
      authenticatedVia: 'GITHUB_APP_USER_TO_SERVER' as const,
      issuedAt: Math.floor(Date.now() / 1000),
      expiresAt: Math.floor(Date.now() / 1000) + 28800,
      isDemoUser: false,
    };

    // 3. Overview for 'octocat-dev' MUST have zero demo data leakage
    const personalOverview = await engine.getDashboardOverview(
      undefined,
      'octocat-dev',
      realUser
    );
    assert.equal(personalOverview.products.length, 0);
    assert.equal(personalOverview.repositories.length, 0);
    assert.equal(personalOverview.customers.length, 0);
    assert.equal(personalOverview.productRollups.length, 0);
    assert.equal(personalOverview.cveFirstView.length, 0);
    assert.equal(personalOverview.slaBreaches.length, 0);
    assert.equal(personalOverview.organizationConfig.orgLogin, 'octocat-dev');
    assert.equal(personalOverview.organizationConfig.onboardingCompleted, false);

    // 4. Create a product in personal account and verify it remains isolated
    const personalProduct = await engine.createProduct('octocat-dev', {
      name: 'OctoShop Mobile',
      description: 'Personal e-commerce mobile application.',
    });
    assert.equal(personalProduct.orgLogin, 'octocat-dev');

    const updatedPersonalOverview = await engine.getDashboardOverview(
      undefined,
      'octocat-dev',
      realUser
    );
    assert.equal(updatedPersonalOverview.products.length, 1);
    assert.equal(updatedPersonalOverview.products[0].name, 'OctoShop Mobile');

    // Verify demo org is still untouched and has exactly its original 3 products
    const demoOverviewAfter = await engine.getDashboardOverview(
      undefined,
      'acme-sec-org',
      engine.githubAuth.activeDemoUser
    );
    assert.equal(demoOverviewAfter.products.length, 3);
  });

  it('builds Product Dependency Tree broken down between Software and Containers with direct-first hierarchy and drill-down transitive children', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    const tree = engine.getProductDependencyTree('prod-payments', 'acme-sec-org');

    assert.equal(tree.productId, 'prod-payments');
    assert.equal(tree.productName, 'BlastPay Core Gateway');

    // 1. Check stats breakdown
    assert.ok(tree.stats.totalDirectSoftware >= 3, 'Must have at least 3 direct software dependencies');
    assert.ok(tree.stats.totalTransitiveSoftware >= 3, 'Must have at least 3 transitive software dependencies');
    assert.ok(tree.stats.totalDirectContainers >= 1, 'Must have at least 1 direct container image');
    assert.ok(tree.stats.totalTransitiveContainers >= 3, 'Must have at least 3 transitive container OS packages');

    // 2. Direct Software Hierarchy
    assert.ok(tree.softwareTree.length > 0);
    for (const directSoft of tree.softwareTree) {
      assert.equal(directSoft.isDirect, true, `Top-level node ${directSoft.name} must be direct`);
      assert.equal(directSoft.category, 'SOFTWARE');
    }

    // Direct express has transitive children (body-parser, cookie, qs)
    const expressNode = tree.softwareTree.find((n) => n.name === 'express');
    assert.ok(expressNode, 'express must be in direct software tree');
    assert.ok(expressNode.children.length >= 3, 'express must have transitive children');
    const childNames = expressNode.children.map((c) => c.name);
    assert.ok(childNames.includes('body-parser'));
    assert.ok(childNames.includes('cookie'));
    assert.ok(childNames.includes('qs'));
    assert.equal(expressNode.transitiveCount, expressNode.children.length);

    // Direct protobufjs has transitive child (long)
    const protoNode = tree.softwareTree.find((n) => n.name === 'protobufjs');
    assert.ok(protoNode, 'protobufjs must be in direct software tree');
    assert.ok(protoNode.children.some((c) => c.name === 'long'));

    // 3. Container Breakdown
    assert.ok(tree.containerTree.length > 0);
    const nodeContainer = tree.containerTree.find((n) => n.name.includes('node:20.11'));
    assert.ok(nodeContainer, 'node container base image must be in direct container tree');
    assert.equal(nodeContainer.isDirect, true);
    assert.equal(nodeContainer.category, 'CONTAINER');
    assert.ok(nodeContainer.children.length >= 3, 'node container must have transitive OS packages');

    const containerChildNames = nodeContainer.children.map((c) => c.name);
    assert.ok(containerChildNames.includes('openssl'));
    assert.ok(containerChildNames.includes('musl'));
    assert.ok(containerChildNames.includes('alpine-baselayout'));

    // 4. Vulnerabilities in Container Layer
    const opensslChild = nodeContainer.children.find((c) => c.name === 'openssl');
    assert.ok(opensslChild);
    assert.ok(opensslChild.findings.length > 0);
    assert.equal(opensslChild.findings[0].vulnerabilityId, 'CVE-2024-0727');
    assert.equal(opensslChild.findings[0].fixedVersion, '3.1.4-r2');
  });

  it('accurately shreds comprehensive SPDX 2.3 SBOM with root document exclusion, direct relationships, and transitive tree nesting', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    // Create a realistic SPDX document representing a repo with root repo doc, 2 direct packages, and 3 transitive sub-packages
    const mockSpdx: import('@blast-surface/shared').SpdxSbomDocument = {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: 'com.github.James-A-Young/Rifle-Club-Manager',
      creationInfo: {
        created: new Date().toISOString(),
        creators: ['Tool: GitHub.com-Dependency-Graph'],
      },
      packages: [
        {
          // Root package describing the repo itself
          SPDXID: 'SPDXRef-github-James-A-Young-Rifle-Club-Manager-main-root',
          name: 'com.github.James-A-Young/Rifle-Club-Manager',
          versionInfo: 'main',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:github/James-A-Young/Rifle-Club-Manager@main',
            },
          ],
        },
        {
          // Direct dependency 1
          SPDXID: 'SPDXRef-npm-vitest-5.0.5',
          name: 'vitest',
          versionInfo: '5.0.5',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:npm/vitest@5.0.5',
            },
          ],
        },
        {
          // Transitive dependency of vitest
          SPDXID: 'SPDXRef-npm-chai-4.3.7',
          name: 'chai',
          versionInfo: '4.3.7',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:npm/chai@4.3.7',
            },
          ],
        },
        {
          // Direct dependency 2
          SPDXID: 'SPDXRef-npm-jridgewell-remapping-2.3.5',
          name: '@jridgewell/remapping',
          versionInfo: '2.3.5',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:npm/%40jridgewell/remapping@2.3.5',
            },
          ],
        },
        {
          // Transitive dependency of @jridgewell/remapping
          SPDXID: 'SPDXRef-npm-jridgewell-trace-mapping-0.3.31',
          name: '@jridgewell/trace-mapping',
          versionInfo: '0.3.31',
          externalRefs: [
            {
              referenceCategory: 'PACKAGE-MANAGER',
              referenceType: 'purl',
              referenceLocator: 'pkg:npm/%40jridgewell/trace-mapping@0.3.31',
            },
          ],
        },
      ],
      relationships: [
        {
          spdxElementId: 'SPDXRef-DOCUMENT',
          relatedSpdxElement: 'SPDXRef-github-James-A-Young-Rifle-Club-Manager-main-root',
          relationshipType: 'DESCRIBES',
        },
        {
          spdxElementId: 'SPDXRef-github-James-A-Young-Rifle-Club-Manager-main-root',
          relatedSpdxElement: 'SPDXRef-npm-vitest-5.0.5',
          relationshipType: 'DEPENDS_ON',
        },
        {
          spdxElementId: 'SPDXRef-github-James-A-Young-Rifle-Club-Manager-main-root',
          relatedSpdxElement: 'SPDXRef-npm-jridgewell-remapping-2.3.5',
          relationshipType: 'DEPENDS_ON',
        },
        {
          spdxElementId: 'SPDXRef-npm-vitest-5.0.5',
          relatedSpdxElement: 'SPDXRef-npm-chai-4.3.7',
          relationshipType: 'DEPENDS_ON',
        },
        {
          spdxElementId: 'SPDXRef-npm-jridgewell-remapping-2.3.5',
          relatedSpdxElement: 'SPDXRef-npm-jridgewell-trace-mapping-0.3.31',
          relationshipType: 'DEPENDS_ON',
        },
      ],
    };

    const repo = store.repositories.get('repo-pay-api')!;
    repo.owner = 'James-A-Young';
    repo.name = 'Rifle-Club-Manager';

    const result = await engine.sbomWorker.ingestRepositorySbom({
      repositoryId: 'repo-pay-api',
      gitRef: 'latest',
      providedSpdx: mockSpdx,
    });

    // 4 dependency packages shredded (root repo package excluded from dependency count)
    assert.equal(result.packagesShreddedCount, 4);
    assert.equal(repo.totalDependencies, 4);

    // Verify DependencyMap edges have proper isDirect and parentPackageId for gitRef = latest
    const depEdges = Array.from(store.dependencyMap.values()).filter(
      (d) => d.repositoryId === 'repo-pay-api' && d.gitRef === 'latest'
    );
    assert.equal(depEdges.length, 4);

    const vitestEdge = depEdges.find((d) => d.packageId.includes('vitest'));
    assert.ok(vitestEdge);
    assert.equal(vitestEdge.isDirect, true);
    assert.equal(vitestEdge.parentPackageId, null);

    const chaiEdge = depEdges.find((d) => d.packageId.includes('chai'));
    assert.ok(chaiEdge);
    assert.equal(chaiEdge.isDirect, false);
    assert.equal(chaiEdge.parentPackageId, vitestEdge.packageId);

    const remappingEdge = depEdges.find((d) => d.packageId.includes('remapping'));
    assert.ok(remappingEdge);
    assert.equal(remappingEdge.isDirect, true);

    const traceMappingEdge = depEdges.find((d) => d.packageId.includes('trace-mapping'));
    assert.ok(traceMappingEdge);
    assert.equal(traceMappingEdge.isDirect, false);
    assert.equal(traceMappingEdge.parentPackageId, remappingEdge.packageId);
  });

  it('persists products and configurations to disk and restores them seamlessly across store re-instantiations', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const os = await import('node:os');

    const tmpFile = path.resolve(
      os.tmpdir(),
      `blastsurface-test-store-${Date.now()}-${Math.random().toString(36).slice(2)}.json`
    );

    try {
      // 1. Initial Store Session: creates file and saves initial demo data + custom product
      const store1 = new BlastSurfaceStore({ persistPath: tmpFile });
      assert.ok(fs.existsSync(tmpFile), 'Persistence file should be created on initialization');

      const customProduct = {
        id: 'prod-rifle-club-mgmt',
        orgLogin: 'James-A-Young',
        name: 'Rifle Club Management Platform',
        slug: 'rifle-club-mgmt',
        description: 'Comprehensive compliance and member management for Home Office clubs.',
        adminEmails: ['james@example.com'],
        defaultMitigationConfig: {
          environment: 'PRODUCTION' as const,
          networkExposure: 'PUBLIC_INTERNET' as const,
          cloudProvider: 'AWS' as const,
          cloudNativeControls: ['IMDSV2_ENFORCED' as const],
          wafProvider: 'CLOUDFLARE_ENTERPRISE' as const,
          wafManagedRulesetActive: true,
          runtimeHardening: ['DISTROLESS_READONLY_ROOTFS' as const],
        },
        defaultMitigationScore: 0.0,
        lockfileStrategy: 'GIT_DB_PACKAGE_JSON_ONLY' as const,
        enableCopilotPatchAgent: true,
        copilotCooldownDays: 30,
        retentionMonthsAfterFix: 6,
        maxRiskScore: 4.8,
        riskDensity: 0.25,
        totalDeduplicatedPackages: 725,
        createdAt: new Date('2026-11-12T10:00:00Z'),
        updatedAt: new Date('2026-11-12T12:00:00Z'),
      };

      // Adding to products Map automatically invokes AutoPersistMap change handler
      store1.products.set(customProduct.id, customProduct);
      store1.vulnerabilities.set('GHSA-test-persist-0001', {
        id: 'GHSA-test-persist-0001',
        aliases: ['CVE-2026-99999'],
        summary: 'Test vulnerability persistence date revival',
        details: 'Ensures publishedAt and lastEnrichedAt revive as Date instances.',
        cvssBaseScore: 7.5,
        attackVector: 'NETWORK',
        epssProbability: 0.12,
        epssPercentile: 0.55,
        inCisaKev: false,
        kevDateAdded: null,
        publishedAt: new Date('2026-11-12T08:00:00Z'),
        lastEnrichedAt: new Date('2026-11-12T09:00:00Z'),
        affectedPackages: [{ ecosystem: 'npm', packageName: 'lodash', affectedRange: '<4.17.21', fixedVersion: '4.17.21' }],
      });
      store1.persistSync();

      // 2. Simulate Server Restart: new store instance pointing to same file
      const store2 = new BlastSurfaceStore({ persistPath: tmpFile });
      const restored = store2.products.get('prod-rifle-club-mgmt');

      assert.ok(restored, 'Custom product must survive store re-instantiation / server restart');
      assert.equal(restored.name, 'Rifle Club Management Platform');
      assert.equal(restored.orgLogin, 'James-A-Young');
      assert.equal(restored.totalDeduplicatedPackages, 725);
      assert.equal(restored.createdAt instanceof Date, true);
      assert.equal(restored.createdAt.toISOString(), '2026-11-12T10:00:00.000Z');
      assert.equal(restored.updatedAt instanceof Date, true);

      const restoredVuln = store2.vulnerabilities.get('GHSA-test-persist-0001');
      assert.ok(restoredVuln, 'Vulnerability must survive store re-instantiation');
      assert.equal(restoredVuln.publishedAt instanceof Date, true);
      assert.equal(restoredVuln.publishedAt.toISOString(), '2026-11-12T08:00:00.000Z');
      assert.equal(restoredVuln.lastEnrichedAt instanceof Date, true);
      assert.equal(restoredVuln.lastEnrichedAt.toISOString(), '2026-11-12T09:00:00.000Z');

      // Verify organization data also survived
      assert.ok(store2.organizations.has('acme-sec-org'));
    } finally {
      if (fs.existsSync(tmpFile)) {
        fs.unlinkSync(tmpFile);
      }
    }
  });

  it('inspects actual repository code via GitHub API, passes copilot_references to api.githubcopilot.com, and explains clearly if Copilot is unavailable', async () => {
    const store = new BlastSurfaceStore();
    const engine = new BlastSurfaceEngine(store);
    await engine.initialize();

    const targetFinding = Array.from(store.findings.values())[0]!;
    const originalFetch = globalThis.fetch;
    const calledUrls: string[] = [];
    let capturedBody = '';
    let simulateForbidden = false;

    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calledUrls.push(url);

      if (url.includes('/copilot/billing')) {
        return new Response(JSON.stringify({ seat_management_setting: 'assign_selected' }), { status: 200 });
      }
      if (url.includes('/search/code')) {
        return new Response(
          JSON.stringify({
            total_count: 1,
            items: [{ path: 'src/routes/payment.ts' }],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/contents/src%2Froutes%2Fpayment.ts') || url.includes('/contents/src/routes/payment.ts')) {
        const code = Buffer.from('import { safeParse } from "pkg";\nexport function handle() { return safeParse(); }', 'utf8').toString('base64');
        return new Response(JSON.stringify({ content: code, encoding: 'base64' }), { status: 200 });
      }
      if (url.includes('/contents/package.json')) {
        const pkgJson = Buffer.from('{"name":"demo","dependencies":{"express":"4.18.2"}}', 'utf8').toString('base64');
        return new Response(JSON.stringify({ content: pkgJson, encoding: 'base64' }), { status: 200 });
      }
      if (url.includes('/git/trees/')) {
        return new Response(
          JSON.stringify({ tree: [{ path: 'src/routes/payment.ts', type: 'blob' }, { path: 'package.json', type: 'blob' }] }),
          { status: 200 }
        );
      }
      if (url.includes('api.githubcopilot.com/chat/completions')) {
        capturedBody = String(init?.body ?? '');
        if (simulateForbidden) {
          return new Response(
            JSON.stringify({ message: 'Resource not accessible by integration' }),
            { status: 403 }
          );
        }
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    pathsNotUsed: true,
                    unusedSymbols: ['unsafeParse'],
                    pathNotExposed: true,
                    exposureAnalysis: 'Inspected src/routes/payment.ts: only safeParse() is called behind auth middleware.',
                    mitigatingFactors: ['src/routes/payment.ts only calls safeParse(), never unsafeParse()'],
                    aiRiskModifier: 1.65,
                    patchingRecommendation: 'SAFE_TO_DELAY',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response('Not Found', { status: 404 });
    }) as typeof fetch;

    try {
      const analysis = await engine.copilotAnalyzer.analyzeFinding({
        findingId: targetFinding.id,
        manualInvocation: true,
        githubAccessToken: 'ghu_real_user_token_12345',
        isPersonalAccount: false,
      });

      assert.equal(analysis.pathsNotUsed, true);
      assert.equal(analysis.pathNotExposed, true);
      assert.equal(analysis.aiRiskModifier, 1.65);
      assert.equal(analysis.patchingRecommendation, 'SAFE_TO_DELAY');
      assert.ok(analysis.filesInspected?.includes('src/routes/payment.ts'));
      assert.ok(analysis.modelUsed?.includes('GitHub Copilot'));
      assert.ok(capturedBody.includes('copilot_references'));
      assert.ok(capturedBody.includes('github.repository'));
      assert.ok(capturedBody.includes('github.file'));
      assert.ok(capturedBody.includes('src/routes/payment.ts'));
      assert.ok(capturedBody.includes('safeParse'));
      assert.ok(calledUrls.some((u) => u.includes('/search/code')));
      assert.ok(calledUrls.some((u) => u.includes('api.githubcopilot.com/chat/completions')));
      assert.ok(!calledUrls.some((u) => u.includes('models.github.ai')));

      // Verify explicit diagnostic reason when Copilot is unavailable (403)
      simulateForbidden = true;
      await assert.rejects(
        () =>
          engine.copilotAnalyzer.analyzeFinding({
            findingId: targetFinding.id,
            manualInvocation: true,
            githubAccessToken: 'ghu_real_user_token_12345',
            isPersonalAccount: false,
          }),
        (err: unknown) =>
          err instanceof CopilotApiError &&
          err.statusCode === 403 &&
          err.message.includes('Resource not accessible by integration') &&
          err.message.includes('Copilot Chat')
      );
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
