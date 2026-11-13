import {
  calculateHostingMitigation,
  resolveCustomerMitigationConfig,
  type CustomerCommPlaceholders,
  type DeploymentEnvironment,
  type DeploymentTrackingMode,
  type DiscoveredGitHubRepoDto,
  type GlobalFeedSettingsDto,
  type GlobalFeedStatusResponse,
  type GlobalVulnerabilitySearchItemDto,
  type GlobalVulnerabilitySearchResponse,
  type HostingMitigationConfig,
  type LockfilePatchStrategy,
  type OrganizationConfigDto,
} from '../../packages/shared/src/index.ts';
import {
  GitHubAuthService,
  GitHubAuthenticationError,
  GitHubOrgRoleForbiddenError,
  OrgBoundaryForbiddenError,
  type GitHubAuthConfig,
} from './auth/github-auth.ts';
import { BlastSurfaceStore, store as defaultStore } from './db/store.ts';
import { generateCustomerConsolidatedComm } from './patcher/comms-generator.ts';
import {
  RemediationOrchestrator,
  type GitHubOctokitClientLike,
} from './patcher/remediation-orchestrator.ts';
import { AnalyticsService } from './services/analytics-service.ts';
import {
  CopilotApiError,
  CopilotCooldownActiveError,
  CopilotOrgNotEnabledError,
  CopilotTrueRiskAnalyzer,
} from './services/copilot-analyzer.ts';
import { ResendNotifierService } from './services/resend-notifier.ts';
import { RiskEvaluationService } from './services/risk-evaluator.ts';
import { RetentionJanitorWorker } from './workers/retention-worker.ts';
import { AsyncSbomWorker } from './workers/sbom-worker.ts';
import { ThreatFeedsWorker } from './workers/threat-feeds-worker.ts';

export class BlastSurfaceEngine {
  public readonly store: BlastSurfaceStore;
  public readonly notifier: ResendNotifierService;
  public readonly patcher: RemediationOrchestrator;
  public readonly riskEvaluator: RiskEvaluationService;
  public readonly copilotAnalyzer: CopilotTrueRiskAnalyzer;
  public readonly sbomWorker: AsyncSbomWorker;
  public readonly threatFeedsWorker: ThreatFeedsWorker;
  public readonly retentionWorker: RetentionJanitorWorker;
  public readonly analytics: AnalyticsService;
  public readonly githubAuth: GitHubAuthService;

  constructor(
    storeInstance: BlastSurfaceStore = defaultStore,
    octokitClient: GitHubOctokitClientLike | null = null,
    githubAuthConfig?: Partial<GitHubAuthConfig>
  ) {
    this.store = storeInstance;
    this.githubAuth = new GitHubAuthService(githubAuthConfig);
    this.notifier = new ResendNotifierService(this.store);
    this.patcher = new RemediationOrchestrator(
      this.store,
      this.notifier,
      octokitClient
    );
    this.riskEvaluator = new RiskEvaluationService(
      this.store,
      this.patcher,
      this.notifier
    );
    this.copilotAnalyzer = new CopilotTrueRiskAnalyzer(
      this.store,
      octokitClient
    );
    this.sbomWorker = new AsyncSbomWorker(
      this.store,
      this.riskEvaluator,
      octokitClient
    );
    this.threatFeedsWorker = new ThreatFeedsWorker(
      this.store,
      this.riskEvaluator,
      this.notifier
    );
    this.retentionWorker = new RetentionJanitorWorker(this.store);
    this.analytics = new AnalyticsService(this.store);
  }

  public async initialize(): Promise<void> {
    await this.riskEvaluator.reEvaluateAll({ triggerAutoRemediation: false });
  }

  public getOrganizationConfig(orgLogin = 'acme-sec-org'): OrganizationConfigDto {
    const existing = this.store.organizations.get(orgLogin);
    if (existing) {
      return existing;
    }
    const fallback: OrganizationConfigDto = {
      githubOrgId: 900100,
      orgLogin,
      displayName: orgLogin,
      avatarUrl: `https://avatars.githubusercontent.com/u/900100?v=4`,
      githubAppInstallationId: 44109821,
      onboardingCompleted: false,
      onboardingCompletedAt: null,
      copilotEnabled: this.store.orgCopilotEnabled,
      defaultAdminEmails: [`secops@${orgLogin}.io`],
      resendFromAddress: `security-alerts@${orgLogin}.io`,
      defaultLockfileStrategy: 'GIT_DB_PACKAGE_JSON_ONLY',
      defaultEnableCopilotPatchAgent: true,
      defaultCopilotCooldownDays: 30,
      defaultRetentionMonthsAfterFix: 6,
      criticalSlaDays: 14,
      highSlaDays: 30,
      updatedAt: new Date().toISOString(),
      updatedByLogin: this.githubAuth.activeDemoUser.login,
    };
    this.store.organizations.set(orgLogin, fallback);
    return fallback;
  }

  public async updateOrganizationConfig(
    orgLogin: string,
    updatedByLogin: string,
    patch: Partial<{
      displayName: string;
      copilotEnabled: boolean;
      defaultAdminEmails: string[];
      resendFromAddress: string;
      defaultLockfileStrategy: LockfilePatchStrategy;
      defaultEnableCopilotPatchAgent: boolean;
      defaultCopilotCooldownDays: number;
      defaultRetentionMonthsAfterFix: number;
      criticalSlaDays: number;
      highSlaDays: number;
    }>
  ): Promise<OrganizationConfigDto> {
    const config = this.getOrganizationConfig(orgLogin);
    if (typeof patch.displayName === 'string' && patch.displayName.trim()) {
      config.displayName = patch.displayName.trim();
    }
    if (typeof patch.copilotEnabled === 'boolean') {
      config.copilotEnabled = patch.copilotEnabled;
      this.store.orgCopilotEnabled = patch.copilotEnabled;
    }
    if (Array.isArray(patch.defaultAdminEmails)) {
      config.defaultAdminEmails = patch.defaultAdminEmails;
    }
    if (
      typeof patch.resendFromAddress === 'string' &&
      patch.resendFromAddress.trim()
    ) {
      config.resendFromAddress = patch.resendFromAddress.trim();
    }
    if (patch.defaultLockfileStrategy) {
      config.defaultLockfileStrategy = patch.defaultLockfileStrategy;
    }
    if (typeof patch.defaultEnableCopilotPatchAgent === 'boolean') {
      config.defaultEnableCopilotPatchAgent =
        patch.defaultEnableCopilotPatchAgent;
    }
    if (typeof patch.defaultCopilotCooldownDays === 'number') {
      config.defaultCopilotCooldownDays = patch.defaultCopilotCooldownDays;
    }
    if (typeof patch.defaultRetentionMonthsAfterFix === 'number') {
      config.defaultRetentionMonthsAfterFix =
        patch.defaultRetentionMonthsAfterFix;
    }
    if (typeof patch.criticalSlaDays === 'number') {
      config.criticalSlaDays = patch.criticalSlaDays;
    }
    if (typeof patch.highSlaDays === 'number') {
      config.highSlaDays = patch.highSlaDays;
    }

    config.updatedAt = new Date().toISOString();
    config.updatedByLogin = updatedByLogin;
    this.store.organizations.set(orgLogin, config);
    return config;
  }

  /**
   * Uses the logged-in user's delegated GitHub access token (`ghu_...`) while they are in the UI
   * to discover repositories in their active GitHub Organization and synchronize assignment state.
   * Treats personal accounts (where orgLogin === userLogin) seamlessly behind the API surface.
   */
  public async discoverOrganizationRepositoriesWithUserToken(params: {
    orgLogin: string;
    userLogin: string;
    githubAccessToken: string;
    forceRefresh?: boolean;
  }): Promise<{
    orgLogin: string;
    authenticatedAsUser: string;
    delegatedTokenUsed: boolean;
    discoveredAt: string;
    repositories: DiscoveredGitHubRepoDto[];
  }> {
    if (!params.githubAccessToken) {
      throw new GitHubAuthenticationError(
        'Missing delegated GitHub user access token for interactive repository discovery.',
        401,
        'GITHUB_DELEGATED_TOKEN_MISSING'
      );
    }

    // When authenticated with a real user GitHub token, dynamically discover repositories via GitHub REST API
    const shouldFetch =
      Boolean(params.forceRefresh) ||
      !this.store.discoveredOrgRepos.has(params.orgLogin) ||
      (this.store.discoveredOrgRepos.get(params.orgLogin)?.length ?? 0) === 0 ||
      this.store.discoveredOrgRepos
        .get(params.orgLogin)
        ?.some((r) => !r.fullName);

    if (
      params.githubAccessToken &&
      !params.githubAccessToken.startsWith('ghu_delegated_demo_token') &&
      shouldFetch
    ) {
      try {
        const isPersonalAccount = params.orgLogin === params.userLogin;
        // Personal account uses /user/repos; Organization uses /orgs/{org}/repos
        const baseUrl = isPersonalAccount
          ? 'https://api.github.com/user/repos?affiliation=owner&sort=updated&per_page=100'
          : `https://api.github.com/orgs/${encodeURIComponent(params.orgLogin)}/repos?type=all&sort=updated&per_page=100`;

        const allGhRepos: Array<{
          id: number;
          name: string;
          full_name?: string;
          owner?: { login: string };
          default_branch?: string;
          private?: boolean;
          archived?: boolean;
        }> = [];

        let page = 1;
        while (page <= 5) {
          const ghRes = await fetch(`${baseUrl}&page=${page}`, {
            headers: {
              Authorization: `Bearer ${params.githubAccessToken}`,
              'User-Agent': 'BlastSurface-App',
              Accept: 'application/vnd.github+json',
            },
          });

          if (!ghRes.ok) break;
          const ghRepos = (await ghRes.json()) as Array<{
            id: number;
            name: string;
            full_name?: string;
            owner?: { login: string };
            default_branch?: string;
            private?: boolean;
            archived?: boolean;
          }>;
          if (!Array.isArray(ghRepos) || ghRepos.length === 0) break;
          allGhRepos.push(...ghRepos);
          if (ghRepos.length < 100) break;
          page++;
        }

        const discoveredList: DiscoveredGitHubRepoDto[] = allGhRepos.map((r) => {
          const owner = r.owner?.login || params.orgLogin;
          const name = r.name;
          const fullName = r.full_name || `${owner}/${name}`;
          return {
            githubId: r.id,
            name,
            owner,
            fullName,
            defaultBranch: r.default_branch || 'main',
            private: Boolean(r.private),
            availableTags: [],
            onboardedRepositoryId: null,
            assignedProductId: null,
            assignedProductName: null,
          };
        });

        this.store.discoveredOrgRepos.set(params.orgLogin, discoveredList);
      } catch (err) {
        console.warn(
          `[GitHub Repo Discovery] Failed to fetch repositories for ${params.orgLogin}:`,
          err
        );
      }
    }

    const rawDiscovered =
      this.store.discoveredOrgRepos.get(params.orgLogin) ?? [];

    // Reconcile against currently onboarded repositories in the store
    const synced: DiscoveredGitHubRepoDto[] = rawDiscovered.map((item) => {
      const onboarded = Array.from(this.store.repositories.values()).find(
        (r) =>
          r.githubId === item.githubId ||
          (r.owner === params.orgLogin && r.name === item.name)
      );
      const owner = item.owner || params.orgLogin;
      const name = item.name;
      const fullName =
        item.fullName || (owner ? `${owner}/${name}` : name);

      if (onboarded) {
        const product = this.store.products.get(onboarded.productId);
        return {
          ...item,
          owner,
          name,
          fullName,
          onboardedRepositoryId: onboarded.id,
          assignedProductId: onboarded.productId,
          assignedProductName: product?.name ?? null,
        };
      }
      return {
        ...item,
        owner,
        name,
        fullName,
      };
    });

    this.store.discoveredOrgRepos.set(params.orgLogin, synced);

    return {
      orgLogin: params.orgLogin,
      authenticatedAsUser: params.userLogin,
      delegatedTokenUsed: true,
      discoveredAt: new Date().toISOString(),
      repositories: synced,
    };
  }

  public async createProduct(
    orgLogin: string,
    payload: {
      name: string;
      slug?: string;
      description?: string;
      adminEmails?: string[];
      defaultMitigationConfig?: HostingMitigationConfig;
      lockfileStrategy?: LockfilePatchStrategy;
      enableCopilotPatchAgent?: boolean;
      copilotCooldownDays?: number;
      retentionMonthsAfterFix?: number;
    }
  ) {
    const orgConfig = this.getOrganizationConfig(orgLogin);
    const slug =
      payload.slug?.trim() ||
      payload.name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '');
    const id = `prod-${slug}-${Date.now().toString(36).slice(-4)}`;

    const mitigationConfig: HostingMitigationConfig =
      payload.defaultMitigationConfig ?? {
        environment: 'PRODUCTION',
        networkExposure: 'PUBLIC_INTERNET',
        cloudProvider: 'AWS',
        cloudNativeControls: ['IMDSV2_ENFORCED'],
        wafProvider: 'CLOUDFLARE_ENTERPRISE',
        wafManagedRulesetActive: true,
        runtimeHardening: ['DISTROLESS_READONLY_ROOTFS'],
      };

    const record = {
      id,
      orgLogin,
      name: payload.name,
      slug,
      description:
        payload.description ??
        `Product security boundary managed under GitHub Organization ${orgLogin}.`,
      adminEmails:
        payload.adminEmails && payload.adminEmails.length > 0
          ? payload.adminEmails
          : [...orgConfig.defaultAdminEmails],
      defaultMitigationConfig: mitigationConfig,
      defaultMitigationScore: calculateHostingMitigation(mitigationConfig),
      lockfileStrategy:
        payload.lockfileStrategy ?? orgConfig.defaultLockfileStrategy,
      enableCopilotPatchAgent:
        payload.enableCopilotPatchAgent ??
        orgConfig.defaultEnableCopilotPatchAgent,
      copilotCooldownDays:
        payload.copilotCooldownDays ?? orgConfig.defaultCopilotCooldownDays,
      retentionMonthsAfterFix:
        payload.retentionMonthsAfterFix ??
        orgConfig.defaultRetentionMonthsAfterFix,
      maxRiskScore: 0,
      riskDensity: 0,
      totalDeduplicatedPackages: 0,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    this.store.products.set(id, record);
    await this.riskEvaluator.reEvaluateAll({ triggerAutoRemediation: false });
    return record;
  }

  public async onboardOrAssignRepositoryToProduct(
    orgLogin: string,
    params: {
      githubId: number;
      name?: string;
      productId: string;
    },
    githubAccessToken?: string
  ) {
    const product = this.store.products.get(params.productId);
    if (!product) {
      throw new Error(`Target Product not found: ${params.productId}`);
    }

    let repo = Array.from(this.store.repositories.values()).find(
      (r) => r.githubId === params.githubId
    );

    const discoveredList = this.store.discoveredOrgRepos.get(orgLogin) ?? [];
    const discoveredItem = discoveredList.find(
      (d) => d.githubId === params.githubId
    );

    if (repo) {
      repo.productId = product.id;
    } else {
      const repoName =
        params.name ?? discoveredItem?.name ?? `repo-${params.githubId}`;
      const repoOwner = discoveredItem?.owner ?? orgLogin;
      const newRepoId = `repo-${repoName}`;
      repo = {
        id: newRepoId,
        orgLogin,
        githubId: params.githubId,
        owner: repoOwner,
        name: repoName,
        defaultBranch: discoveredItem?.defaultBranch ?? 'main',
        availableTags: discoveredItem?.availableTags ?? ['v1.0.0'],
        productId: product.id,
        totalDependencies: 0,
        riskDensity: 0,
        sbomReportStatus: 'GENERATING',
        sbomReportId: `sbom-user-sync-${params.githubId}`,
        lastScannedAt: new Date(),
        lastCommitAt: new Date(),
      };
      this.store.repositories.set(newRepoId, repo);
    }

    if (discoveredItem) {
      discoveredItem.onboardedRepositoryId = repo.id;
      discoveredItem.assignedProductId = product.id;
      discoveredItem.assignedProductName = product.name;
    }

    await this.sbomWorker.ingestRepositorySbom({
      repositoryId: repo.id,
      gitRef: 'latest',
      githubAccessToken,
    });
    await this.riskEvaluator.reEvaluateAll({ triggerAutoRemediation: false });
    return repo;
  }

  public async createCustomerAndDeployment(
    orgLogin: string,
    params: {
      customerName: string;
      tier?: 'ENTERPRISE' | 'STRATEGIC' | 'GROWTH';
      contactEmails: string[];
      productId: string;
      environment: DeploymentEnvironment;
      trackingMode: DeploymentTrackingMode;
      pinnedReleaseTag?: string | null;
      useProductDefaultMitigations?: boolean;
      mitigationOverrides?: Partial<Omit<HostingMitigationConfig, 'environment'>>;
    }
  ) {
    const product = this.store.products.get(params.productId);
    if (!product) {
      throw new Error(`Target Product not found: ${params.productId}`);
    }

    const slug = params.customerName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');

    let customer = Array.from(this.store.customers.values()).find(
      (c) => c.slug === slug
    );
    if (!customer) {
      const custId = `cust-${slug}-${Date.now().toString(36).slice(-4)}`;
      customer = {
        id: custId,
        orgLogin,
        name: params.customerName.trim(),
        slug,
        tier: params.tier ?? 'ENTERPRISE',
        contactEmails:
          params.contactEmails.length > 0
            ? params.contactEmails
            : [`secops@${slug}.example.com`],
        maxRiskScore: 0,
        riskDensity: 0,
        activeFindingCount: 0,
        criticalFindingCount: 0,
      };
      this.store.customers.set(custId, customer);
    }

    const useDefaults = params.useProductDefaultMitigations !== false;
    const effectiveConfig = resolveCustomerMitigationConfig(
      product.defaultMitigationConfig,
      params.environment,
      params.mitigationOverrides ?? null,
      useDefaults
    );
    const effectiveScore = calculateHostingMitigation(effectiveConfig);

    const depId = `dep-${customer.slug}-${product.slug}-${params.environment.toLowerCase()}-${Date.now().toString(36).slice(-4)}`;
    const deployment = {
      id: depId,
      customerId: customer.id,
      productId: product.id,
      environment: params.environment,
      trackingMode: params.trackingMode,
      pinnedReleaseTag:
        params.trackingMode === 'PINNED_TAG'
          ? (params.pinnedReleaseTag ?? 'v1.0.0')
          : null,
      useProductDefaultMitigations: useDefaults,
      hostingMitigationConfig: effectiveConfig,
      effectiveMitigationScore: effectiveScore,
      maxRiskScore: 0,
      riskDensity: 0,
    };
    this.store.customerDeployments.set(depId, deployment);

    await this.riskEvaluator.reEvaluateAll({ triggerAutoRemediation: false });
    return { customer, deployment };
  }

  public async completeOrganizationOnboarding(
    orgLogin: string,
    completedByLogin: string
  ): Promise<OrganizationConfigDto> {
    const config = this.getOrganizationConfig(orgLogin);
    config.onboardingCompleted = true;
    config.onboardingCompletedAt = new Date().toISOString();
    config.updatedAt = config.onboardingCompletedAt;
    config.updatedByLogin = completedByLogin;
    this.store.organizations.set(orgLogin, config);
    await this.riskEvaluator.reEvaluateAll({ triggerAutoRemediation: false });
    return config;
  }

  public async getDashboardOverview(
    productId?: string,
    orgLogin?: string,
    user?: GitHubAuthenticatedUser,
    githubAccessToken?: string
  ) {
    const currentUser = user ?? this.githubAuth.activeDemoUser;
    const activeOrg =
      orgLogin ?? currentUser.activeOrgLogin ?? 'acme-sec-org';
    const orgConfig = this.getOrganizationConfig(activeOrg);
    const tokenToUse =
      githubAccessToken ??
      (currentUser.isDemoUser
        ? this.githubAuth.activeDemoUserAccessToken
        : this.githubAuth.activeDemoUserAccessToken);

    const discovered =
      await this.discoverOrganizationRepositoriesWithUserToken({
        orgLogin: activeOrg,
        userLogin: currentUser.login,
        githubAccessToken: tokenToUse,
      });

    const orgProducts = Array.from(this.store.products.values()).filter(
      (p) => p.orgLogin === activeOrg
    );
    const orgRepos = Array.from(this.store.repositories.values()).filter(
      (r) => r.orgLogin === activeOrg
    );

    return {
      currentUser,
      isGitHubAppConfigured: this.githubAuth.isConfigured(),
      gitHubAppId: process.env.GITHUB_APP_ID ?? null,
      demoModeEnabled: !this.githubAuth.config.enforceStrictAuth,
      organizationConfig: orgConfig,
      discoveredRepositories: discovered.repositories,
      orgCopilotEnabled: orgConfig.copilotEnabled,
      feedMetrics: {
        ...this.store.feedMetrics,
        uniqueGlobalPackagesCount: this.store.packages.size,
        uniqueGlobalCvesCount: this.store.vulnerabilities.size,
      },
      products: orgProducts,
      productRollups: this.analytics.getProductRollups(activeOrg),
      repositories: orgRepos,
      customers: this.analytics.getCustomersWithDeployments(activeOrg),
      blastRadius: this.analytics.getPackageBlastRadius(productId, activeOrg),
      velocity: this.analytics.getVulnerabilityVelocity(productId, activeOrg),
      productHotspots: this.analytics.getHotspots('PRODUCT', productId, activeOrg),
      repositoryHotspots: this.analytics.getHotspots('REPOSITORY', productId, activeOrg),
      slaBreaches: this.analytics.getSlaBreachMatrix(productId, activeOrg),
      cveFirstView: this.analytics.getCveFirstView(productId, activeOrg),
      productDependencyTree:
        productId || orgProducts[0]?.id
          ? this.analytics.getProductDependencyTree(
              productId || orgProducts[0]!.id,
              activeOrg
            )
          : null,
      customerCommsHistory: Array.from(this.store.customerComms.values())
        .filter((c) => {
          const cust = this.store.customers.get(c.customerId);
          return cust?.orgLogin === activeOrg;
        })
        .sort((a, b) => b.generatedAt.getTime() - a.generatedAt.getTime()),
      recentNotifications: Array.from(this.store.notifications.values())
        .filter((n) => {
          if (n.productId) {
            const p = this.store.products.get(n.productId);
            return p?.orgLogin === activeOrg;
          }
          if (n.customerId) {
            const c = this.store.customers.get(n.customerId);
            return c?.orgLogin === activeOrg;
          }
          return false;
        })
        .sort((a, b) => b.deliveredAt.getTime() - a.deliveredAt.getTime())
        .slice(0, 25),
    };
  }

  public getFindingDetails(findingId: string) {
    const finding = this.store.findings.get(findingId);
    if (!finding) {
      throw new Error(`Finding not found: ${findingId}`);
    }
    const repo = this.store.repositories.get(finding.repositoryId)!;
    const product = this.store.products.get(repo.productId)!;
    const pkg = this.store.packages.get(finding.packageId)!;
    const vuln = this.store.vulnerabilities.get(finding.vulnerabilityId)!;
    const pkgVuln = Array.from(
      this.store.packageVulnerabilities.values()
    ).find(
      (pv) => pv.packageId === pkg.id && pv.vulnerabilityId === vuln.id
    );
    const comments = Array.from(this.store.comments.values()).filter(
      (c) => c.findingId === finding.id
    );
    const waivers = Array.from(this.store.waivers.values()).filter(
      (w) => w.findingId === finding.id
    );

    return {
      finding,
      repository: repo,
      product,
      package: pkg,
      vulnerability: vuln,
      packageVulnerability: pkgVuln ?? null,
      comments,
      waivers,
    };
  }

  public getProductDependencyTree(productId: string, orgLogin?: string) {
    return this.analytics.getProductDependencyTree(productId, orgLogin);
  }

  public async updateProductConfig(
    productId: string,
    patch: {
      adminEmails?: string[];
      defaultMitigationConfig?: HostingMitigationConfig;
      lockfileStrategy?: LockfilePatchStrategy;
      enableCopilotPatchAgent?: boolean;
      copilotCooldownDays?: number;
      retentionMonthsAfterFix?: number;
    }
  ) {
    const product = this.store.products.get(productId);
    if (!product) {
      throw new Error(`Product not found: ${productId}`);
    }
    if (patch.adminEmails) product.adminEmails = patch.adminEmails;
    if (patch.defaultMitigationConfig) {
      product.defaultMitigationConfig = patch.defaultMitigationConfig;
      product.defaultMitigationScore = calculateHostingMitigation(
        patch.defaultMitigationConfig
      );
    }
    if (patch.lockfileStrategy) {
      product.lockfileStrategy = patch.lockfileStrategy;
    }
    if (typeof patch.enableCopilotPatchAgent === 'boolean') {
      product.enableCopilotPatchAgent = patch.enableCopilotPatchAgent;
    }
    if (typeof patch.copilotCooldownDays === 'number') {
      product.copilotCooldownDays = patch.copilotCooldownDays;
    }
    if (typeof patch.retentionMonthsAfterFix === 'number') {
      product.retentionMonthsAfterFix = patch.retentionMonthsAfterFix;
    }

    await this.riskEvaluator.reEvaluateAll();
    return product;
  }

  public async updateCustomerDeployment(
    deploymentId: string,
    patch: {
      environment?: DeploymentEnvironment;
      trackingMode?: DeploymentTrackingMode;
      pinnedReleaseTag?: string | null;
      useProductDefaultMitigations?: boolean;
      hostingMitigationConfig?: HostingMitigationConfig;
    }
  ) {
    const dep = this.store.customerDeployments.get(deploymentId);
    if (!dep) {
      throw new Error(`Customer deployment not found: ${deploymentId}`);
    }
    const product = this.store.products.get(dep.productId)!;

    if (patch.environment) dep.environment = patch.environment;
    if (patch.trackingMode) dep.trackingMode = patch.trackingMode;
    if (patch.pinnedReleaseTag !== undefined) {
      dep.pinnedReleaseTag = patch.pinnedReleaseTag;
    }
    if (typeof patch.useProductDefaultMitigations === 'boolean') {
      dep.useProductDefaultMitigations = patch.useProductDefaultMitigations;
    }
    if (patch.hostingMitigationConfig) {
      dep.hostingMitigationConfig = patch.hostingMitigationConfig;
    }

    dep.hostingMitigationConfig = resolveCustomerMitigationConfig(
      product.defaultMitigationConfig,
      dep.environment,
      dep.hostingMitigationConfig,
      dep.useProductDefaultMitigations
    );
    dep.effectiveMitigationScore = calculateHostingMitigation(
      dep.hostingMitigationConfig
    );

    await this.riskEvaluator.reEvaluateAll({ triggerAutoRemediation: false });
    return dep;
  }

  public async generateAndOptionallySendCustomerComm(params: {
    customerId: string;
    productIds: string[];
    placeholders?: Partial<CustomerCommPlaceholders>;
    sendViaResend?: boolean;
    customMarkdownBody?: string;
  }) {
    const result = generateCustomerConsolidatedComm(this.store, {
      customerId: params.customerId,
      productIds: params.productIds,
      placeholders: params.placeholders,
    });

    if (params.customMarkdownBody) {
      result.markdownBody = params.customMarkdownBody;
      const saved = this.store.customerComms.get(result.id);
      if (saved) saved.markdownBody = params.customMarkdownBody;
    }

    if (params.sendViaResend) {
      const customer = this.store.customers.get(params.customerId)!;
      const notif = await this.notifier.sendEmail({
        customerId: customer.id,
        eventType: 'CUSTOMER_CONSOLIDATED_COMM',
        to: customer.contactEmails,
        subject: result.subject,
        markdownOrTextBody: result.markdownBody,
      });
      if (notif) {
        result.sentAt = notif.deliveredAt.toISOString();
        result.resendEmailId = notif.resendEmailId;
        const saved = this.store.customerComms.get(result.id);
        if (saved) {
          saved.sentAt = notif.deliveredAt;
          saved.resendEmailId = notif.resendEmailId;
        }
      }
    }

    return result;
  }

  public getGlobalFeedStatus(): GlobalFeedStatusResponse {
    let cisaKevCount = 0;
    for (const v of this.store.vulnerabilities.values()) {
      if (v.inCisaKev) cisaKevCount++;
    }
    return {
      settings: { ...this.store.globalFeedSettings },
      metrics: {
        osvBatchCalls: this.store.feedMetrics.osvBatchCalls,
        epssBatchCalls: this.store.feedMetrics.epssBatchCalls,
        kevSyncCalls: this.store.feedMetrics.kevSyncCalls,
        lastGlobalFeedSyncAt:
          this.store.feedMetrics.lastGlobalFeedSyncAt.toISOString(),
        uniqueGlobalPackagesCount: this.store.packages.size,
        uniqueGlobalCvesCount: this.store.vulnerabilities.size,
        cisaKevCount,
      },
      syncHistory: this.store.feedSyncHistory.slice(0, 25),
    };
  }

  public updateGlobalFeedSettings(
    patch: Partial<GlobalFeedSettingsDto>
  ): GlobalFeedStatusResponse {
    const current = this.store.globalFeedSettings;
    this.store.globalFeedSettings = {
      osvEnabled:
        typeof patch.osvEnabled === 'boolean'
          ? patch.osvEnabled
          : current.osvEnabled,
      osvApiBaseUrl:
        typeof patch.osvApiBaseUrl === 'string' && patch.osvApiBaseUrl.trim()
          ? patch.osvApiBaseUrl.trim()
          : current.osvApiBaseUrl,
      epssEnabled:
        typeof patch.epssEnabled === 'boolean'
          ? patch.epssEnabled
          : current.epssEnabled,
      epssApiBaseUrl:
        typeof patch.epssApiBaseUrl === 'string' && patch.epssApiBaseUrl.trim()
          ? patch.epssApiBaseUrl.trim()
          : current.epssApiBaseUrl,
      cisaKevEnabled:
        typeof patch.cisaKevEnabled === 'boolean'
          ? patch.cisaKevEnabled
          : current.cisaKevEnabled,
      cisaKevFeedUrl:
        typeof patch.cisaKevFeedUrl === 'string' && patch.cisaKevFeedUrl.trim()
          ? patch.cisaKevFeedUrl.trim()
          : current.cisaKevFeedUrl,
      syncIntervalHours:
        typeof patch.syncIntervalHours === 'number' &&
        patch.syncIntervalHours >= 1 &&
        patch.syncIntervalHours <= 168
          ? Math.round(patch.syncIntervalHours)
          : current.syncIntervalHours,
      updatedAt: new Date().toISOString(),
    };
    this.store.schedulePersist();
    return this.getGlobalFeedStatus();
  }

  public searchGlobalVulnerabilities(
    orgLogin: string,
    params: {
      q?: string;
      inCisaKev?: boolean;
      minCvss?: number;
      minEpss?: number;
      ecosystem?: string;
      page?: number;
      pageSize?: number;
    }
  ): GlobalVulnerabilitySearchResponse {
    const q = (params.q ?? '').trim().toLowerCase();
    const minCvss = params.minCvss ?? 0;
    const minEpss = params.minEpss ?? 0;
    const ecoFilter = (params.ecosystem ?? '').trim().toLowerCase();
    const page = Math.max(1, params.page ?? 1);
    const pageSize = Math.min(100, Math.max(1, params.pageSize ?? 20));

    // Pre-index packageVulnerabilities by vulnerabilityId
    const pvByVuln = new Map<
      string,
      Array<{
        packageId: string;
        ecosystem: string;
        name: string;
        version: string;
        fixedVersion: string | null;
        isComplexUpgrade: boolean;
      }>
    >();
    for (const pv of this.store.packageVulnerabilities.values()) {
      const pkg = this.store.packages.get(pv.packageId);
      if (!pkg) continue;
      const list = pvByVuln.get(pv.vulnerabilityId) ?? [];
      list.push({
        packageId: pkg.id,
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        version: pkg.version,
        fixedVersion: pv.fixedVersion,
        isComplexUpgrade: pv.isComplexUpgrade,
      });
      pvByVuln.set(pv.vulnerabilityId, list);
    }

    // Pre-index org findings by vulnerabilityId
    const orgFindingsByVuln = new Map<
      string,
      { count: number; repoNames: Set<string> }
    >();
    for (const f of this.store.findings.values()) {
      const repo = this.store.repositories.get(f.repositoryId);
      if (!repo || repo.orgLogin !== orgLogin) continue;
      const entry = orgFindingsByVuln.get(f.vulnerabilityId) ?? {
        count: 0,
        repoNames: new Set<string>(),
      };
      entry.count++;
      entry.repoNames.add(`${repo.owner}/${repo.name}`);
      orgFindingsByVuln.set(f.vulnerabilityId, entry);
    }

    const matched: GlobalVulnerabilitySearchItemDto[] = [];
    for (const v of this.store.vulnerabilities.values()) {
      if (params.inCisaKev && !v.inCisaKev) continue;
      if (v.cvssBaseScore < minCvss) continue;
      if (v.epssProbability < minEpss) continue;

      const affectedPackages = pvByVuln.get(v.id) ?? [];
      if (
        ecoFilter &&
        !affectedPackages.some(
          (p) => p.ecosystem.toLowerCase() === ecoFilter
        )
      ) {
        continue;
      }

      if (q) {
        const matchesMeta =
          v.id.toLowerCase().includes(q) ||
          v.summary.toLowerCase().includes(q) ||
          v.details.toLowerCase().includes(q) ||
          v.aliases.some((a) => a.toLowerCase().includes(q)) ||
          affectedPackages.some((p) => p.name.toLowerCase().includes(q));
        if (!matchesMeta) continue;
      }

      const orgInfo = orgFindingsByVuln.get(v.id);
      matched.push({
        id: v.id,
        aliases: v.aliases,
        summary: v.summary,
        details: v.details,
        cvssBaseScore: v.cvssBaseScore,
        attackVector: v.attackVector,
        epssProbability: v.epssProbability,
        epssPercentile: v.epssPercentile,
        inCisaKev: v.inCisaKev,
        kevDateAdded: v.kevDateAdded,
        publishedAt: (v.publishedAt instanceof Date ? v.publishedAt : new Date(v.publishedAt)).toISOString(),
        lastEnrichedAt: (v.lastEnrichedAt instanceof Date ? v.lastEnrichedAt : new Date(v.lastEnrichedAt)).toISOString(),
        affectedPackages,
        orgFindingsCount: orgInfo?.count ?? 0,
        affectedRepositoryNames: orgInfo ? Array.from(orgInfo.repoNames) : [],
      });
    }

    // Sort: KEV first, then CVSS descending, then EPSS descending
    matched.sort((a, b) => {
      if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
      if (b.cvssBaseScore !== a.cvssBaseScore)
        return b.cvssBaseScore - a.cvssBaseScore;
      return b.epssProbability - a.epssProbability;
    });

    const total = matched.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const safePage = Math.min(page, totalPages);
    const start = (safePage - 1) * pageSize;

    return {
      total,
      page: safePage,
      pageSize,
      totalPages,
      items: matched.slice(start, start + pageSize),
    };
  }

  public async lookupLiveOsvVulnerability(
    vulnId: string
  ): Promise<GlobalVulnerabilitySearchItemDto | null> {
    const cleanId = vulnId.trim();
    if (!cleanId) return null;
    const baseUrl =
      this.store.globalFeedSettings.osvApiBaseUrl.replace(/\/+$/, '');
    const res = await fetch(`${baseUrl}/vulns/${encodeURIComponent(cleanId)}`);
    if (!res.ok) {
      if (res.status === 404) return null;
      throw new Error(`OSV lookup failed with status ${res.status}`);
    }
    const detail = (await res.json()) as {
      id: string;
      aliases?: string[];
      summary?: string;
      details?: string;
      published?: string;
      modified?: string;
      database_specific?: { severity?: string; cvss?: { score?: number } };
      affected?: Array<{
        package?: { name?: string; ecosystem?: string };
        ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
      }>;
    };

    const cveAlias = detail.aliases?.find((a) => a.startsWith('CVE-'));
    const canonicalId = cveAlias ?? detail.id;
    let cvssBaseScore = detail.database_specific?.cvss?.score ?? 7.0;
    if (!detail.database_specific?.cvss?.score) {
      const sev = detail.database_specific?.severity?.toUpperCase();
      if (sev === 'CRITICAL') cvssBaseScore = 9.2;
      else if (sev === 'HIGH') cvssBaseScore = 7.8;
      else if (sev === 'MODERATE' || sev === 'MEDIUM') cvssBaseScore = 5.5;
      else if (sev === 'LOW') cvssBaseScore = 3.1;
    }

    const affectedPackages = (detail.affected ?? []).slice(0, 15).map((aff, i) => {
      let fixedVer: string | null = null;
      for (const r of aff.ranges ?? []) {
        const fixEv = r.events?.find((e) => e.fixed);
        if (fixEv?.fixed) {
          fixedVer = fixEv.fixed;
          break;
        }
      }
      return {
        packageId: `osv-live-${i}`,
        ecosystem: aff.package?.ecosystem ?? 'unknown',
        name: aff.package?.name ?? 'unknown',
        version: 'affected-range',
        fixedVersion: fixedVer,
        isComplexUpgrade: false,
      };
    });

    return {
      id: canonicalId,
      aliases: detail.aliases ?? [],
      summary: detail.summary || canonicalId,
      details: detail.details || detail.summary || 'Fetched live from OSV.dev.',
      cvssBaseScore,
      attackVector: 'NETWORK',
      epssProbability: 0,
      epssPercentile: 0,
      inCisaKev: false,
      kevDateAdded: null,
      publishedAt: detail.published || new Date().toISOString(),
      lastEnrichedAt: detail.modified || new Date().toISOString(),
      affectedPackages,
      orgFindingsCount: 0,
      affectedRepositoryNames: [],
    };
  }
}

export {
  CopilotApiError,
  CopilotCooldownActiveError,
  CopilotOrgNotEnabledError,
  GitHubAuthenticationError,
  GitHubOrgRoleForbiddenError,
  OrgBoundaryForbiddenError,
};
