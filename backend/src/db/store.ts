import fs from 'node:fs';
import path from 'node:path';
import {
  calculateHostingMitigation,
  calculateSlaDueDate,
  evaluateRiskScore,
  resolveCustomerMitigationConfig,
  type CopilotStructuredAnalysis,
  type CustomerCommPlaceholders,
  type DependencyCategory,
  type DeploymentEnvironment,
  type DeploymentTrackingMode,
  type DiscoveredGitHubRepoDto,
  type FindingStatus,
  type GlobalFeedSettingsDto,
  type GlobalFeedSyncLogDto,
  type HostingMitigationConfig,
  type LockfilePatchStrategy,
  type OrganizationConfigDto,
} from '../../../packages/shared/src/index.ts';

export type OrganizationConfigRecord = OrganizationConfigDto;

export class AutoPersistMap<K, V> extends Map<K, V> {
  private onChange?: () => void;

  constructor(
    entries?: readonly (readonly [K, V])[] | null,
    onChange?: () => void
  ) {
    super(entries ?? []);
    this.onChange = onChange;
  }

  public setChangeHandler(handler: () => void): void {
    this.onChange = handler;
  }

  public override set(key: K, value: V): this {
    super.set(key, value);
    this.onChange?.();
    return this;
  }

  public override delete(key: K): boolean {
    const res = super.delete(key);
    if (res) {
      this.onChange?.();
    }
    return res;
  }

  public override clear(): void {
    if (this.size > 0) {
      super.clear();
      this.onChange?.();
    }
  }
}

export interface BlastSurfaceStoreOptions {
  persistPath?: string | false;
}

export interface ProductRecord {
  id: string;
  orgLogin?: string;
  name: string;
  slug: string;
  description: string;
  adminEmails: string[];
  defaultMitigationConfig: HostingMitigationConfig;
  defaultMitigationScore: number;
  lockfileStrategy: LockfilePatchStrategy;
  enableCopilotPatchAgent: boolean;
  copilotCooldownDays: number;
  retentionMonthsAfterFix: number;
  maxRiskScore: number;
  riskDensity: number;
  totalDeduplicatedPackages: number;
  createdAt: Date;
  updatedAt: Date;
}

export interface RepositoryRecord {
  id: string;
  orgLogin?: string;
  githubId: number;
  owner: string;
  name: string;
  defaultBranch: string;
  availableTags: string[];
  productId: string;
  totalDependencies: number;
  riskDensity: number;
  sbomReportStatus: 'IDLE' | 'GENERATING' | 'COMPLETE' | 'FAILED';
  sbomReportId: string | null;
  lastScannedAt: Date;
  lastCommitAt: Date;
}

export interface CustomerRecord {
  id: string;
  orgLogin?: string;
  name: string;
  slug: string;
  tier: 'ENTERPRISE' | 'STRATEGIC' | 'GROWTH';
  contactEmails: string[];
  maxRiskScore: number;
  riskDensity: number;
  activeFindingCount: number;
  criticalFindingCount: number;
}

export interface CustomerDeploymentRecord {
  id: string;
  customerId: string;
  productId: string;
  environment: DeploymentEnvironment;
  trackingMode: DeploymentTrackingMode;
  pinnedReleaseTag: string | null;
  useProductDefaultMitigations: boolean;
  hostingMitigationConfig: HostingMitigationConfig;
  effectiveMitigationScore: number;
  maxRiskScore: number;
  riskDensity: number;
}

export interface PackageRecord {
  id: string;
  ecosystem: string;
  name: string;
  version: string;
  purl: string;
  lastOsvSyncedAt: Date | null;
}

export interface DependencyMapRecord {
  id: string;
  repositoryId: string;
  packageId: string;
  gitRef: string; // 'latest' or a release tag like 'v2.4.0'
  isDirect: boolean;
  manifestPath: string;
  category?: DependencyCategory;
  parentPackageId?: string | null;
}

export interface VulnerabilityRecord {
  id: string; // CVE ID
  aliases: string[];
  summary: string;
  details: string;
  cvssBaseScore: number;
  attackVector: string;
  epssProbability: number;
  epssPercentile: number;
  inCisaKev: boolean;
  kevDateAdded: string | null;
  publishedAt: Date;
  lastEnrichedAt: Date;
}

export interface PackageVulnerabilityRecord {
  id: string;
  packageId: string;
  vulnerabilityId: string;
  fixedVersion: string | null;
  isComplexUpgrade: boolean;
  releaseNotesUrl: string | null;
}

export interface RepoFindingRecord {
  id: string;
  repositoryId: string;
  packageId: string;
  vulnerabilityId: string;
  gitRef: string; // 'latest' or release tag e.g. 'v2.4.0'
  riskScore: number;
  baseFormulaScore: number;
  hostingMitigationApplied: number;
  aiMitigationApplied: number;
  copilotAnalysisDoc: CopilotStructuredAnalysis | null;
  lastCopilotEvaluatedAt: Date | null;
  status: FindingStatus;
  remediationPrNumber: number | null;
  remediationPrUrl: string | null;
  remediationBranch: string | null;
  remediationIssueNumber: number | null;
  remediationIssueUrl: string | null;
  copilotAssignedToIssue: boolean;
  discoveredAt: Date;
  resolvedAt: Date | null;
  slaDueAt: Date;
}

export interface FindingCommentRecord {
  id: string;
  findingId: string;
  author: string;
  body: string;
  createdAt: Date;
}

export interface FindingWaiverRecord {
  id: string;
  findingId: string;
  approvedBy: string;
  reason: string;
  expiresAt: Date;
  active: boolean;
  createdAt: Date;
}

export interface CustomerCommRecord {
  id: string;
  customerId: string;
  selectedProductIds: string[];
  customerMaxRiskScore: number;
  subject: string;
  markdownBody: string;
  placeholders: CustomerCommPlaceholders;
  generatedAt: Date;
  sentAt: Date | null;
  resendEmailId: string | null;
}

export interface NotificationLogRecord {
  id: string;
  productId: string | null;
  customerId: string | null;
  findingId: string | null;
  eventType:
    | 'NEW_VULNERABILITY'
    | 'THRESHOLD_ESCALATION'
    | 'REMEDIATION_PR_OPENED'
    | 'REMEDIATION_ISSUE_OPENED'
    | 'SLA_BREACH_ALERT'
    | 'CUSTOMER_CONSOLIDATED_COMM';
  recipients: string[];
  subject: string;
  resendEmailId: string;
  deliveredAt: Date;
}

function toParsedDate(val: unknown): Date {
  if (val instanceof Date) return val;
  if (typeof val === 'string' || typeof val === 'number') {
    const d = new Date(val);
    if (!isNaN(d.getTime())) return d;
  }
  return new Date();
}

function toParsedDateOrNull(val: unknown): Date | null {
  if (!val) return null;
  if (val instanceof Date) return val;
  if (typeof val === 'string' || typeof val === 'number') {
    const d = new Date(val);
    if (!isNaN(d.getTime())) return d;
  }
  return null;
}

export class BlastSurfaceStore {
  public orgCopilotEnabled = true;
  public feedMetrics = {
    osvBatchCalls: 1,
    epssBatchCalls: 1,
    kevSyncCalls: 1,
    lastGlobalFeedSyncAt: new Date(Date.now() - 25 * 60 * 1000),
  };
  public globalFeedSettings: GlobalFeedSettingsDto = {
    osvEnabled: true,
    osvApiBaseUrl: process.env.OSV_API_BASE_URL || 'https://api.osv.dev/v1',
    epssEnabled: true,
    epssApiBaseUrl:
      process.env.EPSS_API_BASE_URL || 'https://api.first.org/data/v1/epss',
    cisaKevEnabled: true,
    cisaKevFeedUrl:
      process.env.CISA_KEV_FEED_URL ||
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    syncIntervalHours: 6,
    updatedAt: new Date().toISOString(),
  };
  public feedSyncHistory: GlobalFeedSyncLogDto[] = [];

  public organizations = new AutoPersistMap<string, OrganizationConfigRecord>();
  public discoveredOrgRepos = new AutoPersistMap<string, DiscoveredGitHubRepoDto[]>();
  public products = new AutoPersistMap<string, ProductRecord>();
  public repositories = new AutoPersistMap<string, RepositoryRecord>();
  public customers = new AutoPersistMap<string, CustomerRecord>();
  public customerDeployments = new AutoPersistMap<string, CustomerDeploymentRecord>();
  public packages = new AutoPersistMap<string, PackageRecord>();
  public dependencyMap = new AutoPersistMap<string, DependencyMapRecord>();
  public vulnerabilities = new AutoPersistMap<string, VulnerabilityRecord>();
  public packageVulnerabilities = new AutoPersistMap<string, PackageVulnerabilityRecord>();
  public findings = new AutoPersistMap<string, RepoFindingRecord>();
  public comments = new AutoPersistMap<string, FindingCommentRecord>();
  public waivers = new AutoPersistMap<string, FindingWaiverRecord>();
  public customerComms = new AutoPersistMap<string, CustomerCommRecord>();
  public notifications = new AutoPersistMap<string, NotificationLogRecord>();

  public readonly persistPath: string | null = null;
  private debounceTimer: NodeJS.Timeout | null = null;

  constructor(options?: BlastSurfaceStoreOptions) {
    const isTestEnv =
      process.env.NODE_ENV === 'test' ||
      process.execArgv.includes('--test') ||
      Boolean(process.env.NODE_TEST_CONTEXT);

    let targetPath: string | null = null;
    if (options?.persistPath === false) {
      targetPath = null;
    } else if (typeof options?.persistPath === 'string') {
      targetPath = options.persistPath;
    } else if (process.env.STORE_DATA_PATH) {
      targetPath = process.env.STORE_DATA_PATH;
    } else if (process.env.DATA_DIR) {
      targetPath = path.resolve(process.env.DATA_DIR, 'blastsurface-store.json');
    } else if (!isTestEnv) {
      targetPath = path.resolve(process.cwd(), 'data/blastsurface-store.json');
    }

    this.persistPath = targetPath;

    // Attach persistence trigger on all map mutations
    const handleChange = () => this.schedulePersist();
    this.organizations.setChangeHandler(handleChange);
    this.discoveredOrgRepos.setChangeHandler(handleChange);
    this.products.setChangeHandler(handleChange);
    this.repositories.setChangeHandler(handleChange);
    this.customers.setChangeHandler(handleChange);
    this.customerDeployments.setChangeHandler(handleChange);
    this.packages.setChangeHandler(handleChange);
    this.dependencyMap.setChangeHandler(handleChange);
    this.vulnerabilities.setChangeHandler(handleChange);
    this.packageVulnerabilities.setChangeHandler(handleChange);
    this.findings.setChangeHandler(handleChange);
    this.comments.setChangeHandler(handleChange);
    this.waivers.setChangeHandler(handleChange);
    this.customerComms.setChangeHandler(handleChange);
    this.notifications.setChangeHandler(handleChange);

    if (this.persistPath && fs.existsSync(this.persistPath)) {
      try {
        this.loadFromDiskSync();
      } catch (err) {
        console.error(
          `[BlastSurfaceStore] Failed to load data from ${this.persistPath}:`,
          err
        );
        this.seedInitialData();
        this.persistSync();
      }
    } else {
      this.seedInitialData();
      if (this.persistPath) {
        this.persistSync();
      }
    }
  }

  public serialize(): string {
    const payload = {
      version: 1,
      savedAt: new Date().toISOString(),
      orgCopilotEnabled: this.orgCopilotEnabled,
      feedMetrics: this.feedMetrics,
      globalFeedSettings: this.globalFeedSettings,
      feedSyncHistory: this.feedSyncHistory,
      organizations: Array.from(this.organizations.values()),
      discoveredOrgRepos: Array.from(this.discoveredOrgRepos.entries()),
      products: Array.from(this.products.values()),
      repositories: Array.from(this.repositories.values()),
      customers: Array.from(this.customers.values()),
      customerDeployments: Array.from(this.customerDeployments.values()),
      packages: Array.from(this.packages.values()),
      dependencyMap: Array.from(this.dependencyMap.values()),
      vulnerabilities: Array.from(this.vulnerabilities.values()),
      packageVulnerabilities: Array.from(this.packageVulnerabilities.values()),
      findings: Array.from(this.findings.values()),
      comments: Array.from(this.comments.values()),
      waivers: Array.from(this.waivers.values()),
      customerComms: Array.from(this.customerComms.values()),
      notifications: Array.from(this.notifications.values()),
    };
    return JSON.stringify(payload, null, 2);
  }

  public persistSync(): void {
    if (!this.persistPath) return;
    try {
      const dir = path.dirname(this.persistPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const serialized = this.serialize();
      const tmpPath = `${this.persistPath}.${Date.now()}-${Math.random().toString(36).slice(2, 8)}.tmp`;
      fs.writeFileSync(tmpPath, serialized, 'utf8');
      fs.renameSync(tmpPath, this.persistPath);
    } catch (err) {
      console.error(
        `[BlastSurfaceStore] Error persisting store to ${this.persistPath}:`,
        err
      );
    }
  }

  public schedulePersist(): void {
    if (!this.persistPath) return;
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
    }
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      this.persistSync();
    }, 50);
  }

  public loadFromDiskSync(): void {
    if (!this.persistPath || !fs.existsSync(this.persistPath)) return;
    const raw = fs.readFileSync(this.persistPath, 'utf8');
    const data = JSON.parse(raw) as Record<string, unknown>;

    if (typeof data.orgCopilotEnabled === 'boolean') {
      this.orgCopilotEnabled = data.orgCopilotEnabled;
    }
    if (data.feedMetrics && typeof data.feedMetrics === 'object') {
      const fm = data.feedMetrics as Record<string, unknown>;
      this.feedMetrics = {
        osvBatchCalls: Number(fm.osvBatchCalls ?? 1),
        epssBatchCalls: Number(fm.epssBatchCalls ?? 1),
        kevSyncCalls: Number(fm.kevSyncCalls ?? 1),
        lastGlobalFeedSyncAt: toParsedDate(fm.lastGlobalFeedSyncAt),
      };
    }

    if (data.globalFeedSettings && typeof data.globalFeedSettings === 'object') {
      const gfs = data.globalFeedSettings as Partial<GlobalFeedSettingsDto>;
      this.globalFeedSettings = {
        osvEnabled: gfs.osvEnabled ?? true,
        osvApiBaseUrl:
          gfs.osvApiBaseUrl ||
          process.env.OSV_API_BASE_URL ||
          'https://api.osv.dev/v1',
        epssEnabled: gfs.epssEnabled ?? true,
        epssApiBaseUrl:
          gfs.epssApiBaseUrl ||
          process.env.EPSS_API_BASE_URL ||
          'https://api.first.org/data/v1/epss',
        cisaKevEnabled: gfs.cisaKevEnabled ?? true,
        cisaKevFeedUrl:
          gfs.cisaKevFeedUrl ||
          process.env.CISA_KEV_FEED_URL ||
          'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        syncIntervalHours: Number(gfs.syncIntervalHours ?? 6),
        updatedAt: gfs.updatedAt || new Date().toISOString(),
      };
    }

    if (Array.isArray(data.feedSyncHistory)) {
      this.feedSyncHistory = data.feedSyncHistory as GlobalFeedSyncLogDto[];
    }

    if (Array.isArray(data.organizations)) {
      this.organizations.clear();
      for (const org of data.organizations as OrganizationConfigRecord[]) {
        this.organizations.set(org.orgLogin, org);
      }
    }

    if (Array.isArray(data.discoveredOrgRepos)) {
      this.discoveredOrgRepos.clear();
      for (const entry of data.discoveredOrgRepos as [string, DiscoveredGitHubRepoDto[]][]) {
        if (Array.isArray(entry) && entry.length === 2) {
          this.discoveredOrgRepos.set(entry[0], entry[1]);
        }
      }
    }

    if (Array.isArray(data.products)) {
      this.products.clear();
      for (const prod of data.products as ProductRecord[]) {
        prod.createdAt = toParsedDate(prod.createdAt);
        prod.updatedAt = toParsedDate(prod.updatedAt);
        this.products.set(prod.id, prod);
      }
    }

    if (Array.isArray(data.repositories)) {
      this.repositories.clear();
      for (const repo of data.repositories as RepositoryRecord[]) {
        repo.lastScannedAt = toParsedDate(repo.lastScannedAt);
        repo.lastCommitAt = toParsedDate(repo.lastCommitAt);
        this.repositories.set(repo.id, repo);
      }
    }

    if (Array.isArray(data.customers)) {
      this.customers.clear();
      for (const cust of data.customers as CustomerRecord[]) {
        cust.createdAt = toParsedDate(cust.createdAt);
        cust.updatedAt = toParsedDate(cust.updatedAt);
        this.customers.set(cust.id, cust);
      }
    }

    if (Array.isArray(data.customerDeployments)) {
      this.customerDeployments.clear();
      for (const dep of data.customerDeployments as CustomerDeploymentRecord[]) {
        this.customerDeployments.set(dep.id, dep);
      }
    }

    if (Array.isArray(data.packages)) {
      this.packages.clear();
      for (const pkg of data.packages as PackageRecord[]) {
        pkg.lastOsvSyncedAt = toParsedDateOrNull(pkg.lastOsvSyncedAt);
        this.packages.set(pkg.id, pkg);
      }
    }

    if (Array.isArray(data.dependencyMap)) {
      this.dependencyMap.clear();
      for (const edge of data.dependencyMap as DependencyMapRecord[]) {
        this.dependencyMap.set(edge.id, edge);
      }
    }

    if (Array.isArray(data.vulnerabilities)) {
      this.vulnerabilities.clear();
      for (const vuln of data.vulnerabilities as VulnerabilityRecord[]) {
        vuln.publishedAt = toParsedDate(vuln.publishedAt);
        vuln.lastEnrichedAt = toParsedDate(vuln.lastEnrichedAt);
        this.vulnerabilities.set(vuln.id, vuln);
      }
    }

    if (Array.isArray(data.packageVulnerabilities)) {
      this.packageVulnerabilities.clear();
      for (const pv of data.packageVulnerabilities as PackageVulnerabilityRecord[]) {
        this.packageVulnerabilities.set(pv.id, pv);
      }
    }

    if (Array.isArray(data.findings)) {
      this.findings.clear();
      for (const f of data.findings as RepoFindingRecord[]) {
        f.discoveredAt = toParsedDate(f.discoveredAt);
        f.slaDueAt = toParsedDate(f.slaDueAt);
        f.lastCopilotEvaluatedAt = toParsedDateOrNull(f.lastCopilotEvaluatedAt);
        this.findings.set(f.id, f);
      }
    }

    if (Array.isArray(data.comments)) {
      this.comments.clear();
      for (const c of data.comments as FindingCommentRecord[]) {
        c.createdAt = toParsedDate(c.createdAt);
        this.comments.set(c.id, c);
      }
    }

    if (Array.isArray(data.waivers)) {
      this.waivers.clear();
      for (const w of data.waivers as FindingWaiverRecord[]) {
        w.expiresAt = toParsedDate(w.expiresAt);
        w.createdAt = toParsedDate(w.createdAt);
        this.waivers.set(w.id, w);
      }
    }

    if (Array.isArray(data.customerComms)) {
      this.customerComms.clear();
      for (const cc of data.customerComms as CustomerCommRecord[]) {
        cc.generatedAt = toParsedDate(cc.generatedAt);
        cc.sentAt = toParsedDateOrNull(cc.sentAt);
        this.customerComms.set(cc.id, cc);
      }
    }

    if (Array.isArray(data.notifications)) {
      this.notifications.clear();
      for (const n of data.notifications as NotificationLogRecord[]) {
        n.deliveredAt = toParsedDate(n.deliveredAt);
        this.notifications.set(n.id, n);
      }
    }

    // Ensure demo organization exists for fallback/demo user mode
    if (!this.organizations.has('acme-sec-org')) {
      this.organizations.set('acme-sec-org', {
        githubOrgId: 900100,
        orgLogin: 'acme-sec-org',
        displayName: 'Acme Security Engineering',
        avatarUrl: 'https://avatars.githubusercontent.com/u/900100?v=4',
        githubAppInstallationId: 44109821,
        onboardingCompleted: true,
        onboardingCompletedAt: new Date(Date.now() - 30 * 86400000).toISOString(),
        copilotEnabled: true,
        defaultAdminEmails: ['secops@acme-sec.io', 'ciso@acme-sec.io'],
        resendFromAddress: 'security-alerts@acme-sec.io',
        defaultLockfileStrategy: 'GIT_DB_PACKAGE_JSON_ONLY',
        defaultEnableCopilotPatchAgent: true,
        defaultCopilotCooldownDays: 30,
        defaultRetentionMonthsAfterFix: 6,
        criticalSlaDays: 14,
        highSlaDays: 30,
        updatedAt: new Date(Date.now() - 86400000).toISOString(),
        updatedByLogin: 'alex-chen-secops',
      });
    }
  }

  public seedInitialData(): void {
    const now = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;

    // 0. GitHub Organizations (Shared Boundary & Configuration per GitHub Org)
    this.organizations.set('acme-sec-org', {
      githubOrgId: 900100,
      orgLogin: 'acme-sec-org',
      displayName: 'Acme Security Engineering',
      avatarUrl: 'https://avatars.githubusercontent.com/u/900100?v=4',
      githubAppInstallationId: 44109821,
      onboardingCompleted: true,
      onboardingCompletedAt: new Date(now - 30 * dayMs).toISOString(),
      copilotEnabled: true,
      defaultAdminEmails: ['secops@acme-sec.io', 'ciso@acme-sec.io'],
      resendFromAddress: 'security-alerts@acme-sec.io',
      defaultLockfileStrategy: 'GIT_DB_PACKAGE_JSON_ONLY',
      defaultEnableCopilotPatchAgent: true,
      defaultCopilotCooldownDays: 30,
      defaultRetentionMonthsAfterFix: 6,
      criticalSlaDays: 14,
      highSlaDays: 30,
      updatedAt: new Date(now - 1 * dayMs).toISOString(),
      updatedByLogin: 'alex-chen-secops',
    });

    this.organizations.set('fintech-labs-org', {
      githubOrgId: 900200,
      orgLogin: 'fintech-labs-org',
      displayName: 'FinTech Labs Cloud',
      avatarUrl: 'https://avatars.githubusercontent.com/u/900200?v=4',
      githubAppInstallationId: 44109955,
      onboardingCompleted: false,
      onboardingCompletedAt: null,
      copilotEnabled: true,
      defaultAdminEmails: ['platform-sec@fintech-labs.io'],
      resendFromAddress: 'advisories@fintech-labs.io',
      defaultLockfileStrategy: 'RUNNER_LOCKFILE_SYNC',
      defaultEnableCopilotPatchAgent: true,
      defaultCopilotCooldownDays: 30,
      defaultRetentionMonthsAfterFix: 12,
      criticalSlaDays: 14,
      highSlaDays: 30,
      updatedAt: new Date(now - 3 * dayMs).toISOString(),
      updatedByLogin: 'alex-chen-secops',
    });

    // 1. Products (Top-Level Entities)
    const prodPaymentsMitigation: HostingMitigationConfig = {
      environment: 'PRODUCTION',
      networkExposure: 'PUBLIC_INTERNET',
      cloudProvider: 'AWS',
      cloudNativeControls: ['IMDSV2_ENFORCED', 'EGRESS_FIREWALL_LOCKED'],
      wafProvider: 'CLOUDFLARE_ENTERPRISE',
      wafManagedRulesetActive: true,
      runtimeHardening: ['DISTROLESS_READONLY_ROOTFS'],
    };

    const prodIdentityMitigation: HostingMitigationConfig = {
      environment: 'PRODUCTION',
      networkExposure: 'INTERNAL_VPC_ONLY',
      cloudProvider: 'GCP',
      cloudNativeControls: ['PRIVATE_LINK_IAP', 'VPC_SERVICE_CONTROLS'],
      wafProvider: 'GCP_CLOUD_ARMOR',
      wafManagedRulesetActive: true,
      runtimeHardening: ['ZERO_TRUST_MTLS_GATE'],
    };

    const prodDataCloudMitigation: HostingMitigationConfig = {
      environment: 'PRODUCTION',
      networkExposure: 'PUBLIC_INTERNET',
      cloudProvider: 'AZURE',
      cloudNativeControls: ['IMDSV2_ENFORCED'],
      wafProvider: 'NONE',
      wafManagedRulesetActive: false,
      runtimeHardening: [],
    };

    this.products.set('prod-payments', {
      id: 'prod-payments',
      orgLogin: 'acme-sec-org',
      name: 'BlastPay Core Gateway',
      slug: 'blastpay-core',
      description:
        'High-throughput payment orchestration, settlement ledger, and merchant webhook gateway.',
      adminEmails: ['payments-sec@blastsurface.io', 'ciso@blastsurface.io'],
      defaultMitigationConfig: prodPaymentsMitigation,
      defaultMitigationScore: calculateHostingMitigation(prodPaymentsMitigation),
      lockfileStrategy: 'GIT_DB_PACKAGE_JSON_ONLY',
      enableCopilotPatchAgent: true,
      copilotCooldownDays: 30,
      retentionMonthsAfterFix: 6,
      maxRiskScore: 0,
      riskDensity: 0,
      totalDeduplicatedPackages: 0,
      createdAt: new Date(now - 90 * dayMs),
      updatedAt: new Date(now - 1 * dayMs),
    });

    this.products.set('prod-identity', {
      id: 'prod-identity',
      orgLogin: 'acme-sec-org',
      name: 'ZeroTrust Identity Fabric',
      slug: 'zerotrust-identity',
      description:
        'Enterprise SSO, OIDC token broker, SAML federation, and session policy engine.',
      adminEmails: ['iam-leads@blastsurface.io', 'ciso@blastsurface.io'],
      defaultMitigationConfig: prodIdentityMitigation,
      defaultMitigationScore: calculateHostingMitigation(prodIdentityMitigation),
      lockfileStrategy: 'RUNNER_LOCKFILE_SYNC',
      enableCopilotPatchAgent: true,
      copilotCooldownDays: 30,
      retentionMonthsAfterFix: 6,
      maxRiskScore: 0,
      riskDensity: 0,
      totalDeduplicatedPackages: 0,
      createdAt: new Date(now - 90 * dayMs),
      updatedAt: new Date(now - 1 * dayMs),
    });

    this.products.set('prod-analytics', {
      id: 'prod-analytics',
      orgLogin: 'acme-sec-org',
      name: 'Telemetry & Compliance Cloud',
      slug: 'telemetry-cloud',
      description:
        'Real-time SIEM ingestion pipeline, audit archive, and customer compliance reporting engine.',
      adminEmails: ['data-sec@blastsurface.io'],
      defaultMitigationConfig: prodDataCloudMitigation,
      defaultMitigationScore: calculateHostingMitigation(
        prodDataCloudMitigation
      ),
      lockfileStrategy: 'GIT_DB_PACKAGE_JSON_ONLY',
      enableCopilotPatchAgent: true,
      copilotCooldownDays: 30,
      retentionMonthsAfterFix: 6,
      maxRiskScore: 0,
      riskDensity: 0,
      totalDeduplicatedPackages: 0,
      createdAt: new Date(now - 60 * dayMs),
      updatedAt: new Date(now - 2 * dayMs),
    });

    // 2. Repositories (Multiple repos per Product)
    const repos: RepositoryRecord[] = [
      {
        id: 'repo-pay-api',
        orgLogin: 'acme-sec-org',
        githubId: 100101,
        owner: 'acme-sec-org',
        name: 'payments-gateway-api',
        defaultBranch: 'main',
        availableTags: ['v3.2.0', 'v3.1.0', 'v2.4.0'],
        productId: 'prod-payments',
        totalDependencies: 42,
        riskDensity: 0,
        sbomReportStatus: 'COMPLETE',
        sbomReportId: 'sbom-async-9811',
        lastScannedAt: new Date(now - 2 * dayMs),
        lastCommitAt: new Date(now - 3 * dayMs),
      },
      {
        id: 'repo-pay-ledger',
        orgLogin: 'acme-sec-org',
        githubId: 100102,
        owner: 'acme-sec-org',
        name: 'settlement-ledger-worker',
        defaultBranch: 'main',
        availableTags: ['v3.2.0', 'v2.4.0'],
        productId: 'prod-payments',
        totalDependencies: 28,
        riskDensity: 0,
        sbomReportStatus: 'COMPLETE',
        sbomReportId: 'sbom-async-9812',
        lastScannedAt: new Date(now - 5 * dayMs),
        lastCommitAt: new Date(now - 6 * dayMs),
      },
      {
        id: 'repo-id-sso',
        orgLogin: 'acme-sec-org',
        githubId: 100201,
        owner: 'acme-sec-org',
        name: 'identity-sso-broker',
        defaultBranch: 'main',
        availableTags: ['v4.0.1', 'v3.9.0', 'v1.8.2'],
        productId: 'prod-identity',
        totalDependencies: 36,
        riskDensity: 0,
        sbomReportStatus: 'COMPLETE',
        sbomReportId: 'sbom-async-9813',
        lastScannedAt: new Date(now - 8 * dayMs),
        lastCommitAt: new Date(now - 9 * dayMs),
      },
      {
        id: 'repo-id-saml',
        orgLogin: 'acme-sec-org',
        githubId: 100202,
        owner: 'acme-sec-org',
        name: 'saml-xml-parser-service',
        defaultBranch: 'main',
        availableTags: ['v4.0.1', 'v1.8.2'],
        productId: 'prod-identity',
        totalDependencies: 19,
        riskDensity: 0,
        sbomReportStatus: 'COMPLETE',
        sbomReportId: 'sbom-async-9814',
        lastScannedAt: new Date(now - 14 * dayMs),
        lastCommitAt: new Date(now - 15 * dayMs),
      },
      {
        id: 'repo-data-ingest',
        orgLogin: 'acme-sec-org',
        githubId: 100301,
        owner: 'acme-sec-org',
        name: 'telemetry-stream-ingestor',
        defaultBranch: 'main',
        availableTags: ['v2.1.0', 'v2.0.0'],
        productId: 'prod-analytics',
        totalDependencies: 54,
        riskDensity: 0,
        sbomReportStatus: 'COMPLETE',
        sbomReportId: 'sbom-async-9815',
        lastScannedAt: new Date(now - 19 * dayMs),
        lastCommitAt: new Date(now - 21 * dayMs),
      },
    ];
    for (const r of repos) this.repositories.set(r.id, r);

    // 3. Globally Deduplicated Packages (Software & Container Images / Layers)
    const pkgs: PackageRecord[] = [
      {
        id: 'pkg-express-4.18.2',
        ecosystem: 'npm',
        name: 'express',
        version: '4.18.2',
        purl: 'pkg:npm/express@4.18.2',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-xml-crypto-2.1.3',
        ecosystem: 'npm',
        name: 'xml-crypto',
        version: '2.1.3',
        purl: 'pkg:npm/xml-crypto@2.1.3',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-protobufjs-7.2.4',
        ecosystem: 'npm',
        name: 'protobufjs',
        version: '7.2.4',
        purl: 'pkg:npm/protobufjs@7.2.4',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-legacy-soap-1.1.0',
        ecosystem: 'npm',
        name: '@legacy/soap-bridge',
        version: '1.1.0',
        purl: 'pkg:npm/%40legacy/soap-bridge@1.1.0',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-semver-7.3.8',
        ecosystem: 'npm',
        name: 'semver',
        version: '7.3.8',
        purl: 'pkg:npm/semver@7.3.8',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-axios-1.5.0',
        ecosystem: 'npm',
        name: 'axios',
        version: '1.5.0',
        purl: 'pkg:npm/axios@1.5.0',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-jsonwebtoken-8.5.1',
        ecosystem: 'npm',
        name: 'jsonwebtoken',
        version: '8.5.1',
        purl: 'pkg:npm/jsonwebtoken@8.5.1',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      // Transitive Software Packages (nested under express, protobufjs, jsonwebtoken)
      {
        id: 'pkg-body-parser-1.20.2',
        ecosystem: 'npm',
        name: 'body-parser',
        version: '1.20.2',
        purl: 'pkg:npm/body-parser@1.20.2',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-cookie-0.5.0',
        ecosystem: 'npm',
        name: 'cookie',
        version: '0.5.0',
        purl: 'pkg:npm/cookie@0.5.0',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-qs-6.11.0',
        ecosystem: 'npm',
        name: 'qs',
        version: '6.11.0',
        purl: 'pkg:npm/qs@6.11.0',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-long-5.2.3',
        ecosystem: 'npm',
        name: 'long',
        version: '5.2.3',
        purl: 'pkg:npm/long@5.2.3',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-jwa-1.4.1',
        ecosystem: 'npm',
        name: 'jwa',
        version: '1.4.1',
        purl: 'pkg:npm/jwa@1.4.1',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      // Direct Container Base Images
      {
        id: 'pkg-container-node-20',
        ecosystem: 'container',
        name: 'node:20.11-alpine3.19',
        version: '20.11-alpine3.19',
        purl: 'pkg:docker/library/node@20.11-alpine3.19',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-container-golang-1.22',
        ecosystem: 'container',
        name: 'golang:1.22.1-bookworm',
        version: '1.22.1-bookworm',
        purl: 'pkg:docker/library/golang@1.22.1-bookworm',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      // Transitive Container OS Packages (Alpine APK & Debian layers inside base images)
      {
        id: 'pkg-alpine-openssl-3.1.4',
        ecosystem: 'apk',
        name: 'openssl',
        version: '3.1.4-r1',
        purl: 'pkg:apk/alpine/openssl@3.1.4-r1',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-alpine-musl-1.2.4',
        ecosystem: 'apk',
        name: 'musl',
        version: '1.2.4-r2',
        purl: 'pkg:apk/alpine/musl@1.2.4-r2',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-alpine-baselayout-3.4.3',
        ecosystem: 'apk',
        name: 'alpine-baselayout',
        version: '3.4.3-r3',
        purl: 'pkg:apk/alpine/alpine-baselayout@3.4.3-r3',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-alpine-busybox-1.36.1',
        ecosystem: 'apk',
        name: 'busybox',
        version: '1.36.1-r15',
        purl: 'pkg:apk/alpine/busybox@1.36.1-r15',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-deb-glibc-2.36',
        ecosystem: 'deb',
        name: 'glibc',
        version: '2.36-9+deb12u4',
        purl: 'pkg:deb/debian/glibc@2.36-9+deb12u4',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
      {
        id: 'pkg-deb-libssl3-3.0.11',
        ecosystem: 'deb',
        name: 'libssl3',
        version: '3.0.11-1~deb12u2',
        purl: 'pkg:deb/debian/libssl3@3.0.11-1~deb12u2',
        lastOsvSyncedAt: new Date(now - 1 * dayMs),
      },
    ];
    for (const p of pkgs) this.packages.set(p.id, p);

    // 4. Dependency Map (Direct vs Transitive, Software vs Containers)
    const depSeedList: Array<{
      repositoryId: string;
      packageId: string;
      gitRef: string;
      isDirect: boolean;
      manifestPath: string;
      category: DependencyCategory;
      parentPackageId?: string | null;
    }> = [
      // --- repo-pay-api: Software Direct ---
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-express-4.18.2',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-protobufjs-7.2.4',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-axios-1.5.0',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-jsonwebtoken-8.5.1',
        gitRef: 'v2.4.0',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      // repo-pay-api: Software Transitive
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-body-parser-1.20.2',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
        parentPackageId: 'pkg-express-4.18.2',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-cookie-0.5.0',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
        parentPackageId: 'pkg-express-4.18.2',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-qs-6.11.0',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
        parentPackageId: 'pkg-express-4.18.2',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-long-5.2.3',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
        parentPackageId: 'pkg-protobufjs-7.2.4',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-jwa-1.4.1',
        gitRef: 'v2.4.0',
        isDirect: false,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
        parentPackageId: 'pkg-jsonwebtoken-8.5.1',
      },
      // repo-pay-api: Container Direct & Transitive
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-container-node-20',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-alpine-openssl-3.1.4',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-node-20',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-alpine-musl-1.2.4',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-node-20',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-alpine-baselayout-3.4.3',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-node-20',
      },
      {
        repositoryId: 'repo-pay-api',
        packageId: 'pkg-alpine-busybox-1.36.1',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-node-20',
      },

      // --- repo-pay-ledger ---
      {
        repositoryId: 'repo-pay-ledger',
        packageId: 'pkg-protobufjs-7.2.4',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-pay-ledger',
        packageId: 'pkg-long-5.2.3',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
        parentPackageId: 'pkg-protobufjs-7.2.4',
      },
      {
        repositoryId: 'repo-pay-ledger',
        packageId: 'pkg-semver-7.3.8',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-pay-ledger',
        packageId: 'pkg-container-golang-1.22',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
      },
      {
        repositoryId: 'repo-pay-ledger',
        packageId: 'pkg-deb-glibc-2.36',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-golang-1.22',
      },
      {
        repositoryId: 'repo-pay-ledger',
        packageId: 'pkg-deb-libssl3-3.0.11',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-golang-1.22',
      },

      // --- repo-id-sso ---
      {
        repositoryId: 'repo-id-sso',
        packageId: 'pkg-express-4.18.2',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-id-sso',
        packageId: 'pkg-axios-1.5.0',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-id-sso',
        packageId: 'pkg-container-node-20',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
      },
      {
        repositoryId: 'repo-id-sso',
        packageId: 'pkg-alpine-musl-1.2.4',
        gitRef: 'latest',
        isDirect: false,
        manifestPath: 'Dockerfile',
        category: 'CONTAINER',
        parentPackageId: 'pkg-container-node-20',
      },

      // --- repo-id-saml ---
      {
        repositoryId: 'repo-id-saml',
        packageId: 'pkg-xml-crypto-2.1.3',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-id-saml',
        packageId: 'pkg-legacy-soap-1.1.0',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-id-saml',
        packageId: 'pkg-xml-crypto-2.1.3',
        gitRef: 'v1.8.2',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },

      // --- repo-data-ingest ---
      {
        repositoryId: 'repo-data-ingest',
        packageId: 'pkg-protobufjs-7.2.4',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-data-ingest',
        packageId: 'pkg-express-4.18.2',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
      {
        repositoryId: 'repo-data-ingest',
        packageId: 'pkg-semver-7.3.8',
        gitRef: 'latest',
        isDirect: true,
        manifestPath: 'package.json',
        category: 'SOFTWARE',
      },
    ];

    depSeedList.forEach((entry, idx) => {
      const id = `dep-${idx + 1}`;
      this.dependencyMap.set(id, {
        id,
        repositoryId: entry.repositoryId,
        packageId: entry.packageId,
        gitRef: entry.gitRef,
        isDirect: entry.isDirect,
        manifestPath: entry.manifestPath,
        category: entry.category,
        parentPackageId: entry.parentPackageId ?? null,
      });
    });

    // 5. Global CVE Catalog (OSV + FIRST EPSS + CISA KEV)
    const vulns: VulnerabilityRecord[] = [
      {
        id: 'CVE-2023-36665',
        aliases: ['GHSA-h755-8qp9-cq85'],
        summary: 'protobufjs Prototype Pollution Remote Code Execution',
        details:
          'protobufjs prior to 7.2.5 allows untrusted protobuf schema/message inputs to pollute Object.prototype, enabling arbitrary code execution in Node.js services.',
        cvssBaseScore: 9.8,
        attackVector: 'NETWORK',
        epssProbability: 0.942,
        epssPercentile: 0.994,
        inCisaKev: true,
        kevDateAdded: '2024-03-18',
        publishedAt: new Date(now - 120 * dayMs),
        lastEnrichedAt: new Date(now - 1 * 3600 * 1000),
      },
      {
        id: 'CVE-2025-29775',
        aliases: ['GHSA-7r5r-65p2-full'],
        summary: 'xml-crypto SAML Signature Verification Bypass',
        details:
          'Improper XML Canonicalization validation in xml-crypto allows an attacker to forge SAML assertions and bypass authentication controls.',
        cvssBaseScore: 9.1,
        attackVector: 'NETWORK',
        epssProbability: 0.875,
        epssPercentile: 0.988,
        inCisaKev: true,
        kevDateAdded: '2025-05-02',
        publishedAt: new Date(now - 45 * dayMs),
        lastEnrichedAt: new Date(now - 2 * 3600 * 1000),
      },
      {
        id: 'CVE-2024-51999',
        aliases: ['GHSA-soap-xxe-0001'],
        summary: '@legacy/soap-bridge Unauthenticated XXE SSRF (No Upstream Fix)',
        details:
          'External Entity Expansion (XXE) in @legacy/soap-bridge WSDL parser allows server-side request forgery and local file disclosure. Upstream package is abandoned with no fix version.',
        cvssBaseScore: 9.8,
        attackVector: 'NETWORK',
        epssProbability: 0.91,
        epssPercentile: 0.992,
        inCisaKev: true,
        kevDateAdded: '2025-08-19',
        publishedAt: new Date(now - 35 * dayMs),
        lastEnrichedAt: new Date(now - 2 * 3600 * 1000),
      },
      {
        id: 'CVE-2024-29041',
        aliases: ['GHSA-rv95-896h-c2vc'],
        summary: 'Express.js Open Redirect via Malformed Location URL',
        details:
          'Express.js before 4.19.2 allows open redirect attacks via crafted backslashes in res.location() and res.redirect().',
        cvssBaseScore: 6.1,
        attackVector: 'NETWORK',
        epssProbability: 0.31,
        epssPercentile: 0.892,
        inCisaKev: false,
        kevDateAdded: null,
        publishedAt: new Date(now - 75 * dayMs),
        lastEnrichedAt: new Date(now - 2 * 3600 * 1000),
      },
      {
        id: 'CVE-2023-45857',
        aliases: ['GHSA-wf5p-g6vw-rhxx'],
        summary: 'Axios Cross-Site Request Forgery XSRF-TOKEN Header Leakage',
        details:
          'Axios 1.5.0 inadvertently reveals confidential XSRF-TOKEN cookie values to third-party hosts when withCredentials is enabled.',
        cvssBaseScore: 6.5,
        attackVector: 'NETWORK',
        epssProbability: 0.195,
        epssPercentile: 0.84,
        inCisaKev: false,
        kevDateAdded: null,
        publishedAt: new Date(now - 80 * dayMs),
        lastEnrichedAt: new Date(now - 2 * 3600 * 1000),
      },
      {
        id: 'CVE-2022-23529',
        aliases: ['GHSA-27h2-hvpr-p74q'],
        summary: 'jsonwebtoken Unrestricted Key Retrieval RCE (Pinned Release Tag v2.4.0)',
        details:
          'jsonwebtoken <= 8.5.1 allows remote code execution during JWT verification if a crafted secretOrPublicKey object is supplied.',
        cvssBaseScore: 9.6,
        attackVector: 'NETWORK',
        epssProbability: 0.915,
        epssPercentile: 0.991,
        inCisaKev: true,
        kevDateAdded: '2023-02-14',
        publishedAt: new Date(now - 160 * dayMs),
        lastEnrichedAt: new Date(now - 1 * 3600 * 1000),
      },
      {
        id: 'CVE-2024-0727',
        aliases: ['GHSA-j2x7-8rv8-jd8w'],
        summary: 'OpenSSL PKCS12 NULL Pointer Dereference in Container OS Layer',
        details:
          'Parsing of a malformed PKCS12 file or payload in openssl/libcrypto leads to a NULL pointer dereference crash and denial of service in containerized workloads.',
        cvssBaseScore: 7.5,
        attackVector: 'NETWORK',
        epssProbability: 0.42,
        epssPercentile: 0.91,
        inCisaKev: false,
        kevDateAdded: null,
        publishedAt: new Date(now - 60 * dayMs),
        lastEnrichedAt: new Date(now - 1 * 3600 * 1000),
      },
    ];
    for (const v of vulns) this.vulnerabilities.set(v.id, v);

    // 6. PackageVulnerability links
    const pkgVulns: PackageVulnerabilityRecord[] = [
      {
        id: 'pv-1',
        packageId: 'pkg-protobufjs-7.2.4',
        vulnerabilityId: 'CVE-2023-36665',
        fixedVersion: '7.2.5',
        isComplexUpgrade: false,
        releaseNotesUrl: 'https://github.com/protobufjs/protobuf.js/releases/tag/v7.2.5',
      },
      {
        id: 'pv-2',
        packageId: 'pkg-xml-crypto-2.1.3',
        vulnerabilityId: 'CVE-2025-29775',
        fixedVersion: '6.0.0',
        isComplexUpgrade: false,
        releaseNotesUrl: 'https://github.com/node-saml/xml-crypto/releases/tag/v6.0.0',
      },
      {
        id: 'pv-3',
        packageId: 'pkg-legacy-soap-1.1.0',
        vulnerabilityId: 'CVE-2024-51999',
        fixedVersion: null, // No auto-fix available -> triggers GitHub Issue + @copilot
        isComplexUpgrade: true,
        releaseNotesUrl: null,
      },
      {
        id: 'pv-4',
        packageId: 'pkg-express-4.18.2',
        vulnerabilityId: 'CVE-2024-29041',
        fixedVersion: '4.19.2',
        isComplexUpgrade: false,
        releaseNotesUrl: 'https://github.com/expressjs/express/releases/tag/4.19.2',
      },
      {
        id: 'pv-5',
        packageId: 'pkg-axios-1.5.0',
        vulnerabilityId: 'CVE-2023-45857',
        fixedVersion: '1.6.0',
        isComplexUpgrade: false,
        releaseNotesUrl: 'https://github.com/axios/axios/releases/tag/v1.6.0',
      },
      {
        id: 'pv-6',
        packageId: 'pkg-jsonwebtoken-8.5.1',
        vulnerabilityId: 'CVE-2022-23529',
        fixedVersion: '9.0.0',
        isComplexUpgrade: false,
        releaseNotesUrl: 'https://github.com/auth0/node-jsonwebtoken/releases/tag/v9.0.0',
      },
      {
        id: 'pv-7',
        packageId: 'pkg-alpine-openssl-3.1.4',
        vulnerabilityId: 'CVE-2024-0727',
        fixedVersion: '3.1.4-r2',
        isComplexUpgrade: false,
        releaseNotesUrl: 'https://alpinelinux.org/posts/Alpine-3.19.1-released.html',
      },
    ];
    for (const pv of pkgVulns) this.packageVulnerabilities.set(pv.id, pv);

    // 7. Customers & Multi-Environment Deployments (LATEST vs PINNED_TAG)
    const customers: CustomerRecord[] = [
      {
        id: 'cust-hsbc-fin',
        orgLogin: 'acme-sec-org',
        name: 'Meridian Global Banking Corp',
        slug: 'meridian-banking',
        tier: 'ENTERPRISE',
        contactEmails: ['secops@meridianbank.example.com', 'ciso@meridianbank.example.com'],
        maxRiskScore: 0,
        riskDensity: 0,
        activeFindingCount: 0,
        criticalFindingCount: 0,
      },
      {
        id: 'cust-nhs-health',
        orgLogin: 'acme-sec-org',
        name: 'Aegis National Health Systems',
        slug: 'aegis-health',
        tier: 'STRATEGIC',
        contactEmails: ['cyber-assurance@aegishealth.example.org'],
        maxRiskScore: 0,
        riskDensity: 0,
        activeFindingCount: 0,
        criticalFindingCount: 0,
      },
      {
        id: 'cust-nova-retail',
        orgLogin: 'acme-sec-org',
        name: 'NovaCommerce Cloud',
        slug: 'novacommerce',
        tier: 'GROWTH',
        contactEmails: ['devops@novacommerce.example.io'],
        maxRiskScore: 0,
        riskDensity: 0,
        activeFindingCount: 0,
        criticalFindingCount: 0,
      },
    ];
    for (const c of customers) this.customers.set(c.id, c);

    // Deployments across Customers, Products, and Environments (including pinned tag v2.4.0 and STAGING)
    const deployments: Array<{
      id: string;
      customerId: string;
      productId: string;
      environment: DeploymentEnvironment;
      trackingMode: DeploymentTrackingMode;
      pinnedReleaseTag: string | null;
      useProductDefaultMitigations: boolean;
      overrides?: Partial<Omit<HostingMitigationConfig, 'environment'>>;
    }> = [
      {
        id: 'dep-meridian-pay-prod',
        customerId: 'cust-hsbc-fin',
        productId: 'prod-payments',
        environment: 'PRODUCTION',
        trackingMode: 'PINNED_TAG',
        pinnedReleaseTag: 'v2.4.0',
        useProductDefaultMitigations: true,
      },
      {
        id: 'dep-meridian-id-prod',
        customerId: 'cust-hsbc-fin',
        productId: 'prod-identity',
        environment: 'PRODUCTION',
        trackingMode: 'LATEST',
        pinnedReleaseTag: null,
        useProductDefaultMitigations: false,
        overrides: {
          networkExposure: 'AIRGAPPED_PRIVATE_SUBNET',
          cloudProvider: 'AWS',
          cloudNativeControls: ['PRIVATE_LINK_IAP', 'IMDSV2_ENFORCED', 'EGRESS_FIREWALL_LOCKED'],
          wafProvider: 'CLOUDFLARE_ENTERPRISE',
          wafManagedRulesetActive: true,
          runtimeHardening: ['ZERO_TRUST_MTLS_GATE', 'DISTROLESS_READONLY_ROOTFS'],
        },
      },
      {
        id: 'dep-meridian-pay-staging',
        customerId: 'cust-hsbc-fin',
        productId: 'prod-payments',
        environment: 'STAGING', // Non-prod receives 0.0 mitigation credit!
        trackingMode: 'LATEST',
        pinnedReleaseTag: null,
        useProductDefaultMitigations: true,
      },
      {
        id: 'dep-aegis-id-prod',
        customerId: 'cust-nhs-health',
        productId: 'prod-identity',
        environment: 'PRODUCTION',
        trackingMode: 'PINNED_TAG',
        pinnedReleaseTag: 'v1.8.2',
        useProductDefaultMitigations: true,
      },
      {
        id: 'dep-aegis-analytics-prod',
        customerId: 'cust-nhs-health',
        productId: 'prod-analytics',
        environment: 'PRODUCTION',
        trackingMode: 'LATEST',
        pinnedReleaseTag: null,
        useProductDefaultMitigations: true,
      },
      {
        id: 'dep-nova-pay-prod',
        customerId: 'cust-nova-retail',
        productId: 'prod-payments',
        environment: 'PRODUCTION',
        trackingMode: 'LATEST',
        pinnedReleaseTag: null,
        useProductDefaultMitigations: false,
        overrides: {
          networkExposure: 'PUBLIC_INTERNET',
          cloudProvider: 'AWS',
          cloudNativeControls: [],
          wafProvider: 'NONE',
          wafManagedRulesetActive: false,
          runtimeHardening: [],
        },
      },
    ];

    for (const d of deployments) {
      const product = this.products.get(d.productId)!;
      const effectiveConfig = resolveCustomerMitigationConfig(
        product.defaultMitigationConfig,
        d.environment,
        d.overrides ?? null,
        d.useProductDefaultMitigations
      );
      const effectiveScore = calculateHostingMitigation(effectiveConfig);
      this.customerDeployments.set(d.id, {
        id: d.id,
        customerId: d.customerId,
        productId: d.productId,
        environment: d.environment,
        trackingMode: d.trackingMode,
        pinnedReleaseTag: d.pinnedReleaseTag,
        useProductDefaultMitigations: d.useProductDefaultMitigations,
        hostingMitigationConfig: effectiveConfig,
        effectiveMitigationScore: effectiveScore,
        maxRiskScore: 0,
        riskDensity: 0,
      });
    }

    // 8. Generate Initial RepoVulnerabilityFindings from DependencyMap x PackageVulnerability
    let findingCounter = 1;
    for (const dep of this.dependencyMap.values()) {
      const repo = this.repositories.get(dep.repositoryId)!;
      const product = this.products.get(repo.productId)!;
      const matchingPkgVulns = Array.from(
        this.packageVulnerabilities.values()
      ).filter((pv) => pv.packageId === dep.packageId);

      for (const pv of matchingPkgVulns) {
        const vuln = this.vulnerabilities.get(pv.vulnerabilityId)!;
        const id = `finding-${findingCounter++}`;
        const discoveredDaysAgo =
          vuln.id === 'CVE-2023-36665'
            ? 19 // Breaches 14-day Critical SLA!
            : vuln.id === 'CVE-2025-29775'
              ? 16 // Breaches 14-day Critical SLA!
              : vuln.id === 'CVE-2024-51999'
                ? 22 // Breaches 14-day Critical SLA!
                : vuln.id === 'CVE-2024-29041'
                  ? 34 // Breaches 30-day High SLA!
                  : 9;

        const discoveredAt = new Date(now - discoveredDaysAgo * dayMs);

        // Pre-populate structured Copilot True-Risk analysis on one finding to showcase the feature
        const hasCopilotDoc =
          repo.id === 'repo-pay-ledger' && vuln.id === 'CVE-2023-36665';
        const copilotDoc: CopilotStructuredAnalysis | null = hasCopilotDoc
          ? {
              evaluatedAt: new Date(now - 4 * dayMs).toISOString(),
              orgLogin: 'acme-sec-org',
              orgCopilotVerified: true,
              pathsNotUsed: false,
              unusedSymbols: ['protobuf.loadSync'],
              pathNotExposed: true,
              exposureAnalysis:
                'settlement-ledger-worker only parses internal signed Kafka protobuf envelopes from private VPC topics; untrusted external schemas are never passed to Root.fromJSON.',
              mitigatingFactors: [
                'Kafka consumer requires mTLS client certificate',
                'Schema registry enforces static pre-compiled descriptors',
                'Vulnerable dynamic .load() / .fromJSON() paths are not exposed to external ingress',
              ],
              aiRiskModifier: 0.8,
              markdownDocument: `### GitHub Copilot Security Reachability Analysis\n- **Repository:** \`acme-sec-org/settlement-ledger-worker\`\n- **CVE:** \`CVE-2023-36665\` (\`protobufjs@7.2.4\`)\n- **Paths Not Used:** \`protobuf.loadSync\` is never imported.\n- **Path Not Exposed:** \`true\` — Protobuf decoding only processes internal pre-compiled descriptors.\n- **AI Risk Modifier:** \`-0.80\``,
            }
          : null;

        const scoreBreakdown = evaluateRiskScore({
          cvssBaseScore: vuln.cvssBaseScore,
          epssProbability: vuln.epssProbability,
          inCisaKev: vuln.inCisaKev,
          hostingMitigationFactor: product.defaultMitigationScore,
          aiRiskModifier: copilotDoc?.aiRiskModifier ?? 0,
        });

        const { slaDueAt } = calculateSlaDueDate(discoveredAt, {
          riskScore: scoreBreakdown.finalRiskScore,
          cvssBaseScore: vuln.cvssBaseScore,
          inCisaKev: vuln.inCisaKev,
        });

        // Pre-populate automated PR or Issue on critical findings
        const isCriticalTrigger = scoreBreakdown.triggersCriticalThreshold;
        const hasAutoFix = Boolean(pv.fixedVersion && !pv.isComplexUpgrade);

        let status: FindingStatus = 'OPEN';
        let remediationPrNumber: number | null = null;
        let remediationPrUrl: string | null = null;
        let remediationBranch: string | null = null;
        let remediationIssueNumber: number | null = null;
        let remediationIssueUrl: string | null = null;
        let copilotAssignedToIssue = false;

        if (isCriticalTrigger && dep.gitRef === 'latest') {
          if (hasAutoFix) {
            status = 'PR_OPENED';
            remediationPrNumber = 400 + findingCounter;
            remediationBranch = `security/patch-${this.packages.get(dep.packageId)!.name.replace(/^@/, '').replace(/\//g, '-')}-${pv.fixedVersion}`;
            remediationPrUrl = `https://github.com/${repo.owner}/${repo.name}/pull/${remediationPrNumber}`;
          } else {
            status = 'ISSUE_OPENED';
            remediationIssueNumber = 800 + findingCounter;
            remediationIssueUrl = `https://github.com/${repo.owner}/${repo.name}/issues/${remediationIssueNumber}`;
            copilotAssignedToIssue = product.enableCopilotPatchAgent;
          }
        }

        this.findings.set(id, {
          id,
          repositoryId: repo.id,
          packageId: dep.packageId,
          vulnerabilityId: vuln.id,
          gitRef: dep.gitRef,
          riskScore: scoreBreakdown.finalRiskScore,
          baseFormulaScore: scoreBreakdown.rawThreatScore,
          hostingMitigationApplied: scoreBreakdown.hostingMitigationDeduction,
          aiMitigationApplied: scoreBreakdown.aiMitigationDeduction,
          copilotAnalysisDoc: copilotDoc,
          lastCopilotEvaluatedAt: copilotDoc
            ? new Date(copilotDoc.evaluatedAt)
            : null,
          status,
          remediationPrNumber,
          remediationPrUrl,
          remediationBranch,
          remediationIssueNumber,
          remediationIssueUrl,
          copilotAssignedToIssue,
          discoveredAt,
          resolvedAt: null,
          slaDueAt,
        });
      }
    }

    // Add 2 historical PATCHED findings (one recent, one 8 months old for Retention Janitor testing)
    this.findings.set('finding-patched-recent', {
      id: 'finding-patched-recent',
      repositoryId: 'repo-pay-api',
      packageId: 'pkg-semver-7.3.8',
      vulnerabilityId: 'CVE-2024-29041',
      gitRef: 'latest',
      riskScore: 0.0,
      baseFormulaScore: 3.37,
      hostingMitigationApplied: 1.25,
      aiMitigationApplied: 0.0,
      copilotAnalysisDoc: null,
      lastCopilotEvaluatedAt: null,
      status: 'PATCHED',
      remediationPrNumber: 391,
      remediationPrUrl:
        'https://github.com/acme-sec-org/payments-gateway-api/pull/391',
      remediationBranch: 'security/patch-semver-7.5.4',
      remediationIssueNumber: null,
      remediationIssueUrl: null,
      copilotAssignedToIssue: false,
      discoveredAt: new Date(now - 28 * dayMs),
      resolvedAt: new Date(now - 10 * dayMs),
      slaDueAt: new Date(now - 14 * dayMs),
    });

    this.findings.set('finding-patched-stale-8mo', {
      id: 'finding-patched-stale-8mo',
      repositoryId: 'repo-pay-api',
      packageId: 'pkg-axios-1.5.0',
      vulnerabilityId: 'CVE-2023-45857',
      gitRef: 'latest',
      riskScore: 0.0,
      baseFormulaScore: 3.18,
      hostingMitigationApplied: 1.25,
      aiMitigationApplied: 0.0,
      copilotAnalysisDoc: null,
      lastCopilotEvaluatedAt: null,
      status: 'PATCHED',
      remediationPrNumber: 210,
      remediationPrUrl:
        'https://github.com/acme-sec-org/payments-gateway-api/pull/210',
      remediationBranch: 'security/patch-axios-1.6.0',
      remediationIssueNumber: null,
      remediationIssueUrl: null,
      copilotAssignedToIssue: false,
      discoveredAt: new Date(now - 260 * dayMs),
      resolvedAt: new Date(now - 240 * dayMs), // ~8 months ago (> 6 month retention policy)
      slaDueAt: new Date(now - 230 * dayMs),
    });

    // Seed sample governance comment
    this.comments.set('comment-1', {
      id: 'comment-1',
      findingId: 'finding-1',
      author: 'alex.chen@acme-sec.io (ORG_ADMIN)',
      body: 'Cloudflare WAF virtual patching rule #942100 is active in production while PR #402 runs integration tests.',
      createdAt: new Date(now - 2 * dayMs),
    });

    // Seed discoverable GitHub Organization repositories (for User-Delegated GitHub Repo Discovery in UI)
    this.discoveredOrgRepos.set('acme-sec-org', [
      {
        githubId: 100101,
        owner: 'acme-sec-org',
        name: 'payments-gateway-api',
        fullName: 'acme-sec-org/payments-gateway-api',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v3.2.0', 'v3.1.0', 'v2.4.0'],
        onboardedRepositoryId: 'repo-pay-api',
        assignedProductId: 'prod-payments',
        assignedProductName: 'BlastPay Core Gateway',
      },
      {
        githubId: 100102,
        owner: 'acme-sec-org',
        name: 'settlement-ledger-worker',
        fullName: 'acme-sec-org/settlement-ledger-worker',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v3.2.0', 'v2.4.0'],
        onboardedRepositoryId: 'repo-pay-ledger',
        assignedProductId: 'prod-payments',
        assignedProductName: 'BlastPay Core Gateway',
      },
      {
        githubId: 100201,
        owner: 'acme-sec-org',
        name: 'identity-sso-broker',
        fullName: 'acme-sec-org/identity-sso-broker',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v4.0.1', 'v3.9.0', 'v1.8.2'],
        onboardedRepositoryId: 'repo-id-sso',
        assignedProductId: 'prod-identity',
        assignedProductName: 'ZeroTrust Identity Fabric',
      },
      {
        githubId: 100202,
        owner: 'acme-sec-org',
        name: 'saml-xml-parser-service',
        fullName: 'acme-sec-org/saml-xml-parser-service',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v4.0.1', 'v1.8.2'],
        onboardedRepositoryId: 'repo-id-saml',
        assignedProductId: 'prod-identity',
        assignedProductName: 'ZeroTrust Identity Fabric',
      },
      {
        githubId: 100301,
        owner: 'acme-sec-org',
        name: 'telemetry-stream-ingestor',
        fullName: 'acme-sec-org/telemetry-stream-ingestor',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v2.1.0', 'v2.0.0'],
        onboardedRepositoryId: 'repo-data-ingest',
        assignedProductId: 'prod-analytics',
        assignedProductName: 'Telemetry & Compliance Cloud',
      },
      {
        githubId: 100401,
        owner: 'acme-sec-org',
        name: 'fraud-scoring-engine',
        fullName: 'acme-sec-org/fraud-scoring-engine',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v1.4.0', 'v1.3.2'],
        onboardedRepositoryId: null,
        assignedProductId: null,
        assignedProductName: null,
      },
      {
        githubId: 100402,
        owner: 'acme-sec-org',
        name: 'merchant-portal-bff',
        fullName: 'acme-sec-org/merchant-portal-bff',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v2.0.1'],
        onboardedRepositoryId: null,
        assignedProductId: null,
        assignedProductName: null,
      },
    ]);

    this.discoveredOrgRepos.set('fintech-labs-org', [
      {
        githubId: 200101,
        owner: 'fintech-labs-org',
        name: 'core-banking-ledger',
        fullName: 'fintech-labs-org/core-banking-ledger',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v5.1.0', 'v5.0.0'],
        onboardedRepositoryId: null,
        assignedProductId: null,
        assignedProductName: null,
      },
      {
        githubId: 200102,
        owner: 'fintech-labs-org',
        name: 'open-banking-oauth-gateway',
        fullName: 'fintech-labs-org/open-banking-oauth-gateway',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v2.3.0', 'v2.2.1'],
        onboardedRepositoryId: null,
        assignedProductId: null,
        assignedProductName: null,
      },
      {
        githubId: 200103,
        owner: 'fintech-labs-org',
        name: 'iso20022-wire-processor',
        fullName: 'fintech-labs-org/iso20022-wire-processor',
        defaultBranch: 'main',
        private: true,
        availableTags: ['v1.9.0'],
        onboardedRepositoryId: null,
        assignedProductId: null,
        assignedProductName: null,
      },
    ]);
  }
}

export const store = new BlastSurfaceStore();
