export type DeploymentEnvironment = 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';

export type GitHubOrgRole = 'ORG_ADMIN' | 'SECURITY_LEAD' | 'MEMBER';

export interface GitHubOrgMembership {
  githubOrgId: number;
  orgLogin: string;
  displayName: string;
  avatarUrl: string;
  role: GitHubOrgRole;
  copilotEnabled: boolean;
  isPersonalAccount?: boolean;
}

export interface GitHubAuthenticatedUser {
  githubUserId: number;
  login: string;
  displayName: string;
  email: string;
  avatarUrl: string;
  activeOrgLogin: string;
  activeOrgRole: GitHubOrgRole;
  organizations: GitHubOrgMembership[];
  delegatedScopes: string[];
  authenticatedVia: 'GITHUB_APP_USER_TO_SERVER';
  issuedAt: number;
  expiresAt: number;
  isDemoUser?: boolean;
  hasRefreshToken?: boolean;
  refreshTokenExpiresAt?: number;
}

export interface OrganizationConfigDto {
  githubOrgId: number;
  orgLogin: string;
  displayName: string;
  avatarUrl: string;
  githubAppInstallationId: number | null;
  onboardingCompleted: boolean;
  onboardingCompletedAt: string | null;
  copilotEnabled: boolean;
  defaultAdminEmails: string[];
  resendFromAddress: string;
  defaultLockfileStrategy: LockfilePatchStrategy;
  defaultEnableCopilotPatchAgent: boolean;
  defaultCopilotCooldownDays: number;
  defaultRetentionMonthsAfterFix: number;
  criticalSlaDays: number;
  highSlaDays: number;
  updatedAt: string;
  updatedByLogin: string;
}

export interface DiscoveredGitHubRepoDto {
  githubId: number;
  owner: string;
  name: string;
  fullName: string;
  defaultBranch: string;
  private: boolean;
  availableTags: string[];
  onboardedRepositoryId: string | null;
  assignedProductId: string | null;
  assignedProductName: string | null;
}

export type DeploymentTrackingMode = 'LATEST' | 'PINNED_TAG';

export type NetworkExposure =
  | 'PUBLIC_INTERNET'
  | 'INTERNAL_VPC_ONLY'
  | 'AIRGAPPED_PRIVATE_SUBNET';

export type CloudProvider = 'AWS' | 'GCP' | 'AZURE' | 'ON_PREM' | 'NONE';

export type CloudNativeControl =
  | 'PRIVATE_LINK_IAP'
  | 'IMDSV2_ENFORCED'
  | 'EGRESS_FIREWALL_LOCKED'
  | 'VPC_SERVICE_CONTROLS';

export type WafProvider =
  | 'NONE'
  | 'CLOUDFLARE_ENTERPRISE'
  | 'AWS_WAF_MANAGED'
  | 'GCP_CLOUD_ARMOR'
  | 'AKAMAI'
  | 'FASTLY';

export type RuntimeHardeningControl =
  | 'ZERO_TRUST_MTLS_GATE'
  | 'DISTROLESS_READONLY_ROOTFS'
  | 'SECCOMP_APPARMOR_ENFORCED';

export interface HostingMitigationConfig {
  /**
   * Non-production environments ('STAGING' | 'DEVELOPMENT') receive 0.0 mitigation
   * credit because they remain valid attacker entry points.
   */
  environment: DeploymentEnvironment;
  networkExposure: NetworkExposure;
  cloudProvider: CloudProvider;
  cloudNativeControls: CloudNativeControl[];
  wafProvider: WafProvider;
  wafManagedRulesetActive: boolean;
  runtimeHardening: RuntimeHardeningControl[];
}

export type LockfilePatchStrategy =
  | 'GIT_DB_PACKAGE_JSON_ONLY'
  | 'RUNNER_LOCKFILE_SYNC'
  | 'COPILOT_AGENT_ISSUE';

export interface ProductOnboardingConfig {
  name: string;
  slug: string;
  description?: string;
  adminEmails: string[];
  defaultMitigationConfig: HostingMitigationConfig;
  lockfileStrategy: LockfilePatchStrategy;
  enableCopilotPatchAgent: boolean;
  copilotCooldownDays: number;
  retentionMonthsAfterFix: number;
}

export interface CustomerDeploymentConfig {
  customerId: string;
  productId: string;
  environment: DeploymentEnvironment;
  trackingMode: DeploymentTrackingMode;
  pinnedReleaseTag: string | null;
  useProductDefaultMitigations: boolean;
  mitigationOverrides?: Partial<Omit<HostingMitigationConfig, 'environment'>>;
}

export interface CopilotStructuredAnalysis {
  evaluatedAt: string;
  orgLogin: string;
  orgCopilotVerified: boolean;
  pathsNotUsed: boolean;
  unusedSymbols: string[];
  pathNotExposed: boolean;
  exposureAnalysis: string;
  mitigatingFactors: string[];
  aiRiskModifier: number;
  markdownDocument: string;
  patchingRecommendation?: 'PRIORITIZE_IMMEDIATELY' | 'NORMAL_SLA' | 'SAFE_TO_DELAY';
  filesInspected?: string[];
  modelUsed?: string;
}

export interface RiskScoreInput {
  cvssBaseScore: number;
  epssProbability: number;
  inCisaKev: boolean;
  hostingMitigationFactor: number;
  aiRiskModifier?: number;
}

export interface RiskScoreBreakdown {
  cvssComponent: number;
  epssComponent: number;
  cisaKevComponent: number;
  rawThreatScore: number;
  hostingMitigationDeduction: number;
  aiMitigationDeduction: number;
  finalRiskScore: number;
  triggersCriticalThreshold: boolean;
  triggerReason: 'NONE' | 'SCORE_GTE_7' | 'CISA_KEV' | 'SCORE_AND_KEV';
}

export type FindingStatus =
  | 'OPEN'
  | 'PR_OPENED'
  | 'ISSUE_OPENED'
  | 'PATCHED'
  | 'WAIVED';

export type RemediationActionType =
  | 'NONE'
  | 'OPEN_REMEDIATION_PR'
  | 'OPEN_GITHUB_ISSUE';

export interface RemediationDecision {
  shouldRemediate: boolean;
  action: RemediationActionType;
  targetVersion: string | null;
  branchName: string | null;
  assignCopilotAgent: boolean;
  reason: string;
}

export interface SpdxPackageItem {
  SPDXID: string;
  name: string;
  versionInfo?: string;
  downloadLocation?: string;
  externalRefs?: Array<{
    referenceCategory: string;
    referenceType: string;
    referenceLocator: string;
  }>;
}

export interface SpdxRelationshipItem {
  spdxElementId: string;
  relatedSpdxElement: string;
  relationshipType: string;
}

export interface SpdxSbomDocument {
  spdxVersion: string;
  dataLicense: string;
  SPDXID: string;
  name: string;
  creationInfo: {
    created: string;
    creators: string[];
  };
  packages: SpdxPackageItem[];
  relationships?: SpdxRelationshipItem[];
}

export interface ProductRollupSummary {
  productId: string;
  productName: string;
  productSlug: string;
  description: string;
  repositoryCount: number;
  totalDeduplicatedPackages: number;
  activeFindingCount: number;
  criticalFindingCount: number;
  maxRiskScore: number;
  riskDensity: number;
  defaultMitigationScore: number;
  customerDeploymentCount: number;
}

export interface CustomerEnvironmentRiskSummary {
  deploymentId: string;
  customerId: string;
  customerName: string;
  productId: string;
  productName: string;
  environment: DeploymentEnvironment;
  trackingMode: DeploymentTrackingMode;
  pinnedReleaseTag: string | null;
  useProductDefaultMitigations: boolean;
  effectiveMitigationConfig: HostingMitigationConfig;
  effectiveMitigationScore: number;
  maxRiskScore: number;
  riskDensity: number;
  activeFindingCount: number;
  criticalFindingCount: number;
}

export interface CustomerSummaryDto {
  customerId: string;
  name: string;
  slug: string;
  tier: 'ENTERPRISE' | 'STRATEGIC' | 'GROWTH';
  contactEmails: string[];
  /**
   * Maximum active Risk Score across all deployed Products and Environments for this Customer
   */
  maxRiskScore: number;
  riskDensity: number;
  activeFindingCount: number;
  criticalFindingCount: number;
  deployments: CustomerEnvironmentRiskSummary[];
}

export interface CustomerCommPlaceholders {
  patchTimelineWindow: string;
  targetReleaseVersion: string;
  customerNextSteps: string;
  supportContactEmail: string;
}

export interface CustomerConsolidatedCommResult {
  id: string;
  customerId: string;
  customerName: string;
  selectedProductIds: string[];
  selectedProductNames: string[];
  customerMaxRiskScore: number;
  subject: string;
  markdownBody: string;
  placeholders: CustomerCommPlaceholders;
  generatedAt: string;
  sentAt: string | null;
  resendEmailId: string | null;
}

export interface BlastRadiusNode {
  packageId: string;
  packageName: string;
  version: string;
  ecosystem: string;
  dependentRepoCount: number;
  dependentProductCount: number;
  productNames: string[];
  maxRiskScore: number;
  maxCvssScore: number;
  inCisaKev: boolean;
  cveIds: string[];
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface VelocityWeekPoint {
  weekLabel: string;
  weekStartIso: string;
  newDiscoveredCount: number;
  patchedResolvedCount: number;
  netOpenCriticalCount: number;
}

export interface HotspotPoint {
  id: string;
  entityType: 'PRODUCT' | 'REPOSITORY';
  name: string;
  productId: string;
  productName: string;
  daysSinceLastScanOrCommit: number;
  riskDensity: number;
  totalDependencies: number;
  activeFindingCount: number;
  criticalFindingCount: number;
  maxRiskScore: number;
}

export interface SlaBreachItem {
  findingId: string;
  cveId: string;
  packageName: string;
  packageVersion: string;
  fixedVersion: string | null;
  repositoryFullName: string;
  productId: string;
  productName: string;
  severity: 'CRITICAL' | 'HIGH';
  riskScore: number;
  inCisaKev: boolean;
  epssProbability: number;
  discoveredAt: string;
  slaDueAt: string;
  daysOpen: number;
  daysOverdue: number;
  isBreached: boolean;
  status: FindingStatus;
  remediationPrUrl: string | null;
  remediationIssueUrl: string | null;
}

export interface CveProductExposure {
  cveId: string;
  summary: string;
  cvssBaseScore: number;
  epssProbability: number;
  epssPercentile: number;
  inCisaKev: boolean;
  kevDateAdded: string | null;
  affectedProducts: Array<{
    productId: string;
    productName: string;
    productMaxRiskScore: number;
    affectedCustomers: Array<{
      customerId: string;
      customerName: string;
      environment: DeploymentEnvironment;
      trackingRef: string;
      customerRiskScore: number;
    }>;
    repositories: Array<{
      findingId: string;
      repositoryId: string;
      repoFullName: string;
      gitRef: string;
      packageName: string;
      currentVersion: string;
      fixedVersion: string | null;
      riskScore: number;
      status: FindingStatus;
      remediationPrUrl: string | null;
      remediationIssueUrl: string | null;
      hasActiveWaiver: boolean;
      copilotEvaluated: boolean;
    }>;
  }>;
}

export type DependencyCategory = 'SOFTWARE' | 'CONTAINER';

export interface DependencyTreeFinding {
  id: string;
  vulnerabilityId: string;
  summary: string;
  cvssBaseScore: number;
  epssProbability: number;
  inCisaKev: boolean;
  riskScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: FindingStatus;
  fixedVersion: string | null;
  remediationPrUrl: string | null;
  remediationIssueUrl: string | null;
}

export interface DependencyTreeNode {
  id: string;
  packageId: string;
  name: string;
  version: string;
  ecosystem: string;
  purl: string;
  category: DependencyCategory;
  isDirect: boolean;
  manifestPath: string;
  repositoryId: string;
  repositoryName: string;
  parentPackageId: string | null;
  transitiveCount: number;
  vulnerabilityCount: number;
  maxRiskScore: number;
  findings: DependencyTreeFinding[];
  children: DependencyTreeNode[];
}

export interface ProductDependencyTreeResponse {
  productId: string;
  productName: string;
  productSlug: string;
  description: string;
  repositories: Array<{ id: string; name: string; fullName: string }>;
  stats: {
    totalDirectSoftware: number;
    totalTransitiveSoftware: number;
    totalDirectContainers: number;
    totalTransitiveContainers: number;
    vulnerableSoftwareCount: number;
    vulnerableContainerCount: number;
    criticalFindingsCount: number;
  };
  softwareTree: DependencyTreeNode[];
  containerTree: DependencyTreeNode[];
}

export interface GlobalFeedSettingsDto {
  osvEnabled: boolean;
  osvApiBaseUrl: string;
  epssEnabled: boolean;
  epssApiBaseUrl: string;
  cisaKevEnabled: boolean;
  cisaKevFeedUrl: string;
  syncIntervalHours: number;
  updatedAt: string;
}

export type FeedSourceSyncStatus = 'OK' | 'SKIPPED' | 'ERROR';

export interface GlobalFeedSyncLogDto {
  id: string;
  syncedAt: string;
  trigger: 'MANUAL' | 'SCHEDULED' | 'STARTUP';
  durationMs: number;
  osvStatus: FeedSourceSyncStatus;
  osvMessage: string;
  epssStatus: FeedSourceSyncStatus;
  epssMessage: string;
  kevStatus: FeedSourceSyncStatus;
  kevMessage: string;
  uniquePackagesQueried: number;
  uniqueCvesQueried: number;
  newVulnerabilitiesAdded: number;
  newFindingsDiscovered: number;
}

export interface GlobalFeedStatusResponse {
  settings: GlobalFeedSettingsDto;
  metrics: {
    osvBatchCalls: number;
    epssBatchCalls: number;
    kevSyncCalls: number;
    lastGlobalFeedSyncAt: string;
    uniqueGlobalPackagesCount: number;
    uniqueGlobalCvesCount: number;
    cisaKevCount: number;
  };
  syncHistory: GlobalFeedSyncLogDto[];
}

export interface GlobalVulnerabilitySearchItemDto {
  id: string;
  aliases: string[];
  summary: string;
  details: string;
  cvssBaseScore: number;
  attackVector: string;
  epssProbability: number;
  epssPercentile: number;
  inCisaKev: boolean;
  kevDateAdded: string | null;
  publishedAt: string;
  lastEnrichedAt: string;
  affectedPackages: Array<{
    packageId: string;
    ecosystem: string;
    name: string;
    version: string;
    fixedVersion: string | null;
    isComplexUpgrade: boolean;
  }>;
  orgFindingsCount: number;
  affectedRepositoryNames: string[];
}

export interface GlobalVulnerabilitySearchResponse {
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  items: GlobalVulnerabilitySearchItemDto[];
}
