import type {
  BlastRadiusNode,
  CopilotStructuredAnalysis,
  CustomerCommPlaceholders,
  CustomerConsolidatedCommResult,
  CustomerSummaryDto,
  CveProductExposure,
  DependencyCategory,
  DependencyTreeFinding,
  DependencyTreeNode,
  DeploymentEnvironment,
  DeploymentTrackingMode,
  DiscoveredGitHubRepoDto,
  GitHubAuthenticatedUser,
  GitHubOrgRole,
  GlobalFeedSettingsDto,
  GlobalFeedStatusResponse,
  GlobalFeedSyncLogDto,
  GlobalVulnerabilitySearchItemDto,
  GlobalVulnerabilitySearchResponse,
  HostingMitigationConfig,
  HotspotPoint,
  LockfilePatchStrategy,
  OrganizationConfigDto,
  ProductDependencyTreeResponse,
  ProductRollupSummary,
  SlaBreachItem,
  VelocityWeekPoint,
} from '../../../packages/shared/src/index.ts';

export type {
  DependencyCategory,
  DependencyTreeFinding,
  DependencyTreeNode,
  ProductDependencyTreeResponse,
};

export interface ProductDto {
  id: string;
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
}

export interface RepositoryDto {
  id: string;
  githubId: number;
  owner: string;
  name: string;
  defaultBranch: string;
  availableTags: string[];
  productId: string;
  totalDependencies: number;
  riskDensity: number;
  sbomReportStatus: string;
  sbomReportId: string | null;
  lastScannedAt: string;
  lastCommitAt: string;
}

export interface DashboardOverviewResponse {
  currentUser: GitHubAuthenticatedUser;
  isGitHubAppConfigured?: boolean;
  gitHubAppId?: string | null;
  demoModeEnabled?: boolean;
  organizationConfig: OrganizationConfigDto;
  discoveredRepositories: DiscoveredGitHubRepoDto[];
  orgCopilotEnabled: boolean;
  feedMetrics: {
    osvBatchCalls: number;
    epssBatchCalls: number;
    kevSyncCalls: number;
    lastGlobalFeedSyncAt: string;
    uniqueGlobalPackagesCount: number;
    uniqueGlobalCvesCount: number;
  };
  products: ProductDto[];
  productRollups: ProductRollupSummary[];
  repositories: RepositoryDto[];
  customers: CustomerSummaryDto[];
  blastRadius: BlastRadiusNode[];
  velocity: VelocityWeekPoint[];
  productHotspots: HotspotPoint[];
  repositoryHotspots: HotspotPoint[];
  slaBreaches: SlaBreachItem[];
  cveFirstView: CveProductExposure[];
  productDependencyTree?: ProductDependencyTreeResponse | null;
  customerCommsHistory: CustomerConsolidatedCommResult[];
  recentNotifications: Array<{
    id: string;
    productId: string | null;
    customerId: string | null;
    findingId: string | null;
    eventType: string;
    recipients: string[];
    subject: string;
    resendEmailId: string;
    deliveredAt: string;
  }>;
}

export interface FindingDetailResponse {
  finding: {
    id: string;
    repositoryId: string;
    packageId: string;
    vulnerabilityId: string;
    gitRef: string;
    riskScore: number;
    baseFormulaScore: number;
    hostingMitigationApplied: number;
    aiMitigationApplied: number;
    copilotAnalysisDoc: CopilotStructuredAnalysis | null;
    lastCopilotEvaluatedAt: string | null;
    status: string;
    remediationPrNumber: number | null;
    remediationPrUrl: string | null;
    remediationBranch: string | null;
    remediationIssueNumber: number | null;
    remediationIssueUrl: string | null;
    copilotAssignedToIssue: boolean;
    discoveredAt: string;
    slaDueAt: string;
  };
  repository: RepositoryDto;
  product: ProductDto;
  package: {
    id: string;
    name: string;
    version: string;
    ecosystem: string;
    purl: string;
  };
  vulnerability: {
    id: string;
    summary: string;
    details: string;
    cvssBaseScore: number;
    attackVector: string;
    epssProbability: number;
    epssPercentile: number;
    inCisaKev: boolean;
    kevDateAdded: string | null;
  };
  packageVulnerability: {
    fixedVersion: string | null;
    isComplexUpgrade: boolean;
    releaseNotesUrl: string | null;
  } | null;
  comments: Array<{
    id: string;
    author: string;
    body: string;
    createdAt: string;
  }>;
  waivers: Array<{
    id: string;
    approvedBy: string;
    reason: string;
    expiresAt: string;
    active: boolean;
  }>;
}

const API_BASE = '/api';

export interface AuthErrorInfo {
  message: string;
  code?: string;
  authRequired?: boolean;
  loginUrl?: string;
}

export type AuthRequiredListener = (info: AuthErrorInfo) => void;

const authRequiredListeners = new Set<AuthRequiredListener>();

export function onAuthRequired(listener: AuthRequiredListener): () => void {
  authRequiredListeners.add(listener);
  return () => {
    authRequiredListeners.delete(listener);
  };
}

function notifyAuthRequired(info: AuthErrorInfo) {
  for (const listener of authRequiredListeners) {
    try {
      listener(info);
    } catch {
      // ignore
    }
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (res.status === 401) {
    let errData: {
      error?: string;
      code?: string;
      authRequired?: boolean;
      loginUrl?: string;
    } = {};
    try {
      errData = await res.json();
    } catch {
      // ignore
    }
    notifyAuthRequired({
      message:
        errData.error ||
        'Your GitHub session has expired. Please sign in again.',
      code: errData.code,
      authRequired: true,
      loginUrl: errData.loginUrl || '/api/auth/github/login',
    });
    throw new Error(errData.error || `Authentication required (status 401)`);
  }

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data as T;
}

export const api = {
  onAuthRequired(listener: AuthRequiredListener) {
    return onAuthRequired(listener);
  },

  refreshToken(): Promise<{ authenticated: boolean; user: GitHubAuthenticatedUser }> {
    return requestJson(`${API_BASE}/auth/refresh`, { method: 'POST' });
  },

  getAuthStatus(): Promise<{
    isGitHubAppConfigured: boolean;
    gitHubAppId: string | null;
    isDemoUser: boolean;
    hasRefreshToken: boolean;
    expiresInSeconds: number;
    user: GitHubAuthenticatedUser;
  }> {
    return requestJson(`${API_BASE}/auth/status`);
  },

  getOverview(productId?: string): Promise<DashboardOverviewResponse> {
    const query = productId ? `?productId=${encodeURIComponent(productId)}` : '';
    return requestJson<DashboardOverviewResponse>(
      `${API_BASE}/dashboard/overview${query}`
    );
  },

  getFindingDetail(findingId: string): Promise<FindingDetailResponse> {
    return requestJson<FindingDetailResponse>(
      `${API_BASE}/findings/${encodeURIComponent(findingId)}`
    );
  },

  triggerManualCopilotAnalysis(findingId: string): Promise<{
    analysis: CopilotStructuredAnalysis;
  }> {
    return requestJson(`${API_BASE}/findings/${encodeURIComponent(findingId)}/analyze-copilot`, {
      method: 'POST',
      body: JSON.stringify({ manualInvocation: true }),
    });
  },

  triggerRemediation(findingId: string): Promise<{
    triggered: boolean;
    action: string;
    prUrl: string | null;
    issueUrl: string | null;
    gitOperationsLog: string[];
  }> {
    return requestJson(`${API_BASE}/findings/${encodeURIComponent(findingId)}/remediate`, {
      method: 'POST',
    });
  },

  addComment(findingId: string, author: string, body: string) {
    return requestJson(`${API_BASE}/findings/${encodeURIComponent(findingId)}/comments`, {
      method: 'POST',
      body: JSON.stringify({ author, body }),
    });
  },

  addWaiver(
    findingId: string,
    approvedBy: string,
    reason: string,
    durationDays: number
  ) {
    return requestJson(`${API_BASE}/findings/${encodeURIComponent(findingId)}/waivers`, {
      method: 'POST',
      body: JSON.stringify({ approvedBy, reason, durationDays }),
    });
  },

  updateProductConfig(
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
    return requestJson(`${API_BASE}/products/${encodeURIComponent(productId)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    });
  },

  getProductDependencyTree(productId: string): Promise<ProductDependencyTreeResponse> {
    return requestJson(`${API_BASE}/products/${encodeURIComponent(productId)}/dependency-tree`);
  },

  updateCustomerDeployment(
    deploymentId: string,
    patch: {
      environment?: DeploymentEnvironment;
      trackingMode?: DeploymentTrackingMode;
      pinnedReleaseTag?: string | null;
      useProductDefaultMitigations?: boolean;
      hostingMitigationConfig?: HostingMitigationConfig;
    }
  ) {
    return requestJson(
      `${API_BASE}/customer-deployments/${encodeURIComponent(deploymentId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      }
    );
  },

  generateCustomerComm(params: {
    customerId: string;
    productIds: string[];
    placeholders?: Partial<CustomerCommPlaceholders>;
    sendViaResend?: boolean;
    customMarkdownBody?: string;
  }): Promise<CustomerConsolidatedCommResult> {
    return requestJson(
      `${API_BASE}/customers/${encodeURIComponent(params.customerId)}/consolidated-comm`,
      {
        method: 'POST',
        body: JSON.stringify(params),
      }
    );
  },

  triggerAsyncSbomScan(repositoryId: string, gitRef = 'latest') {
    return requestJson(`${API_BASE}/workers/sbom-scan`, {
      method: 'POST',
      body: JSON.stringify({ repositoryId, gitRef }),
    });
  },

  scanProductSbom(productId: string) {
    return requestJson<{
      productId: string;
      scannedRepositoriesCount: number;
      dependencyTree: ProductDependencyTreeResponse;
    }>(`${API_BASE}/products/${encodeURIComponent(productId)}/scan-sbom`, {
      method: 'POST',
    });
  },

  triggerGlobalFeedsSync() {
    return requestJson<{
      uniquePackagesQueriedInSingleOsvBatch: number;
      uniqueCvesQueriedInSingleEpssBatch: number;
      cisaKevCatalogChecked: boolean;
      newFindingsDiscoveredCount: number;
      newVulnerabilitiesAddedCount: number;
      syncLog: GlobalFeedSyncLogDto;
    }>(`${API_BASE}/workers/sync-feeds`, {
      method: 'POST',
      body: JSON.stringify({}),
    });
  },

  getGlobalFeedStatus() {
    return requestJson<GlobalFeedStatusResponse>(`${API_BASE}/global-feeds`);
  },

  updateGlobalFeedSettings(patch: Partial<GlobalFeedSettingsDto>) {
    return requestJson<GlobalFeedStatusResponse>(
      `${API_BASE}/global-feeds/settings`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      }
    );
  },

  searchGlobalVulnerabilities(params: {
    q?: string;
    inCisaKev?: boolean;
    minCvss?: number;
    minEpss?: number;
    ecosystem?: string;
    page?: number;
    pageSize?: number;
  }) {
    const qs = new URLSearchParams();
    if (params.q) qs.set('q', params.q);
    if (params.inCisaKev) qs.set('inCisaKev', 'true');
    if (typeof params.minCvss === 'number' && params.minCvss > 0) {
      qs.set('minCvss', String(params.minCvss));
    }
    if (typeof params.minEpss === 'number' && params.minEpss > 0) {
      qs.set('minEpss', String(params.minEpss));
    }
    if (params.ecosystem) qs.set('ecosystem', params.ecosystem);
    if (params.page) qs.set('page', String(params.page));
    if (params.pageSize) qs.set('pageSize', String(params.pageSize));
    const queryStr = qs.toString();
    return requestJson<GlobalVulnerabilitySearchResponse>(
      `${API_BASE}/vulnerabilities/search${queryStr ? `?${queryStr}` : ''}`
    );
  },

  lookupLiveOsvVulnerability(id: string) {
    return requestJson<{ item: GlobalVulnerabilitySearchItemDto }>(
      `${API_BASE}/vulnerabilities/lookup?id=${encodeURIComponent(id)}`
    );
  },

  triggerRetentionCleanup() {
    return requestJson<{
      purgedFindingsCount: number;
      purgedFindingIds: string[];
    }>(`${API_BASE}/workers/retention-cleanup`, {
      method: 'POST',
    });
  },

  toggleOrgCopilot(enabled: boolean) {
    return requestJson<{ orgCopilotEnabled: boolean }>(
      `${API_BASE}/settings/org-copilot`,
      {
        method: 'POST',
        body: JSON.stringify({ enabled }),
      }
    );
  },

  switchGitHubOrg(orgLogin: string) {
    return requestJson<{
      user: GitHubAuthenticatedUser;
      organizationConfig: OrganizationConfigDto;
    }>(`${API_BASE}/auth/switch-org`, {
      method: 'POST',
      body: JSON.stringify({ orgLogin }),
    });
  },

  switchGitHubRole(role: GitHubOrgRole) {
    return requestJson<{ user: GitHubAuthenticatedUser }>(
      `${API_BASE}/auth/switch-role`,
      {
        method: 'POST',
        body: JSON.stringify({ role }),
      }
    );
  },

  updateOrgConfig(patch: Partial<OrganizationConfigDto>) {
    return requestJson<{ organizationConfig: OrganizationConfigDto }>(
      `${API_BASE}/org-config`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      }
    );
  },

  discoverOrgReposWithUserToken() {
    return requestJson<{
      orgLogin: string;
      authenticatedAsUser: string;
      delegatedTokenUsed: boolean;
      discoveredAt: string;
      repositories: DiscoveredGitHubRepoDto[];
    }>(`${API_BASE}/org-config/discover-repos`, {
      method: 'POST',
    });
  },

  createProduct(payload: {
    name: string;
    slug?: string;
    description?: string;
    adminEmails?: string[];
    defaultMitigationConfig?: HostingMitigationConfig;
    lockfileStrategy?: LockfilePatchStrategy;
    enableCopilotPatchAgent?: boolean;
    copilotCooldownDays?: number;
    retentionMonthsAfterFix?: number;
  }) {
    return requestJson<ProductDto>(`${API_BASE}/products`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  assignRepositoryToProduct(payload: {
    githubId: number;
    name?: string;
    productId: string;
  }) {
    return requestJson<RepositoryDto>(
      `${API_BASE}/repositories/assign-product`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    );
  },

  createCustomerAndDeployment(payload: {
    customerName: string;
    tier?: 'ENTERPRISE' | 'STRATEGIC' | 'GROWTH';
    contactEmails: string[];
    productId: string;
    environment: DeploymentEnvironment;
    trackingMode: DeploymentTrackingMode;
    pinnedReleaseTag?: string | null;
    useProductDefaultMitigations?: boolean;
  }) {
    return requestJson(`${API_BASE}/customer-deployments`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  completeOrgOnboarding() {
    return requestJson<{ organizationConfig: OrganizationConfigDto }>(
      `${API_BASE}/org-config/complete-onboarding`,
      {
        method: 'POST',
      }
    );
  },

  switchToDemo() {
    return requestJson<{
      authenticated: boolean;
      isDemoUser: boolean;
      user: GitHubAuthenticatedUser;
    }>(`${API_BASE}/auth/demo-login`, {
      method: 'POST',
    });
  },

  logout() {
    return requestJson<{ loggedOut: boolean }>(`${API_BASE}/auth/logout`, {
      method: 'POST',
    });
  },
};
