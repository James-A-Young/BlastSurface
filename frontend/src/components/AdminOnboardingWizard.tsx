import React, { useState, useMemo } from 'react';
import type {
  CloudProvider,
  CustomerSummaryDto,
  DeploymentEnvironment,
  DeploymentTrackingMode,
  DiscoveredGitHubRepoDto,
  GitHubAuthenticatedUser,
  LockfilePatchStrategy,
  NetworkExposure,
  OrganizationConfigDto,
  WafProvider,
} from '../../../packages/shared/src/index.ts';
import { api, type ProductDto } from '../api/client.ts';

interface AdminOnboardingWizardProps {
  currentUser: GitHubAuthenticatedUser;
  orgConfig: OrganizationConfigDto;
  discoveredRepos: DiscoveredGitHubRepoDto[];
  products: ProductDto[];
  customers: CustomerSummaryDto[];
  onUpdated: () => Promise<void>;
  onComplete: () => void;
}

export const AdminOnboardingWizard: React.FC<AdminOnboardingWizardProps> = ({
  currentUser,
  orgConfig,
  discoveredRepos,
  products,
  customers,
  onUpdated,
  onComplete,
}) => {
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [banner, setBanner] = useState<string | null>(null);

  const canConfigure =
    currentUser.activeOrgRole === 'ORG_ADMIN' ||
    currentUser.activeOrgRole === 'SECURITY_LEAD';

  // Step 1 state: Shared Org Policies
  const [adminEmails, setAdminEmails] = useState(
    orgConfig.defaultAdminEmails.join(', ')
  );
  const [resendFrom, setResendFrom] = useState(orgConfig.resendFromAddress);
  const [lockfileStrategy, setLockfileStrategy] =
    useState<LockfilePatchStrategy>(orgConfig.defaultLockfileStrategy);
  const [copilotCooldownDays, setCopilotCooldownDays] = useState(
    orgConfig.defaultCopilotCooldownDays
  );
  const [retentionMonths, setRetentionMonths] = useState(
    orgConfig.defaultRetentionMonthsAfterFix
  );

  // Step 2 state: Create Top-Level Product
  const [productName, setProductName] = useState('');
  const [productDesc, setProductDesc] = useState('');
  const [prodNetwork, setProdNetwork] =
    useState<NetworkExposure>('PUBLIC_INTERNET');
  const [prodCloud, setProdCloud] = useState<CloudProvider>('AWS');
  const [prodWaf, setProdWaf] = useState<WafProvider>('CLOUDFLARE_ENTERPRISE');

  // Step 3 state: Search, Filter & Pagination for Discovered Repos
  const [repoSearchQuery, setRepoSearchQuery] = useState('');
  const [repoFilterStatus, setRepoFilterStatus] = useState<
    'ALL' | 'UNASSIGNED' | 'ASSIGNED'
  >('ALL');
  const [repoPage, setRepoPage] = useState(1);
  const [repoPageSize, setRepoPageSize] = useState(6);

  const filteredDiscoveredRepos = useMemo(() => {
    return discoveredRepos.filter((repo) => {
      const displayName =
        repo.fullName ||
        (repo.owner ? `${repo.owner}/${repo.name}` : repo.name);
      const matchesSearch =
        !repoSearchQuery.trim() ||
        displayName.toLowerCase().includes(repoSearchQuery.toLowerCase()) ||
        repo.name.toLowerCase().includes(repoSearchQuery.toLowerCase()) ||
        (repo.availableTags &&
          repo.availableTags.some((t) =>
            t.toLowerCase().includes(repoSearchQuery.toLowerCase())
          ));

      if (!matchesSearch) return false;

      if (repoFilterStatus === 'UNASSIGNED') {
        return !repo.assignedProductId && !repo.onboardedRepositoryId;
      }
      if (repoFilterStatus === 'ASSIGNED') {
        return Boolean(repo.assignedProductId || repo.onboardedRepositoryId);
      }
      return true;
    });
  }, [discoveredRepos, repoSearchQuery, repoFilterStatus]);

  const totalRepoPages = Math.max(
    1,
    Math.ceil(filteredDiscoveredRepos.length / repoPageSize)
  );
  const currentSafeRepoPage = Math.min(repoPage, totalRepoPages);
  const paginatedRepos = filteredDiscoveredRepos.slice(
    (currentSafeRepoPage - 1) * repoPageSize,
    currentSafeRepoPage * repoPageSize
  );

  // Step 4 state: Create Customer & Environment Deployment
  const [customerName, setCustomerName] = useState('');
  const [customerEmails, setCustomerEmails] = useState('');
  const [customerTier, setCustomerTier] = useState<
    'ENTERPRISE' | 'STRATEGIC' | 'GROWTH'
  >('ENTERPRISE');
  const [selectedProdId, setSelectedProdId] = useState(
    products[0]?.id ?? 'prod-payments'
  );
  const [depEnv, setDepEnv] = useState<DeploymentEnvironment>('PRODUCTION');
  const [trackingMode, setTrackingMode] =
    useState<DeploymentTrackingMode>('LATEST');
  const [pinnedTag, setPinnedTag] = useState('v2.4.0');

  const handleSaveStep1 = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canConfigure) return;
    await api.updateOrgConfig({
      defaultAdminEmails: adminEmails
        .split(',')
        .map((s: string) => s.trim())
        .filter(Boolean),
      resendFromAddress: resendFrom,
      defaultLockfileStrategy: lockfileStrategy,
      defaultCopilotCooldownDays: Number(copilotCooldownDays),
      defaultRetentionMonthsAfterFix: Number(retentionMonths),
    });
    await onUpdated();
    setBanner(
      `Step 1 saved: Organization policies configured for @${orgConfig.orgLogin}.`
    );
    setStep(2);
  };

  const handleAddProductStep2 = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canConfigure || !productName.trim()) return;
    const created = await api.createProduct({
      name: productName.trim(),
      description: productDesc.trim() || undefined,
      defaultMitigationConfig: {
        environment: 'PRODUCTION',
        networkExposure: prodNetwork,
        cloudProvider: prodCloud,
        cloudNativeControls: ['IMDSV2_ENFORCED', 'EGRESS_FIREWALL_LOCKED'],
        wafProvider: prodWaf,
        wafManagedRulesetActive: prodWaf !== 'NONE',
        runtimeHardening: ['DISTROLESS_READONLY_ROOTFS'],
      },
    });
    setProductName('');
    setProductDesc('');
    setSelectedProdId(created.id);
    await onUpdated();
    setBanner(
      `Created top-level Product '${created.name}' with default Hosting Mitigation score -${created.defaultMitigationScore.toFixed(2)}.`
    );
  };

  const handleDiscoverReposStep3 = async () => {
    if (!canConfigure) return;
    const res = await api.discoverOrgReposWithUserToken();
    await onUpdated();
    setBanner(
      `Discovered ${res.repositories.length} repositories in @${res.orgLogin} using @${res.authenticatedAsUser}'s GitHub access.`
    );
  };

  const handleAssignRepoStep3 = async (
    repo: DiscoveredGitHubRepoDto,
    productId: string
  ) => {
    if (!canConfigure || !productId) return;
    await api.assignRepositoryToProduct({
      githubId: repo.githubId,
      name: repo.name,
      productId,
    });
    await onUpdated();
    setBanner(
      `Onboarded '${repo.fullName}' into Product and triggered async SPDX SBOM scan.`
    );
  };

  const handleAddCustomerEnvStep4 = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canConfigure || !customerName.trim() || !selectedProdId) return;
    await api.createCustomerAndDeployment({
      customerName: customerName.trim(),
      tier: customerTier,
      contactEmails: customerEmails
        .split(',')
        .map((s: string) => s.trim())
        .filter(Boolean),
      productId: selectedProdId,
      environment: depEnv,
      trackingMode,
      pinnedReleaseTag: trackingMode === 'PINNED_TAG' ? pinnedTag : null,
      useProductDefaultMitigations: true,
    });
    setCustomerName('');
    setCustomerEmails('');
    await onUpdated();
    setBanner(
      `Added Customer '${customerName.trim()}' (${depEnv} • ${trackingMode === 'PINNED_TAG' ? pinnedTag : 'LATEST'}).`
    );
  };

  const handleFinishOnboarding = async () => {
    if (!canConfigure) return;
    await api.completeOrgOnboarding();
    await onUpdated();
    onComplete();
  };

  return (
    <div
      data-testid="admin-onboarding-wizard"
      className="bg-slate-900/95 border border-indigo-500/40 rounded-2xl p-5 space-y-5 text-xs text-slate-200 shadow-xl"
    >
      {/* Wizard Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-indigo-600 text-white font-bold text-[10px] uppercase tracking-wider">
              First-Use Admin Onboarding Wizard
            </span>
            <span className="font-mono text-indigo-300 font-semibold">
              @{orgConfig.orgLogin}
            </span>
          </div>
          <h2 className="text-base font-bold text-white mt-1">
            Setup Products, GitHub Repositories & Customer Environments for @
            {orgConfig.orgLogin}
          </h2>
          <p className="text-slate-300">
            {currentUser.isDemoUser ? (
              <>
                Running in <span className="text-amber-200 font-bold">Demo Mode</span> as{' '}
                <span className="font-mono text-indigo-200 font-semibold">
                  @{currentUser.login}
                </span>
                . Configuration is scoped to <b className="text-white">@{orgConfig.orgLogin}</b>.
              </>
            ) : (
              <>
                Logged in via GitHub as{' '}
                <span className="font-mono text-emerald-300 font-bold">
                  @{currentUser.login}
                </span>
                . Configuration is shared with all members of{' '}
                <b className="text-white">@{orgConfig.orgLogin}</b>.
              </>
            )}
          </p>
        </div>

        <button
          type="button"
          onClick={onComplete}
          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold border border-slate-700"
        >
          Close Wizard
        </button>
      </div>

      {/* Stepper Indicator */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
        {(
          [
            [1, '1. Org & GitHub App Policy'],
            [2, '2. Setup Products & Mitigations'],
            [3, '3. Discover & Map Org Repos'],
            [4, '4. Customers & Environments'],
          ] as const
        ).map(([num, label]) => (
          <button
            key={num}
            type="button"
            data-testid={`onboarding-step-${num}-btn`}
            onClick={() => setStep(num)}
            className={`p-2.5 rounded-xl border text-left font-bold transition ${
              step === num
                ? 'bg-indigo-950 border-indigo-400 text-indigo-100 shadow-sm'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:text-white'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {banner && (
        <div
          data-testid="onboarding-wizard-banner"
          className="p-3 rounded-xl bg-emerald-950/60 border border-emerald-500/40 text-emerald-200 flex items-center justify-between"
        >
          <span>{banner}</span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="text-emerald-300 hover:text-white font-semibold ml-4"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Step 1: Organization & GitHub App Policies */}
      {step === 1 && (
        <form onSubmit={handleSaveStep1} className="space-y-4">
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <span className="text-slate-300 block font-semibold">GitHub App Auth Mode</span>
              <b className="text-emerald-300 font-mono">
                GITHUB_APP_USER_TO_SERVER (Shared App)
              </b>
            </div>
            <div>
              <span className="text-slate-300 block font-semibold">
                GitHub App Installation ID
              </span>
              <b className="text-slate-100 font-mono">
                #{orgConfig.githubAppInstallationId ?? 44109821}
              </b>
            </div>
            <div>
              <span className="text-slate-300 block font-semibold">
                Org Copilot Entitlement
              </span>
              <b className="text-emerald-300 font-mono">
                {orgConfig.copilotEnabled ? 'ENABLED (Verified)' : 'DISABLED'}
              </b>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Default Security Admin Alert Emails
              </label>
              <input
                type="text"
                value={adminEmails}
                onChange={(e) => setAdminEmails(e.target.value)}
                disabled={!canConfigure}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Resend Verified Sender Address
              </label>
              <input
                type="text"
                value={resendFrom}
                onChange={(e) => setResendFrom(e.target.value)}
                disabled={!canConfigure}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Default Lockfile Patch Strategy
              </label>
              <select
                value={lockfileStrategy}
                onChange={(e) =>
                  setLockfileStrategy(e.target.value as LockfilePatchStrategy)
                }
                disabled={!canConfigure}
                className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100"
              >
                <option value="GIT_DB_PACKAGE_JSON_ONLY">
                  Git Data API package.json Commit
                </option>
                <option value="RUNNER_LOCKFILE_SYNC">
                  CI Runner Full Lockfile Sync
                </option>
                <option value="COPILOT_AGENT_ISSUE">
                  Delegate Complex Upgrades to @copilot
                </option>
              </select>
            </div>
            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Copilot True-Risk Cooldown (Days)
              </label>
              <input
                type="number"
                value={copilotCooldownDays}
                onChange={(e) => setCopilotCooldownDays(Number(e.target.value))}
                disabled={!canConfigure}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Post-Fix Retention (Months)
              </label>
              <input
                type="number"
                value={retentionMonths}
                onChange={(e) => setRetentionMonths(Number(e.target.value))}
                disabled={!canConfigure}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
            <button
              type="submit"
              disabled={!canConfigure}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
            >
              Save Policies & Continue to Step 2 →
            </button>
          </div>
        </form>
      )}

      {/* Step 2: Setup Top-Level Products & Default Attack-Surface Mitigations */}
      {step === 2 && (
        <div className="space-y-4">
          <form
            onSubmit={handleAddProductStep2}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3"
          >
            <div className="font-bold text-white">
              Create Top-Level Product & Configure Default Attack-Surface
              Mitigations
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <input
                type="text"
                placeholder="Product Name (e.g. Core Banking Platform)"
                data-testid="wizard-new-product-name"
                value={productName}
                onChange={(e) => setProductName(e.target.value)}
                disabled={!canConfigure}
                className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              />
              <input
                type="text"
                placeholder="Product Description"
                value={productDesc}
                onChange={(e) => setProductDesc(e.target.value)}
                disabled={!canConfigure}
                className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  Default Network Exposure
                </label>
                <select
                  value={prodNetwork}
                  onChange={(e) =>
                    setProdNetwork(e.target.value as NetworkExposure)
                  }
                  disabled={!canConfigure}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                >
                  <option value="PUBLIC_INTERNET">Public Internet (0.0)</option>
                  <option value="INTERNAL_VPC_ONLY">
                    Internal VPC Only (-0.8)
                  </option>
                  <option value="AIRGAPPED_PRIVATE_SUBNET">
                    Airgapped Private Subnet (-1.2)
                  </option>
                </select>
              </div>
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  Cloud Provider
                </label>
                <select
                  value={prodCloud}
                  onChange={(e) =>
                    setProdCloud(e.target.value as CloudProvider)
                  }
                  disabled={!canConfigure}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                >
                  <option value="AWS">AWS (IMDSv2 + Egress Locked)</option>
                  <option value="GCP">GCP (IAP + VPC Service Controls)</option>
                  <option value="AZURE">Azure</option>
                  <option value="ON_PREM">On-Premises</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  WAF Provider & Managed Ruleset
                </label>
                <select
                  value={prodWaf}
                  onChange={(e) => setProdWaf(e.target.value as WafProvider)}
                  disabled={!canConfigure}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
                >
                  <option value="CLOUDFLARE_ENTERPRISE">
                    Cloudflare Enterprise WAF (-0.7)
                  </option>
                  <option value="AWS_WAF_MANAGED">AWS Managed WAF (-0.65)</option>
                  <option value="GCP_CLOUD_ARMOR">
                    GCP Cloud Armor (-0.65)
                  </option>
                  <option value="NONE">No WAF (0.0)</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                data-testid="wizard-add-product-btn"
                disabled={!canConfigure}
                className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
              >
                + Create Product
              </button>
            </div>
          </form>

          <div className="space-y-2">
            <div className="font-bold text-slate-200">
              Configured Products ({products.length})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
              {products.map((p) => (
                <div
                  key={p.id}
                  className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between"
                >
                  <div>
                    <div className="font-bold text-white">{p.name}</div>
                    <div className="text-[11px] text-slate-300 font-medium">
                      Default Mitigation: -{p.defaultMitigationScore.toFixed(2)}
                    </div>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-indigo-950 text-indigo-200 border border-indigo-400/50 font-mono text-[10px] font-semibold">
                    {p.slug}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="flex justify-between pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setStep(1)}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold border border-slate-700"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={() => setStep(3)}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-bold"
            >
              Continue to Step 3 (Discover & Map Repos) →
            </button>
          </div>
        </div>
      )}

      {/* Step 3: Discover & Map GitHub Organization Repositories Using Admin's GitHub Access */}
      {step === 3 && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 p-3.5 rounded-xl bg-slate-950 border border-slate-800">
            <div>
              <div className="font-bold text-white">
                Discover Repositories in @{orgConfig.orgLogin} via GitHub App
                User Access
              </div>
              <div className="text-slate-300">
                Uses <span className="font-mono text-indigo-200 font-semibold">@{currentUser.login}</span>
                &apos;s GitHub token to list repositories, assign them to
                Products, and kick off async SPDX SBOM generation.
              </div>
            </div>
            <button
              type="button"
              data-testid="wizard-discover-repos-btn"
              onClick={handleDiscoverReposStep3}
              disabled={!canConfigure}
              className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-bold"
            >
              Discover Repos in @{orgConfig.orgLogin}
            </button>
          </div>

          {/* Search & Status Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1">
            <div className="relative flex-1 min-w-[220px]">
              <input
                type="text"
                placeholder="Search repos by name or tag..."
                value={repoSearchQuery}
                onChange={(e) => {
                  setRepoSearchQuery(e.target.value);
                  setRepoPage(1);
                }}
                className="w-full pl-8 pr-7 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-indigo-400 font-medium"
              />
              <svg
                className="w-4 h-4 absolute left-2.5 top-2 text-slate-400 pointer-events-none"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth="2"
                  d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
                />
              </svg>
              {repoSearchQuery && (
                <button
                  type="button"
                  onClick={() => {
                    setRepoSearchQuery('');
                    setRepoPage(1);
                  }}
                  className="absolute right-2.5 top-1.5 text-xs text-slate-400 hover:text-white"
                >
                  ✕
                </button>
              )}
            </div>

            <div className="flex items-center gap-1.5 text-xs">
              {(
                [
                  ['ALL', `All (${discoveredRepos.length})`],
                  [
                    'UNASSIGNED',
                    `Unassigned (${
                      discoveredRepos.filter(
                        (r) => !r.assignedProductId && !r.onboardedRepositoryId
                      ).length
                    })`,
                  ],
                  [
                    'ASSIGNED',
                    `Onboarded (${
                      discoveredRepos.filter(
                        (r) => r.assignedProductId || r.onboardedRepositoryId
                      ).length
                    })`,
                  ],
                ] as const
              ).map(([status, label]) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => {
                    setRepoFilterStatus(status);
                    setRepoPage(1);
                  }}
                  className={`px-2.5 py-1 rounded-md font-semibold transition ${
                    repoFilterStatus === status
                      ? 'bg-indigo-600 text-white shadow-sm'
                      : 'bg-slate-900 text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-700/60'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Repositories List (Paginated) */}
          <div className="space-y-2 max-h-72 overflow-y-auto no-scrollbar">
            {paginatedRepos.map((repo) => {
              const displayName =
                repo.fullName ||
                (repo.owner ? `${repo.owner}/${repo.name}` : repo.name);
              return (
                <div
                  key={repo.githubId}
                  className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="flex flex-col gap-0.5">
                    <span className="font-mono font-bold text-white text-sm">
                      {displayName}
                    </span>
                    <div className="text-[11px] text-slate-300 flex items-center gap-2">
                      <span className="font-mono text-slate-400">
                        branch: {repo.defaultBranch || 'main'}
                      </span>
                      {repo.availableTags && repo.availableTags.length > 0 ? (
                        <span className="text-slate-300 font-medium">
                          • Tags: {repo.availableTags.join(', ')}
                        </span>
                      ) : null}
                    </div>
                  </div>
                  <select
                    aria-label={`Onboarding Assign Product for ${repo.name || displayName}`}
                    value={repo.assignedProductId ?? ''}
                    onChange={(e) =>
                      handleAssignRepoStep3(repo, e.target.value)
                    }
                    disabled={!canConfigure}
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-medium"
                  >
                    <option value="">-- Assign to Product & Scan SBOM --</option>
                    {products.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </div>
              );
            })}

            {filteredDiscoveredRepos.length === 0 && (
              <div className="p-6 rounded-xl bg-slate-950 border border-slate-800 text-center text-xs text-slate-300">
                {repoSearchQuery
                  ? `No repositories match "${repoSearchQuery}". Try adjusting your search query.`
                  : 'No repositories discovered yet. Click "Discover Repos" above to pull from GitHub.'}
              </div>
            )}
          </div>

          {/* Pagination Controls */}
          {filteredDiscoveredRepos.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-slate-300 border-t border-slate-800/80">
              <span className="font-medium">
                Showing{' '}
                <b className="text-white">
                  {(currentSafeRepoPage - 1) * repoPageSize + 1}
                </b>
                –
                <b className="text-white">
                  {Math.min(
                    currentSafeRepoPage * repoPageSize,
                    filteredDiscoveredRepos.length
                  )}
                </b>{' '}
                of <b className="text-white">{filteredDiscoveredRepos.length}</b>{' '}
                repos
                {filteredDiscoveredRepos.length < discoveredRepos.length && (
                  <span className="text-slate-400 font-normal">
                    {' '}
                    (filtered from {discoveredRepos.length})
                  </span>
                )}
              </span>

              <div className="flex items-center gap-2">
                <div className="flex items-center gap-1 text-[11px]">
                  <span className="text-slate-400 font-medium">Per page:</span>
                  <select
                    value={repoPageSize}
                    onChange={(e) => {
                      setRepoPageSize(Number(e.target.value));
                      setRepoPage(1);
                    }}
                    className="bg-slate-900 border border-slate-700 rounded px-1.5 py-0.5 text-white font-medium"
                  >
                    <option value={5}>5</option>
                    <option value={10}>10</option>
                    <option value={20}>20</option>
                  </select>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setRepoPage((p) => Math.max(1, p - 1))}
                    disabled={currentSafeRepoPage <= 1}
                    className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 font-bold"
                  >
                    ← Prev
                  </button>
                  <span className="px-2 text-slate-200 font-mono font-medium">
                    {currentSafeRepoPage} / {totalRepoPages}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setRepoPage((p) => Math.min(totalRepoPages, p + 1))
                    }
                    disabled={currentSafeRepoPage >= totalRepoPages}
                    className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 font-bold"
                  >
                    Next →
                  </button>
                </div>
              </div>
            </div>
          )}

          <div className="flex justify-between pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setStep(2)}
              className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={() => setStep(4)}
              className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
            >
              Continue to Step 4 (Customers & Environments) →
            </button>
          </div>
        </div>
      )}

      {/* Step 4: Setup Customers & Multi-Environment Deployments */}
      {step === 4 && (
        <div className="space-y-4">
          <form
            onSubmit={handleAddCustomerEnvStep4}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3"
          >
            <div className="font-bold text-white">
              Add Customer & Product Environment Deployment (Non-Prod = 0.00
              Mitigation Credit)
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <input
                type="text"
                placeholder="Customer Name (e.g. Apex Financial Group)"
                data-testid="wizard-customer-name"
                value={customerName}
                onChange={(e) => setCustomerName(e.target.value)}
                disabled={!canConfigure}
                className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              />
              <input
                type="text"
                placeholder="Customer Security Contact Emails"
                value={customerEmails}
                onChange={(e) => setCustomerEmails(e.target.value)}
                disabled={!canConfigure}
                className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 font-mono"
              />
              <select
                value={customerTier}
                onChange={(e) =>
                  setCustomerTier(
                    e.target.value as 'ENTERPRISE' | 'STRATEGIC' | 'GROWTH'
                  )
                }
                disabled={!canConfigure}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              >
                <option value="ENTERPRISE">Enterprise Tier</option>
                <option value="STRATEGIC">Strategic Tier</option>
                <option value="GROWTH">Growth Tier</option>
              </select>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <select
                value={selectedProdId}
                onChange={(e) => setSelectedProdId(e.target.value)}
                disabled={!canConfigure}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              >
                {products.map((p) => (
                  <option key={p.id} value={p.id}>
                    Product: {p.name}
                  </option>
                ))}
              </select>

              <select
                value={depEnv}
                onChange={(e) =>
                  setDepEnv(e.target.value as DeploymentEnvironment)
                }
                disabled={!canConfigure}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              >
                <option value="PRODUCTION">
                  PRODUCTION (Inherits Mitigations)
                </option>
                <option value="STAGING">
                  STAGING (0.00 Mitigation Credit)
                </option>
                <option value="DEVELOPMENT">
                  DEVELOPMENT (0.00 Mitigation Credit)
                </option>
              </select>

              <select
                value={trackingMode}
                onChange={(e) =>
                  setTrackingMode(e.target.value as DeploymentTrackingMode)
                }
                disabled={!canConfigure}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100"
              >
                <option value="LATEST">Track LATEST (main)</option>
                <option value="PINNED_TAG">Pin to Release Tag</option>
              </select>

              {trackingMode === 'PINNED_TAG' && (
                <input
                  type="text"
                  value={pinnedTag}
                  onChange={(e) => setPinnedTag(e.target.value)}
                  placeholder="e.g. v2.4.0"
                  className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
              )}
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                data-testid="wizard-add-customer-btn"
                disabled={!canConfigure}
                className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
              >
                + Add Customer Environment Deployment
              </button>
            </div>
          </form>

          <div className="text-slate-300 font-medium">
            Active Customers Configured: <b className="text-white font-bold">{customers.length}</b>
          </div>

          <div className="flex justify-between pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => setStep(3)}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold border border-slate-700"
            >
              ← Back
            </button>
            <button
              type="button"
              data-testid="wizard-finish-onboarding-btn"
              onClick={handleFinishOnboarding}
              disabled={!canConfigure}
              className="px-5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold shadow-lg shadow-emerald-600/25"
            >
              Complete Organization Onboarding & Launch Dashboard ✓
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
