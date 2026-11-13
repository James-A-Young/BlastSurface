import React, { useState, useMemo } from 'react';
import type {
  CloudProvider,
  DiscoveredGitHubRepoDto,
  GitHubAuthenticatedUser,
  LockfilePatchStrategy,
  NetworkExposure,
  OrganizationConfigDto,
  WafProvider,
} from '../../../packages/shared/src/index.ts';
import { api, type ProductDto } from '../api/client.ts';

interface OrganizationConfigViewProps {
  currentUser: GitHubAuthenticatedUser;
  orgConfig: OrganizationConfigDto;
  discoveredRepos: DiscoveredGitHubRepoDto[];
  products: ProductDto[];
  onUpdated: () => Promise<void>;
  onOpenOnboardingWizard: () => void;
}

export const OrganizationConfigView: React.FC<OrganizationConfigViewProps> = ({
  currentUser,
  orgConfig,
  discoveredRepos,
  products,
  onUpdated,
  onOpenOnboardingWizard,
}) => {
  const canConfigure =
    currentUser.activeOrgRole === 'ORG_ADMIN' ||
    currentUser.activeOrgRole === 'SECURITY_LEAD';
  const [adminEmailsInput, setAdminEmailsInput] = useState(
    orgConfig.defaultAdminEmails.join(', ')
  );
  const [resendFrom, setResendFrom] = useState(orgConfig.resendFromAddress);
  const [lockfileStrategy, setLockfileStrategy] =
    useState<LockfilePatchStrategy>(orgConfig.defaultLockfileStrategy);
  const [enableCopilotAgent, setEnableCopilotAgent] = useState(
    orgConfig.defaultEnableCopilotPatchAgent
  );
  const [copilotCooldownDays, setCopilotCooldownDays] = useState(
    orgConfig.defaultCopilotCooldownDays
  );
  const [retentionMonths, setRetentionMonths] = useState(
    orgConfig.defaultRetentionMonthsAfterFix
  );
  const [criticalSlaDays, setCriticalSlaDays] = useState(
    orgConfig.criticalSlaDays
  );
  const [highSlaDays, setHighSlaDays] = useState(orgConfig.highSlaDays);

  // New Product creation state
  const [newProductName, setNewProductName] = useState('');
  const [newProductDesc, setNewProductDesc] = useState('');
  const [newProdNetwork, setNewProdNetwork] =
    useState<NetworkExposure>('PUBLIC_INTERNET');
  const [newProdCloud, setNewProdCloud] = useState<CloudProvider>('AWS');
  const [newProdWaf, setNewProdWaf] = useState<WafProvider>(
    'CLOUDFLARE_ENTERPRISE'
  );

  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [syncingRepos, setSyncingRepos] = useState(false);

  // Search & Pagination for Discovered Repositories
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

  const handleSaveOrgConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    const emails = adminEmailsInput
      .split(',')
      .map((s: string) => s.trim())
      .filter(Boolean);

    await api.updateOrgConfig({
      defaultAdminEmails: emails,
      resendFromAddress: resendFrom,
      defaultLockfileStrategy: lockfileStrategy,
      defaultEnableCopilotPatchAgent: enableCopilotAgent,
      defaultCopilotCooldownDays: Number(copilotCooldownDays),
      defaultRetentionMonthsAfterFix: Number(retentionMonths),
      criticalSlaDays: Number(criticalSlaDays),
      highSlaDays: Number(highSlaDays),
    });

    await onUpdated();
    setStatusMessage(
      `Saved shared configuration for GitHub Organization '${orgConfig.orgLogin}' (shared across all members of @${orgConfig.orgLogin}).`
    );
  };

  const handleDiscoverReposWithUserAccess = async () => {
    setSyncingRepos(true);
    try {
      const res = await api.discoverOrgReposWithUserToken();
      await onUpdated();
      setStatusMessage(
        `Synced ${res.repositories.length} repositories in '${res.orgLogin}' using @${res.authenticatedAsUser}'s delegated GitHub access token.`
      );
    } finally {
      setSyncingRepos(false);
    }
  };

  const handleAssignRepoProduct = async (
    repo: DiscoveredGitHubRepoDto,
    productId: string
  ) => {
    if (!productId) return;
    await api.assignRepositoryToProduct({
      githubId: repo.githubId,
      name: repo.name,
      productId,
    });
    await onUpdated();
    setStatusMessage(
      `Assigned repository '${repo.fullName}' to Product and scheduled async SPDX SBOM ingestion.`
    );
  };

  const handleCreateProduct = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProductName.trim()) return;
    await api.createProduct({
      name: newProductName.trim(),
      description: newProductDesc.trim() || undefined,
      defaultMitigationConfig: {
        environment: 'PRODUCTION',
        networkExposure: newProdNetwork,
        cloudProvider: newProdCloud,
        cloudNativeControls: ['IMDSV2_ENFORCED', 'EGRESS_FIREWALL_LOCKED'],
        wafProvider: newProdWaf,
        wafManagedRulesetActive: newProdWaf !== 'NONE',
        runtimeHardening: ['DISTROLESS_READONLY_ROOTFS'],
      },
    });
    setNewProductName('');
    setNewProductDesc('');
    await onUpdated();
    setStatusMessage(
      `Created new Product '${newProductName.trim()}' in GitHub Organization '${orgConfig.orgLogin}'.`
    );
  };

  return (
    <div
      data-testid="organization-config-view"
      className="space-y-5 text-xs text-slate-200"
    >
      {/* Top Organization Boundary Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-indigo-950 text-indigo-200 border border-indigo-400/50 font-mono text-[10px] font-bold">
              SHARED GITHUB ORG BOUNDARY
            </span>
            <h2 className="text-sm font-bold text-white">
              GitHub Organization: @{orgConfig.orgLogin} ({orgConfig.displayName})
            </h2>
          </div>
          <p className="text-slate-300">
            All configuration, Products, Repositories, Customer Deployments, and
            Governance Policies below are scoped to{' '}
            <b className="text-white">@{orgConfig.orgLogin}</b> and shared
            with all authenticated members of this GitHub Organization.{' '}
            {currentUser.isDemoUser ? (
              <span className="text-amber-200 font-semibold">
                Running in Demo Mode (@{currentUser.login} • Role: {currentUser.activeOrgRole}). Use &quot;Sign in with GitHub&quot; in the top bar to connect your GitHub account.
              </span>
            ) : (
              <span>
                Interactive actions execute using your logged-in GitHub user access (
                <span className="font-mono text-indigo-200 font-semibold">
                  @{currentUser.login}
                </span>{' '}
                • Role:{' '}
                <span className="font-mono text-emerald-300 font-bold">
                  {currentUser.activeOrgRole}
                </span>
                ).
              </span>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="launch-onboarding-wizard-btn"
            onClick={onOpenOnboardingWizard}
            disabled={!canConfigure}
            className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-indigo-200 border border-slate-700 font-bold transition shadow-sm"
          >
            Launch First-Use Setup Wizard
          </button>
          <button
            type="button"
            data-testid="discover-org-repos-btn"
            onClick={handleDiscoverReposWithUserAccess}
            disabled={syncingRepos || !canConfigure}
            className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-bold transition shadow-sm"
          >
            {syncingRepos
              ? 'Syncing with GitHub...'
              : `Discover & Sync Org Repos (Using @${currentUser.login}'s GitHub Access)`}
          </button>
        </div>
      </div>

      {!canConfigure && (
        <div
          data-testid="member-readonly-banner"
          className="p-3 rounded-xl bg-amber-950/80 border border-amber-500/50 text-amber-200 font-medium"
        >
          <b className="font-bold">Read-Only Organization Member View:</b> Anyone in{' '}
          <span className="font-mono font-bold">@{orgConfig.orgLogin}</span> can view
          dashboards, risk rollups, and organization configuration. Only GitHub
          Organization Owners (<code className="font-mono font-bold">ORG_ADMIN</code>) and
          Security Managers (<code className="font-mono font-bold">SECURITY_LEAD</code>)
          can modify configuration or trigger scans.
        </div>
      )}

      {statusMessage && (
        <div
          data-testid="org-config-status-banner"
          className="p-3 rounded-xl bg-emerald-950/80 border border-emerald-500/50 text-emerald-200 flex items-center justify-between font-medium"
        >
          <span>{statusMessage}</span>
          <button
            type="button"
            onClick={() => setStatusMessage(null)}
            className="text-emerald-300 hover:text-white font-bold ml-4"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Left Column: Shared Organization Policies (Remediation, Copilot, SLA, Retention, Resend) */}
        <form
          onSubmit={handleSaveOrgConfig}
          className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-4"
        >
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
            <div>
              <h3 className="text-sm font-bold text-white">
                Shared Organization Security & Remediation Policy
              </h3>
              <p className="text-[11px] text-slate-300">
                Last updated by @{orgConfig.updatedByLogin}
              </p>
            </div>
            <span className="font-mono text-[11px] text-slate-300 font-medium">
              Installation #{orgConfig.githubAppInstallationId ?? 'N/A'}
            </span>
          </div>

          <div className="space-y-3">
            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Default Security Admin Alert Emails (Comma-separated)
              </label>
              <input
                type="text"
                aria-label="Default Security Admin Alert Emails"
                value={adminEmailsInput}
                onChange={(e) => setAdminEmailsInput(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </div>

            <div>
              <label className="block text-slate-200 font-bold mb-1">
                Resend Verified Sender Address
              </label>
              <input
                type="text"
                aria-label="Resend Verified Sender Address"
                value={resendFrom}
                onChange={(e) => setResendFrom(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  Default Lockfile Patch Strategy
                </label>
                <select
                  aria-label="Default Lockfile Patch Strategy"
                  value={lockfileStrategy}
                  onChange={(e) =>
                    setLockfileStrategy(e.target.value as LockfilePatchStrategy)
                  }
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
                  aria-label="Copilot True-Risk Cooldown Days"
                  min={1}
                  max={180}
                  value={copilotCooldownDays}
                  onChange={(e) =>
                    setCopilotCooldownDays(Number(e.target.value))
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  Critical SLA (Days)
                </label>
                <input
                  type="number"
                  min={1}
                  max={90}
                  value={criticalSlaDays}
                  onChange={(e) => setCriticalSlaDays(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  High SLA (Days)
                </label>
                <input
                  type="number"
                  min={1}
                  max={180}
                  value={highSlaDays}
                  onChange={(e) => setHighSlaDays(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-200 font-bold mb-1">
                  Post-Fix Retention (Months)
                </label>
                <input
                  type="number"
                  aria-label="Post-Fix Retention Months"
                  min={1}
                  max={36}
                  value={retentionMonths}
                  onChange={(e) => setRetentionMonths(Number(e.target.value))}
                  className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-100 font-mono"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 pt-1 cursor-pointer">
              <input
                type="checkbox"
                checked={enableCopilotAgent}
                onChange={(e) => setEnableCopilotAgent(e.target.checked)}
                className="rounded border-slate-700"
              />
              <span className="text-slate-200 font-medium">
                Assign <code className="text-indigo-200 font-bold">@copilot</code> coding
                agent automatically when opening GitHub Issues for CVEs with no
                automated fix
              </span>
            </label>
          </div>

          <div className="pt-2 border-t border-slate-800 flex justify-end">
            <button
              type="submit"
              data-testid="save-org-config-btn"
              disabled={!canConfigure}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-bold transition shadow-sm"
            >
              Save Shared Organization Config
            </button>
          </div>
        </form>

        {/* Right Column: User-Delegated GitHub Org Repository Discovery & Product Assignment */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="border-b border-slate-800 pb-2.5 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                GitHub Org Repositories & Product Rollup Mapping
              </h3>
              <p className="text-[11px] text-slate-300">
                Discovered via your delegated GitHub token (
                <span className="font-mono text-indigo-200 font-semibold">
                  @{currentUser.login}
                </span>
                ) in <b className="text-white">@{orgConfig.orgLogin}</b>
              </p>
            </div>
            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 font-mono text-[10px] font-semibold border border-slate-700">
              {discoveredRepos.length} Repos
            </span>
          </div>

          {/* Search & Status Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="relative flex-1 min-w-[200px]">
              <input
                type="text"
                placeholder="Search repos by name or tag..."
                value={repoSearchQuery}
                onChange={(e) => {
                  setRepoSearchQuery(e.target.value);
                  setRepoPage(1);
                }}
                className="w-full pl-8 pr-7 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-indigo-400 font-medium"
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
                  className={`px-2 py-0.5 rounded text-[11px] font-semibold transition ${
                    repoFilterStatus === status
                      ? 'bg-indigo-600 text-white shadow-sm'
                      : 'bg-slate-950 text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2 max-h-80 overflow-y-auto no-scrollbar pr-1">
            {paginatedRepos.map((repo) => (
              <div
                key={repo.githubId}
                className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-slate-100">
                      {repo.fullName || (repo.owner ? `${repo.owner}/${repo.name}` : repo.name)}
                    </span>
                    {repo.onboardedRepositoryId ? (
                      <span className="px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-200 border border-emerald-500/50 text-[10px] font-bold">
                        ONBOARDED
                      </span>
                    ) : (
                      <span className="px-1.5 py-0.5 rounded bg-amber-950 text-amber-200 border border-amber-500/50 text-[10px] font-bold">
                        UNASSIGNED IN ORG
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-300 mt-0.5">
                    Branch: <code className="text-slate-200 font-semibold">{repo.defaultBranch || 'main'}</code>
                    {repo.availableTags && repo.availableTags.length > 0 && (
                      <span> • Release Tags: {repo.availableTags.join(', ')}</span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <select
                    aria-label={`Assign Product for ${repo.name}`}
                    value={repo.assignedProductId ?? ''}
                    onChange={(e) =>
                      handleAssignRepoProduct(repo, e.target.value)
                    }
                    className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-100 text-xs font-medium"
                  >
                    <option value="">-- Assign to Product --</option>
                    {products.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            ))}

            {filteredDiscoveredRepos.length === 0 && (
              <div className="p-6 rounded-xl bg-slate-950 border border-slate-800 text-center text-xs text-slate-300">
                {repoSearchQuery
                  ? `No repositories match "${repoSearchQuery}".`
                  : 'No repositories discovered yet in this organization.'}
              </div>
            )}
          </div>

          {/* Pagination Controls */}
          {filteredDiscoveredRepos.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 text-xs text-slate-300 border-t border-slate-800">
              <span className="font-medium text-[11px]">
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
                    className="bg-slate-950 border border-slate-700 rounded px-1.5 py-0.5 text-white font-medium text-[11px]"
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
                    className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-200 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 font-bold text-xs"
                  >
                    ← Prev
                  </button>
                  <span className="px-1.5 text-slate-200 font-mono font-medium text-[11px]">
                    {currentSafeRepoPage} / {totalRepoPages}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setRepoPage((p) => Math.min(totalRepoPages, p + 1))
                    }
                    disabled={currentSafeRepoPage >= totalRepoPages}
                    className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-200 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 font-bold text-xs"
                  >
                    Next →
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Create New Top-Level Product inside the GitHub Organization */}
          <form
            onSubmit={handleCreateProduct}
            className="pt-3 border-t border-slate-800 space-y-2.5"
          >
            <div className="font-bold text-white">
              Create New Top-Level Product in @{orgConfig.orgLogin}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input
                type="text"
                placeholder="Product Name (e.g. BlastPay Fraud Shield)"
                value={newProductName}
                onChange={(e) => setNewProductName(e.target.value)}
                className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-100"
              />
              <input
                type="text"
                placeholder="Short description"
                value={newProductDesc}
                onChange={(e) => setNewProductDesc(e.target.value)}
                className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-100"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <select
                aria-label="New Product Network Exposure"
                value={newProdNetwork}
                onChange={(e) =>
                  setNewProdNetwork(e.target.value as NetworkExposure)
                }
                className="px-2 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-200"
              >
                <option value="PUBLIC_INTERNET">Public Internet</option>
                <option value="INTERNAL_VPC_ONLY">Internal VPC Only</option>
                <option value="AIRGAPPED_PRIVATE_SUBNET">
                  Airgapped Subnet
                </option>
              </select>
              <select
                aria-label="New Product Cloud Provider"
                value={newProdCloud}
                onChange={(e) =>
                  setNewProdCloud(e.target.value as CloudProvider)
                }
                className="px-2 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-200"
              >
                <option value="AWS">AWS</option>
                <option value="GCP">GCP</option>
                <option value="AZURE">Azure</option>
                <option value="ON_PREM">On-Prem</option>
              </select>
              <select
                aria-label="New Product WAF Provider"
                value={newProdWaf}
                onChange={(e) => setNewProdWaf(e.target.value as WafProvider)}
                className="px-2 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-200"
              >
                <option value="CLOUDFLARE_ENTERPRISE">Cloudflare WAF</option>
                <option value="AWS_WAF_MANAGED">AWS WAF</option>
                <option value="GCP_CLOUD_ARMOR">GCP Cloud Armor</option>
                <option value="NONE">No WAF</option>
              </select>
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
              >
                + Add Product to @{orgConfig.orgLogin}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};
