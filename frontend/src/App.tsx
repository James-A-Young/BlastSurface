import React, { useCallback, useEffect, useState } from 'react';
import type { GitHubOrgRole } from '../../packages/shared/src/index.ts';
import { api, type DashboardOverviewResponse } from './api/client.ts';
import { AdminOnboardingWizard } from './components/AdminOnboardingWizard.tsx';
import { BlastRadiusTreemap } from './components/charts/BlastRadiusTreemap.tsx';
import { HotspotScatterPlot } from './components/charts/HotspotScatterPlot.tsx';
import { VelocityAreaChart } from './components/charts/VelocityAreaChart.tsx';
import { CustomerCommsStudio } from './components/CustomerCommsStudio.tsx';
import { CustomersDeploymentsView } from './components/CustomersDeploymentsView.tsx';
import { CveExplorerView } from './components/CveExplorerView.tsx';
import { FindingGovernanceDrawer } from './components/FindingGovernanceDrawer.tsx';
import { GlobalFeedsAndVulnView } from './components/GlobalFeedsAndVulnView.tsx';
import { OrganizationConfigView } from './components/OrganizationConfigView.tsx';
import { ProductDependencyTreeView } from './components/ProductDependencyTreeView.tsx';
import { SlaBreachMatrix } from './components/SlaBreachMatrix.tsx';

type ActiveTab =
  | 'OVERVIEW'
  | 'DEPENDENCY_TREE'
  | 'CVE_FIRST'
  | 'GLOBAL_FEEDS'
  | 'CUSTOMERS'
  | 'CUSTOMER_COMMS'
  | 'ORG_CONFIG'
  | 'OPERATIONS';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<ActiveTab>('OVERVIEW');
  const [selectedProductId, setSelectedProductId] = useState<string>('');
  const [overview, setOverview] = useState<DashboardOverviewResponse | null>(
    null
  );
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null
  );
  const [commsTargetCustomerId, setCommsTargetCustomerId] = useState<
    string | null
  >(null);
  const [showOnboardingWizard, setShowOnboardingWizard] = useState(false);
  const [workerBanner, setWorkerBanner] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [authRequired, setAuthRequired] = useState(false);
  const [authExpiredModal, setAuthExpiredModal] = useState<{
    show: boolean;
    message: string;
    code?: string;
    loginUrl: string;
  }>({
    show: false,
    message: '',
    loginUrl: '/api/auth/github/login',
  });

  const loadOverview = useCallback(async () => {
    try {
      const data = await api.getOverview(selectedProductId || undefined);
      setOverview(data);
      setAuthRequired(false);
    } catch (err: unknown) {
      console.error('Failed to load overview:', err);
      const msg = err instanceof Error ? err.message : String(err);
      if (
        msg.includes('401') ||
        msg.includes('UNAUTHENTICATED') ||
        msg.includes('authentication required') ||
        msg.includes('expired')
      ) {
        setAuthRequired(true);
      }
    } finally {
      setLoading(false);
    }
  }, [selectedProductId]);

  useEffect(() => {
    const unsubscribe = api.onAuthRequired((info) => {
      setAuthRequired(true);
      setAuthExpiredModal({
        show: true,
        message:
          info.message ||
          'Your GitHub session has expired and could not be refreshed. Please sign in again.',
        code: info.code,
        loginUrl: info.loginUrl || '/api/auth/github/login',
      });
    });
    return () => {
      unsubscribe();
    };
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const authErr = params.get('auth_error');
    if (authErr) {
      setWorkerBanner(
        `GitHub Authentication Notice: ${decodeURIComponent(authErr)}`
      );
      const cleanUrl = window.location.pathname;
      window.history.replaceState({}, document.title, cleanUrl);
    }
  }, []);

  const handleSwitchToDemo = async () => {
    await api.switchToDemo();
    await loadOverview();
    setWorkerBanner(
      'Switched active session to Demo User (@alex-chen-secops). You can test any role or switch back to GitHub login anytime.'
    );
  };

  const handleTriggerGlobalSync = async () => {
    setWorkerBanner('Syncing global OSV.dev, FIRST EPSS, and CISA KEV feeds...');
    const res = (await api.triggerGlobalFeedsSync()) as {
      uniquePackagesQueriedInSingleOsvBatch: number;
      uniqueCvesQueriedInSingleEpssBatch: number;
    };
    await loadOverview();
    setWorkerBanner(
      `Global Feed Sync Complete: Queried ${res.uniquePackagesQueriedInSingleOsvBatch} unique packages (OSV) & ${res.uniqueCvesQueriedInSingleEpssBatch} unique CVEs (EPSS/KEV) in a single deduplicated pass.`
    );
  };

  const handleTriggerAsyncSbom = async (repoId: string) => {
    setWorkerBanner(
      `Polling async GitHub SBOM (/dependency-graph/sbom/generate-report -> fetch-report)...`
    );
    await api.triggerAsyncSbomScan(repoId, 'latest');
    await loadOverview();
    setWorkerBanner(`Async SPDX SBOM shredded into deduplicated dependency graph.`);
  };

  const handleRetentionCleanup = async () => {
    const res = await api.triggerRetentionCleanup();
    await loadOverview();
    setWorkerBanner(
      `Retention Janitor purged ${res.purgedFindingsCount} expired PATCHED finding(s) older than N months.`
    );
  };

  const handleToggleOrgCopilot = async () => {
    if (!overview) return;
    await api.toggleOrgCopilot(!overview.orgCopilotEnabled);
    await loadOverview();
  };

  const handleSwitchGitHubOrg = async (orgLogin: string) => {
    const res = await api.switchGitHubOrg(orgLogin);
    await loadOverview();
    if (
      !res.organizationConfig.onboardingCompleted &&
      (res.user.activeOrgRole === 'ORG_ADMIN' ||
        res.user.activeOrgRole === 'SECURITY_LEAD')
    ) {
      setShowOnboardingWizard(true);
      setWorkerBanner(
        `Switched to @${orgLogin}. Launching First-Use Admin Onboarding Wizard to setup Products, Repositories & Environments.`
      );
    } else {
      setWorkerBanner(
        `Switched active GitHub Organization boundary to @${orgLogin}. Shared configuration & policies loaded.`
      );
    }
  };

  const handleSwitchGitHubRole = async (role: GitHubOrgRole) => {
    await api.switchGitHubRole(role);
    await loadOverview();
    setWorkerBanner(
      `Switched active GitHub Organization role to ${role} (${role === 'MEMBER' ? 'View-Only Member' : 'Can Configure & Scan'}).`
    );
  };

  const canConfigureAndScan =
    overview?.currentUser.activeOrgRole === 'ORG_ADMIN' ||
    overview?.currentUser.activeOrgRole === 'SECURITY_LEAD';

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Top Header */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-indigo-600 flex items-center justify-center font-black text-white text-lg shadow-lg shadow-indigo-600/30">
              BS
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">
                  BlastSurface
                </h1>
                <span className="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30 text-[10px] font-semibold">
                  ISO 27001 / Cyber Essentials Plus
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Product-First Vulnerability Intelligence, Customer Risk Scoring
                & Deterministic GitHub Patching
              </p>
            </div>
          </div>

          {/* GitHub Login + Active GitHub Org Boundary Switcher + Product Filter */}
          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            {overview?.currentUser && (
              overview.currentUser.isDemoUser ? (
                <div
                  data-testid="github-auth-badge"
                  className="flex items-center gap-2 bg-amber-950/80 border border-amber-500/50 rounded-lg px-3 py-1.5 shadow-sm"
                >
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400 ring-2 ring-amber-500/30" />
                  <span className="text-amber-200 font-bold">
                    Demo Mode:
                  </span>
                  <span className="font-mono text-white font-bold">
                    @{overview.currentUser.login}
                  </span>
                  <select
                    aria-label="Active GitHub Organization Role"
                    data-testid="github-role-switcher"
                    value={overview.currentUser.activeOrgRole}
                    onChange={(e) =>
                      handleSwitchGitHubRole(e.target.value as GitHubOrgRole)
                    }
                    className="px-2 py-0.5 rounded bg-slate-900 text-amber-200 border border-amber-500/50 font-mono text-[11px] font-bold focus:outline-none"
                  >
                    <option value="ORG_ADMIN" className="bg-slate-900 text-white">
                      ORG_ADMIN
                    </option>
                    <option value="SECURITY_LEAD" className="bg-slate-900 text-white">
                      SECURITY_LEAD
                    </option>
                    <option value="MEMBER" className="bg-slate-900 text-white">
                      MEMBER (View-Only)
                    </option>
                  </select>
                  <span className="text-slate-500">|</span>
                  <span className="text-slate-300 font-medium">Org:</span>
                  <select
                    aria-label="Active GitHub Organization Boundary"
                    data-testid="github-org-switcher"
                    value={overview.currentUser.activeOrgLogin}
                    onChange={(e) => handleSwitchGitHubOrg(e.target.value)}
                    className="bg-transparent text-emerald-300 font-mono font-bold focus:outline-none"
                  >
                    {overview.currentUser.organizations.map((org) => (
                      <option
                        key={org.orgLogin}
                        value={org.orgLogin}
                        className="bg-slate-900 text-slate-100"
                      >
                        @{org.orgLogin} {org.isPersonalAccount ? '(Personal Account)' : `(${org.role})`}
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div
                  data-testid="github-auth-badge"
                  className="flex items-center gap-2 bg-slate-900 border border-emerald-500/50 rounded-lg px-3 py-1.5 shadow-sm"
                >
                  <img
                    src={overview.currentUser.avatarUrl}
                    alt=""
                    className="w-5 h-5 rounded-full border border-emerald-400"
                  />
                  <span className="w-2 h-2 rounded-full bg-emerald-400 ring-2 ring-emerald-500/30" />
                  <span className="text-emerald-300 font-bold">
                    GitHub:
                  </span>
                  <span className="font-mono text-white font-bold">
                    @{overview.currentUser.login}
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-200 border border-emerald-500/40 text-[10px] font-bold">
                    {overview.currentUser.activeOrgRole}
                  </span>
                  <span className="text-slate-500">|</span>
                  <span className="text-slate-300 font-medium">Org:</span>
                  <select
                    aria-label="Active GitHub Organization Boundary"
                    data-testid="github-org-switcher"
                    value={overview.currentUser.activeOrgLogin}
                    onChange={(e) => handleSwitchGitHubOrg(e.target.value)}
                    className="bg-transparent text-emerald-300 font-mono font-bold focus:outline-none"
                  >
                    {overview.currentUser.organizations.map((org) => (
                      <option
                        key={org.orgLogin}
                        value={org.orgLogin}
                        className="bg-slate-900 text-slate-100"
                      >
                        @{org.orgLogin} {org.isPersonalAccount ? '(Personal Account)' : `(${org.role})`}
                      </option>
                    ))}
                  </select>
                  {overview.demoModeEnabled !== false && (
                    <button
                      type="button"
                      onClick={handleSwitchToDemo}
                      className="ml-1 text-[11px] text-amber-200 hover:text-white underline font-semibold transition"
                    >
                      Use Demo User
                    </button>
                  )}
                </div>
              )
            )}

            {/* If in demo mode, show direct GitHub Sign In button */}
            {overview?.currentUser?.isDemoUser && (
              <a
                href="/api/auth/github/login"
                data-testid="github-sign-in-btn"
                className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-bold transition shadow-md shadow-indigo-600/30 flex items-center gap-1.5"
              >
                <svg className="w-3.5 h-3.5 fill-current" viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
                </svg>
                Sign in with GitHub
              </a>
            )}

            <div className="flex items-center gap-1.5 bg-slate-900 border border-slate-700/80 rounded-lg px-3 py-1.5 shadow-sm">
              <span className="text-slate-300 font-semibold">
                Product:
              </span>
              <select
                aria-label="Top-Level Product Filter"
                value={selectedProductId}
                onChange={(e) => setSelectedProductId(e.target.value)}
                className="bg-transparent text-white font-bold focus:outline-none"
              >
                <option value="" className="bg-slate-900 text-white">
                  All Products (Unified Rollup)
                </option>
                {overview?.productRollups.map((p) => (
                  <option
                    key={p.productId}
                    value={p.productId}
                    className="bg-slate-900 text-white"
                  >
                    {p.productName} ({p.repositoryCount} repos • Max Risk{' '}
                    {p.maxRiskScore.toFixed(2)})
                  </option>
                ))}
              </select>
            </div>

            {canConfigureAndScan && (
              <button
                type="button"
                data-testid="header-onboarding-btn"
                onClick={() => setShowOnboardingWizard((prev) => !prev)}
                className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-white border border-slate-600 font-bold transition shadow-sm"
              >
                {showOnboardingWizard
                  ? 'Hide Setup Wizard'
                  : 'First-Use Onboarding Wizard'}
              </button>
            )}

            <button
              type="button"
              onClick={handleTriggerGlobalSync}
              disabled={!canConfigureAndScan}
              className="px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-bold transition shadow-md shadow-indigo-600/30"
            >
              Sync Global Threat Feeds
            </button>
          </div>
        </div>

        {/* Navigation Tabs - Responsive flex-wrap, no horizontal scrollbar, WCAG AAA compliant text contrasts */}
        <nav
          aria-label="Platform Views"
          className="max-w-7xl mx-auto px-4 flex flex-wrap items-center gap-1.5 text-xs border-t border-slate-800/80 pt-2.5 pb-1 overflow-x-hidden"
        >
          {(
            [
              ['OVERVIEW', 'Product Rollup & Analytics'],
              ['DEPENDENCY_TREE', 'Dependency Tree (Software vs Container)'],
              ['CVE_FIRST', 'CVE-First Exposure'],
              ['GLOBAL_FEEDS', 'Global Feeds & Vuln Explorer'],
              ['CUSTOMERS', 'Customers & Environments'],
              ['CUSTOMER_COMMS', 'Customer Comms Studio'],
              ['ORG_CONFIG', 'Organization Configuration'],
              ['OPERATIONS', 'Operations & Audit Logs'],
            ] as const
          ).map(([tabKey, label]) => {
            const isActive = activeTab === tabKey;
            return (
              <button
                key={tabKey}
                type="button"
                onClick={() => setActiveTab(tabKey)}
                aria-current={isActive ? 'page' : undefined}
                className={`px-3 py-1.5 font-bold rounded-lg transition-all ${
                  isActive
                    ? 'bg-indigo-600 text-white shadow-sm shadow-indigo-500/20 ring-1 ring-indigo-400'
                    : 'text-slate-300 hover:text-white hover:bg-slate-800/90'
                }`}
              >
                {label}
              </button>
            );
          })}
        </nav>
      </header>

      {/* Persistent Session Expired Warning Banner if auth required */}
      {authRequired && (
        <div
          role="alert"
          className="bg-amber-950/90 border-b border-amber-600/60 px-4 py-2.5 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2 z-20 sticky top-[97px]"
        >
          <div className="flex items-center gap-2">
            <span className="text-base select-none">⚠️</span>
            <span>
              <strong>GitHub Session Expired:</strong> Your authorization token
              has expired and could not be refreshed. Live GitHub operations
              (repo discovery, scans, PR opening) require re-authentication.
            </span>
          </div>
          <div className="flex items-center gap-2">
            <a
              href="/api/auth/github/login"
              className="px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-bold transition shadow-sm"
            >
              Log Back In →
            </a>
            {overview?.demoModeEnabled !== false && (
              <button
                type="button"
                onClick={handleSwitchToDemo}
                className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-200 font-bold transition"
              >
                Use Demo Mode
              </button>
            )}
          </div>
        </div>
      )}

      <main className="max-w-7xl mx-auto px-4 py-5 space-y-5">
        {workerBanner && (
          <div className="flex items-center justify-between p-3 rounded-xl bg-indigo-950/70 border border-indigo-500/40 text-indigo-200 text-xs">
            <span>{workerBanner}</span>
            <button
              type="button"
              onClick={() => setWorkerBanner(null)}
              className="text-indigo-300 hover:text-white font-semibold ml-4"
            >
              Dismiss
            </button>
          </div>
        )}

        {loading && !overview && (
          <div className="text-sm text-slate-300 py-12 text-center font-medium">
            Loading BlastSurface Product & Vulnerability Intelligence...
          </div>
        )}

        {!loading && !overview && authRequired && (
          <div className="max-w-xl mx-auto my-16 p-8 rounded-2xl bg-slate-900 border border-slate-700/80 text-center shadow-xl space-y-5">
            <div className="w-14 h-14 mx-auto rounded-2xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center text-indigo-400">
              <svg
                className="w-8 h-8 fill-current"
                viewBox="0 0 24 24"
                aria-hidden="true"
              >
                <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
              </svg>
            </div>
            <div>
              <h2 className="text-xl font-bold text-white">
                GitHub Authentication Required
              </h2>
              <p className="text-sm text-slate-300 mt-2">
                Demo mode is disabled (<code className="text-indigo-300 font-mono">ENFORCE_STRICT_GITHUB_AUTH=true</code>). Sign in with your GitHub organization account to access BlastSurface.
              </p>
            </div>
            <a
              href="/api/auth/github/login"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-bold transition shadow-lg shadow-indigo-600/30"
            >
              Sign in with GitHub
            </a>
          </div>
        )}

        {overview && (
          <>
            {showOnboardingWizard && (
              <AdminOnboardingWizard
                currentUser={overview.currentUser}
                orgConfig={overview.organizationConfig}
                discoveredRepos={overview.discoveredRepositories}
                products={overview.products}
                customers={overview.customers}
                onUpdated={loadOverview}
                onComplete={() => {
                  setShowOnboardingWizard(false);
                  setWorkerBanner(
                    `Completed first-use onboarding setup for @${overview.organizationConfig.orgLogin}.`
                  );
                }}
              />
            )}

            {/* Top-Level Product Rollup Cards (Always visible on Overview) */}
            {activeTab === 'OVERVIEW' && (
              <div className="space-y-5">
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300">
                      Top-Level Product Rollups (Repos Rolled Up into Unified
                      Dependency Graph & Risk Scores)
                    </h2>
                    {selectedProductId && (
                      <button
                        type="button"
                        onClick={() => setSelectedProductId('')}
                        className="text-xs text-indigo-300 hover:text-white underline font-semibold"
                      >
                        Reset Product Filter
                      </button>
                    )}
                  </div>
                  {overview.productRollups.length === 0 ? (
                    <div className="p-8 rounded-2xl bg-slate-900 border border-slate-800 text-center space-y-4">
                      <div className="w-12 h-12 mx-auto rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center text-indigo-400">
                        <svg className="w-6 h-6 fill-current" viewBox="0 0 24 24" aria-hidden="true">
                          <path d="M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z" />
                        </svg>
                      </div>
                      <div className="space-y-1">
                        <h3 className="text-base font-bold text-white">
                          No Products Configured for @{overview.organizationConfig.orgLogin}
                        </h3>
                        <p className="text-xs text-slate-300 max-w-md mx-auto">
                          Link your GitHub repositories and define your product security boundaries using the Setup Wizard.
                        </p>
                      </div>
                      {canConfigureAndScan && !showOnboardingWizard && (
                        <button
                          type="button"
                          onClick={() => setShowOnboardingWizard(true)}
                          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-bold text-xs transition shadow-md shadow-indigo-600/30"
                        >
                          Launch Onboarding Wizard
                        </button>
                      )}
                    </div>
                  ) : (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
                      {overview.productRollups.map((prod) => {
                      const isSelected = selectedProductId === prod.productId;
                      return (
                        <div
                          key={prod.productId}
                          onClick={() =>
                            setSelectedProductId(
                              isSelected ? '' : prod.productId
                            )
                          }
                          className={`p-4 rounded-xl border cursor-pointer transition ${
                            isSelected
                              ? 'bg-indigo-950/60 border-indigo-400 ring-2 ring-indigo-500/40'
                              : 'bg-slate-900 border-slate-700/80 hover:border-slate-500'
                          }`}
                        >
                          <div className="flex items-start justify-between">
                            <div>
                              <span className="text-[11px] uppercase tracking-wider font-bold text-indigo-300">
                                Product ({prod.repositoryCount} Repos Rolled Up)
                              </span>
                              <h3 className="text-sm font-bold text-white mt-0.5">
                                {prod.productName}
                              </h3>
                            </div>
                            <div className="text-right">
                              <span className="text-[10px] text-slate-300 font-medium block">
                                Max Risk
                              </span>
                              <span
                                className={`font-mono text-base font-extrabold ${
                                  prod.maxRiskScore >= 7.0
                                    ? 'text-red-300'
                                    : 'text-amber-200'
                                }`}
                              >
                                {prod.maxRiskScore.toFixed(2)}
                              </span>
                            </div>
                          </div>

                          <p className="text-xs text-slate-300 mt-1.5 line-clamp-2">
                            {prod.description}
                          </p>

                          <div className="grid grid-cols-3 gap-2 mt-3 pt-2.5 border-t border-slate-700/70 text-[11px]">
                            <div>
                              <span className="text-slate-300 block">
                                Unified Deps
                              </span>
                              <b className="font-mono text-white font-bold">
                                {prod.totalDeduplicatedPackages}
                              </b>
                            </div>
                            <div>
                              <span className="text-slate-300 block">
                                Risk Density
                              </span>
                              <b className="font-mono text-white font-bold">
                                {prod.riskDensity.toFixed(3)}
                              </b>
                            </div>
                            <div>
                              <span className="text-slate-300 block">
                                Default Mitig.
                              </span>
                              <b className="font-mono text-emerald-300 font-bold">
                                -{prod.defaultMitigationScore.toFixed(2)}
                              </b>
                            </div>
                          </div>

                          <div className="mt-3 pt-2.5 border-t border-slate-700/70 flex items-center justify-between">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedProductId(prod.productId);
                                setActiveTab('DEPENDENCY_TREE');
                              }}
                              className="text-xs font-bold text-indigo-300 hover:text-white flex items-center gap-1 group transition"
                            >
                              <span>View Dependency Tree</span>
                              <span className="group-hover:translate-x-0.5 transition-transform font-bold">→</span>
                            </button>
                            <span className="text-[10px] text-slate-300 font-mono">
                              Software & Containers
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

                {/* ECharts Analytics Row */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <BlastRadiusTreemap data={overview.blastRadius} />
                  <VelocityAreaChart data={overview.velocity} />
                </div>

                {/* Hotspots Scatter Plot */}
                <HotspotScatterPlot
                  productHotspots={overview.productHotspots}
                  repositoryHotspots={overview.repositoryHotspots}
                />

                {/* SLA Breach Matrix */}
                <SlaBreachMatrix
                  items={overview.slaBreaches}
                  onSelectFinding={(id) => setSelectedFindingId(id)}
                />
              </div>
            )}

            {activeTab === 'DEPENDENCY_TREE' && (
              <ProductDependencyTreeView
                products={overview.products}
                selectedProductId={
                  selectedProductId || overview.products[0]?.id || ''
                }
                onSelectProduct={(id) => setSelectedProductId(id)}
                onSelectFinding={(id) => setSelectedFindingId(id)}
                initialTreeData={overview.productDependencyTree}
              />
            )}

            {activeTab === 'CVE_FIRST' && (
              <CveExplorerView
                cves={overview.cveFirstView}
                onSelectFinding={(id) => setSelectedFindingId(id)}
              />
            )}

            {activeTab === 'GLOBAL_FEEDS' && (
              <GlobalFeedsAndVulnView
                canConfigure={canConfigureAndScan}
                onFeedsSynced={loadOverview}
              />
            )}

            {activeTab === 'CUSTOMERS' && (
              <CustomersDeploymentsView
                customers={overview.customers}
                onUpdated={loadOverview}
                onOpenCommsForCustomer={(customerId) => {
                  setCommsTargetCustomerId(customerId);
                  setActiveTab('CUSTOMER_COMMS');
                }}
              />
            )}

            {activeTab === 'CUSTOMER_COMMS' && (
              <CustomerCommsStudio
                customers={overview.customers}
                products={overview.products}
                initialCustomerId={commsTargetCustomerId}
                commsHistory={overview.customerCommsHistory}
                onRefresh={loadOverview}
              />
            )}

            {activeTab === 'ORG_CONFIG' && (
              <OrganizationConfigView
                currentUser={overview.currentUser}
                orgConfig={overview.organizationConfig}
                discoveredRepos={overview.discoveredRepositories}
                products={overview.products}
                onUpdated={loadOverview}
                onOpenOnboardingWizard={() => setShowOnboardingWizard(true)}
              />
            )}

            {activeTab === 'OPERATIONS' && (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
                <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3">
                  <h3 className="text-sm font-bold text-white">
                    Global Feed Deduplication, Async SBOM & Retention Controls
                  </h3>
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5">
                    <div className="flex justify-between">
                      <span className="text-slate-300">
                        Globally Deduplicated Packages Queried:
                      </span>
                      <b className="font-mono text-slate-100">
                        {overview.feedMetrics.uniqueGlobalPackagesCount} tuples
                        ({overview.feedMetrics.osvBatchCalls} batch calls)
                      </b>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-300">
                        Globally Deduplicated CVEs (EPSS / CISA KEV):
                      </span>
                      <b className="font-mono text-slate-100">
                        {overview.feedMetrics.uniqueGlobalCvesCount} CVEs (
                        {overview.feedMetrics.epssBatchCalls} EPSS /{' '}
                        {overview.feedMetrics.kevSyncCalls} KEV syncs)
                      </b>
                    </div>
                    <div className="flex justify-between items-center pt-2 border-t border-slate-800">
                      <span className="text-slate-200 font-medium">
                        GitHub Organization Copilot Entitlement:
                      </span>
                      <button
                        type="button"
                        onClick={handleToggleOrgCopilot}
                        className={`px-2.5 py-1 rounded font-semibold ${
                          overview.orgCopilotEnabled
                            ? 'bg-emerald-950 text-emerald-200 border border-emerald-500/50'
                            : 'bg-red-950 text-red-200 border border-red-500/50'
                        }`}
                      >
                        {overview.orgCopilotEnabled
                          ? 'ENABLED (Org Spend Active)'
                          : 'DISABLED (Will Error on AI Eval)'}
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="font-semibold text-slate-200">
                      Async GitHub SBOM Pipeline
                      (/dependency-graph/sbom/generate-report)
                    </div>
                    {overview.repositories.map((repo) => (
                      <div
                        key={repo.id}
                        className="flex items-center justify-between p-2 rounded bg-slate-950 border border-slate-800"
                      >
                        <div>
                          <span className="font-mono text-slate-200">
                            {repo.owner}/{repo.name}
                          </span>
                          <span className="ml-2 text-slate-300">
                            ({repo.totalDependencies} deps • Tags:{' '}
                            {repo.availableTags.join(', ')})
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleTriggerAsyncSbom(repo.id)}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-indigo-200 font-medium border border-slate-700"
                        >
                          Poll Async SBOM
                        </button>
                      </div>
                    ))}
                  </div>

                  <div className="pt-2 border-t border-slate-800 flex items-center justify-between">
                    <div>
                      <div className="font-semibold text-slate-200">
                        Post-Fix Vulnerability Data Retention Janitor
                      </div>
                      <div className="text-slate-300">
                        Purges PATCHED findings N months after fix resolution
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={handleRetentionCleanup}
                      className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold"
                    >
                      Run Retention Purge Now
                    </button>
                  </div>
                </div>

                {/* Resend Email Notification Audit Log */}
                <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3">
                  <h3 className="text-sm font-bold text-white">
                    Resend Email Delivery Audit Log (Admin & Customer Comms)
                  </h3>
                  <div className="space-y-2 max-h-96 overflow-y-auto no-scrollbar pr-1">
                    {overview.recentNotifications.length === 0 ? (
                      <div className="text-slate-300 italic">
                        No Resend emails logged yet in this session. Trigger a
                        feed escalation, remediation, or customer comm to test.
                      </div>
                    ) : (
                      overview.recentNotifications.map((n) => (
                        <div
                          key={n.id}
                          className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1"
                        >
                          <div className="flex items-center justify-between">
                            <span className="px-2 py-0.5 rounded bg-indigo-950 text-indigo-200 border border-indigo-400/40 font-mono text-[10px] font-semibold">
                              {n.eventType}
                            </span>
                            <span className="font-mono text-[10px] text-slate-300">
                              {n.resendEmailId}
                            </span>
                          </div>
                          <div className="font-semibold text-slate-100">
                            {n.subject}
                          </div>
                          <div className="text-[11px] text-slate-300">
                            To: {n.recipients.join(', ')} •{' '}
                            {n.deliveredAt.slice(0, 19).replace('T', ' ')}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </main>

      <FindingGovernanceDrawer
        findingId={selectedFindingId}
        onClose={() => setSelectedFindingId(null)}
        onUpdated={loadOverview}
      />

      {/* Re-authenticate with GitHub Session Expired Modal */}
      {authExpiredModal.show && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="auth-expired-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-sm"
        >
          <div className="bg-slate-900 border border-slate-700/90 rounded-2xl p-6 sm:p-8 max-w-lg w-full shadow-2xl text-center space-y-5">
            <div className="w-14 h-14 mx-auto rounded-2xl bg-amber-500/10 border border-amber-500/40 flex items-center justify-center text-amber-400">
              <svg
                className="w-7 h-7 fill-none stroke-current stroke-2"
                viewBox="0 0 24 24"
                aria-hidden="true"
              >
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="8" x2="12" y2="12" />
                <line x1="12" y1="16" x2="12.01" y2="16" />
              </svg>
            </div>

            <div className="space-y-2">
              <h2
                id="auth-expired-title"
                className="text-xl font-bold text-white tracking-wide"
              >
                GitHub Session Expired
              </h2>
              <p className="text-xs text-slate-300 leading-relaxed max-w-sm mx-auto">
                {authExpiredModal.message ||
                  'Your GitHub access token has expired and could not be automatically refreshed. Please sign in again with your GitHub account to restore full access.'}
              </p>
              {authExpiredModal.code && (
                <div className="inline-block px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-400">
                  Code: {authExpiredModal.code}
                </div>
              )}
            </div>

            <div className="flex flex-col gap-2.5 pt-2">
              <a
                href={authExpiredModal.loginUrl}
                className="w-full py-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-bold text-xs transition flex items-center justify-center gap-2 shadow-lg shadow-indigo-600/30"
              >
                <svg
                  className="w-4 h-4 fill-current"
                  viewBox="0 0 24 24"
                  aria-hidden="true"
                >
                  <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
                </svg>
                <span>Sign in again with GitHub</span>
              </a>

              {overview?.demoModeEnabled !== false && (
                <button
                  type="button"
                  onClick={async () => {
                    setAuthExpiredModal((prev) => ({ ...prev, show: false }));
                    await handleSwitchToDemo();
                  }}
                  className="w-full py-2 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 text-amber-200 font-bold text-xs transition border border-slate-700"
                >
                  Continue with Demo Mode
                </button>
              )}

              <button
                type="button"
                onClick={() =>
                  setAuthExpiredModal((prev) => ({ ...prev, show: false }))
                }
                className="text-[11px] text-slate-400 hover:text-slate-200 font-medium transition pt-1"
              >
                Dismiss notice (read-only view)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
