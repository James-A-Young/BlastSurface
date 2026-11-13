import React, { useCallback, useEffect, useState } from 'react';
import type {
  FeedSourceSyncStatus,
  GlobalFeedSettingsDto,
  GlobalFeedStatusResponse,
  GlobalVulnerabilitySearchItemDto,
  GlobalVulnerabilitySearchResponse,
} from '../../../packages/shared/src/index.ts';
import { api } from '../api/client.ts';

interface GlobalFeedsAndVulnViewProps {
  canConfigure: boolean;
  onFeedsSynced?: () => Promise<void> | void;
}

const statusBadgeStyle = (status: FeedSourceSyncStatus) => {
  if (status === 'OK') {
    return 'bg-emerald-950 text-emerald-200 border-emerald-500/60';
  }
  if (status === 'SKIPPED') {
    return 'bg-slate-800 text-slate-200 border-slate-600';
  }
  return 'bg-red-950 text-red-200 border-red-500/60';
};

export const GlobalFeedsAndVulnView: React.FC<GlobalFeedsAndVulnViewProps> = ({
  canConfigure,
  onFeedsSynced,
}) => {
  const [feedStatus, setFeedStatus] =
    useState<GlobalFeedStatusResponse | null>(null);
  const [settingsForm, setSettingsForm] =
    useState<GlobalFeedSettingsDto | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [banner, setBanner] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  // Vulnerability Explorer state
  const [searchQuery, setSearchQuery] = useState('');
  const [inCisaKevOnly, setInCisaKevOnly] = useState(false);
  const [minCvss, setMinCvss] = useState<number>(0);
  const [ecosystem, setEcosystem] = useState('');
  const [page, setPage] = useState(1);
  const [vulnResults, setVulnResults] =
    useState<GlobalVulnerabilitySearchResponse | null>(null);
  const [searching, setSearching] = useState(false);
  const [expandedVulnId, setExpandedVulnId] = useState<string | null>(null);

  // Live OSV.dev Lookup state
  const [liveLookupId, setLiveLookupId] = useState('');
  const [liveLookupLoading, setLiveLookupLoading] = useState(false);
  const [liveLookupItem, setLiveLookupItem] =
    useState<GlobalVulnerabilitySearchItemDto | null>(null);
  const [liveLookupError, setLiveLookupError] = useState<string | null>(null);

  const loadFeedStatus = useCallback(async () => {
    try {
      const data = await api.getGlobalFeedStatus();
      setFeedStatus(data);
      setSettingsForm(data.settings);
    } catch (err) {
      setBanner({
        type: 'error',
        text:
          err instanceof Error
            ? err.message
            : 'Failed to load global feed status.',
      });
    }
  }, []);

  const runSearch = useCallback(
    async (targetPage = page) => {
      setSearching(true);
      try {
        const res = await api.searchGlobalVulnerabilities({
          q: searchQuery.trim() || undefined,
          inCisaKev: inCisaKevOnly,
          minCvss: minCvss > 0 ? minCvss : undefined,
          ecosystem: ecosystem || undefined,
          page: targetPage,
          pageSize: 15,
        });
        setVulnResults(res);
      } catch (err) {
        setBanner({
          type: 'error',
          text:
            err instanceof Error
              ? err.message
              : 'Failed to search global vulnerabilities.',
        });
      } finally {
        setSearching(false);
      }
    },
    [searchQuery, inCisaKevOnly, minCvss, ecosystem, page]
  );

  useEffect(() => {
    loadFeedStatus();
  }, [loadFeedStatus]);

  useEffect(() => {
    runSearch(page);
  }, [runSearch, page]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canConfigure || !settingsForm) return;
    setSavingSettings(true);
    setBanner(null);
    try {
      const updated = await api.updateGlobalFeedSettings(settingsForm);
      setFeedStatus(updated);
      setSettingsForm(updated.settings);
      setBanner({
        type: 'success',
        text: 'Global threat feed settings saved and persisted.',
      });
    } catch (err) {
      setBanner({
        type: 'error',
        text:
          err instanceof Error
            ? err.message
            : 'Failed to save global feed settings.',
      });
    } finally {
      setSavingSettings(false);
    }
  };

  const handleSyncNow = async () => {
    if (!canConfigure || syncing) return;
    setSyncing(true);
    setBanner(null);
    try {
      const res = await api.triggerGlobalFeedsSync();
      await loadFeedStatus();
      await runSearch(1);
      if (onFeedsSynced) {
        await onFeedsSynced();
      }
      setBanner({
        type: 'success',
        text: `Sync complete in ${res.syncLog.durationMs}ms: queried ${res.uniquePackagesQueriedInSingleOsvBatch} packages & ${res.uniqueCvesQueriedInSingleEpssBatch} CVEs (${res.newVulnerabilitiesAddedCount} new vulns, ${res.newFindingsDiscoveredCount} new findings).`,
      });
    } catch (err) {
      setBanner({
        type: 'error',
        text:
          err instanceof Error ? err.message : 'Global feed sync failed.',
      });
    } finally {
      setSyncing(false);
    }
  };

  const handleLiveLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = liveLookupId.trim();
    if (!id) return;
    setLiveLookupLoading(true);
    setLiveLookupError(null);
    setLiveLookupItem(null);
    try {
      const res = await api.lookupLiveOsvVulnerability(id);
      setLiveLookupItem(res.item);
    } catch (err) {
      setLiveLookupError(
        err instanceof Error ? err.message : 'Live OSV.dev lookup failed.'
      );
    } finally {
      setLiveLookupLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white">
            Global Threat Feeds, Settings & Vulnerability Explorer
          </h2>
          <p className="text-xs text-slate-300 mt-1 max-w-2xl">
            View and configure live OSV.dev, FIRST EPSS, and CISA KEV threat
            intelligence feeds, inspect sync diagnostics, and search all
            cataloged vulnerabilities across your global dependency graph.
          </p>
        </div>
        <button
          type="button"
          onClick={handleSyncNow}
          disabled={!canConfigure || syncing}
          className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-bold shadow transition"
        >
          {syncing ? 'Syncing Live Feeds...' : 'Sync Global Feeds Now'}
        </button>
      </div>

      {banner && (
        <div
          role="status"
          className={`px-4 py-3 rounded-xl border text-xs font-medium flex items-center justify-between ${
            banner.type === 'success'
              ? 'bg-emerald-950/80 border-emerald-500/60 text-emerald-100'
              : 'bg-red-950/80 border-red-500/60 text-red-100'
          }`}
        >
          <span>{banner.text}</span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="text-xs font-bold underline ml-4"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Feed Metrics Summary */}
      {feedStatus && (
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-300">
              Global Packages
            </div>
            <div className="text-xl font-mono font-bold text-white mt-1">
              {feedStatus.metrics.uniqueGlobalPackagesCount}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-300">
              Cataloged CVEs
            </div>
            <div className="text-xl font-mono font-bold text-indigo-300 mt-1">
              {feedStatus.metrics.uniqueGlobalCvesCount}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-300">
              CISA KEV Matches
            </div>
            <div className="text-xl font-mono font-bold text-red-300 mt-1">
              {feedStatus.metrics.cisaKevCount}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-300">
              OSV Batch Calls
            </div>
            <div className="text-xl font-mono font-bold text-slate-100 mt-1">
              {feedStatus.metrics.osvBatchCalls}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-300">
              EPSS / KEV Syncs
            </div>
            <div className="text-xl font-mono font-bold text-slate-100 mt-1">
              {feedStatus.metrics.epssBatchCalls} /{' '}
              {feedStatus.metrics.kevSyncCalls}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-[11px] font-bold uppercase tracking-wider text-slate-300">
              Last Synced
            </div>
            <div className="text-xs font-mono text-slate-100 mt-1.5">
              {new Date(
                feedStatus.metrics.lastGlobalFeedSyncAt
              ).toLocaleString()}
            </div>
          </div>
        </div>
      )}

      {/* Feed Configuration & Sync History Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Global Feed Settings Form */}
        {settingsForm && (
          <form
            onSubmit={handleSaveSettings}
            className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-bold text-white">
                  Feed Sources & Endpoint Configuration
                </h3>
                <p className="text-xs text-slate-300 mt-0.5">
                  Enable/disable feeds or customize upstream API endpoints.
                </p>
              </div>
              <span className="text-[11px] font-mono text-slate-300">
                Updated{' '}
                {new Date(settingsForm.updatedAt).toLocaleTimeString()}
              </span>
            </div>

            {/* OSV.dev */}
            <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 space-y-2">
              <label className="flex items-center justify-between text-xs font-bold text-white cursor-pointer">
                <span>OSV.dev Vulnerability Batch API</span>
                <input
                  type="checkbox"
                  checked={settingsForm.osvEnabled}
                  disabled={!canConfigure}
                  onChange={(e) =>
                    setSettingsForm({
                      ...settingsForm,
                      osvEnabled: e.target.checked,
                    })
                  }
                  className="h-4 w-4 accent-indigo-500"
                />
              </label>
              <input
                type="url"
                value={settingsForm.osvApiBaseUrl}
                disabled={!canConfigure}
                onChange={(e) =>
                  setSettingsForm({
                    ...settingsForm,
                    osvApiBaseUrl: e.target.value,
                  })
                }
                aria-label="OSV.dev API Base URL"
                className="w-full px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
              />
            </div>

            {/* FIRST EPSS */}
            <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 space-y-2">
              <label className="flex items-center justify-between text-xs font-bold text-white cursor-pointer">
                <span>FIRST EPSS Probability Feed</span>
                <input
                  type="checkbox"
                  checked={settingsForm.epssEnabled}
                  disabled={!canConfigure}
                  onChange={(e) =>
                    setSettingsForm({
                      ...settingsForm,
                      epssEnabled: e.target.checked,
                    })
                  }
                  className="h-4 w-4 accent-indigo-500"
                />
              </label>
              <input
                type="url"
                value={settingsForm.epssApiBaseUrl}
                disabled={!canConfigure}
                onChange={(e) =>
                  setSettingsForm({
                    ...settingsForm,
                    epssApiBaseUrl: e.target.value,
                  })
                }
                aria-label="FIRST EPSS API Base URL"
                className="w-full px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
              />
            </div>

            {/* CISA KEV */}
            <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 space-y-2">
              <label className="flex items-center justify-between text-xs font-bold text-white cursor-pointer">
                <span>CISA Known Exploited Vulnerabilities (KEV)</span>
                <input
                  type="checkbox"
                  checked={settingsForm.cisaKevEnabled}
                  disabled={!canConfigure}
                  onChange={(e) =>
                    setSettingsForm({
                      ...settingsForm,
                      cisaKevEnabled: e.target.checked,
                    })
                  }
                  className="h-4 w-4 accent-indigo-500"
                />
              </label>
              <input
                type="url"
                value={settingsForm.cisaKevFeedUrl}
                disabled={!canConfigure}
                onChange={(e) =>
                  setSettingsForm({
                    ...settingsForm,
                    cisaKevFeedUrl: e.target.value,
                  })
                }
                aria-label="CISA KEV JSON Feed URL"
                className="w-full px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-slate-100"
              />
            </div>

            <div className="flex items-center justify-between gap-4 pt-1">
              <label className="flex items-center gap-2 text-xs text-slate-200">
                <span>Sync Interval (hours):</span>
                <input
                  type="number"
                  min={1}
                  max={168}
                  disabled={!canConfigure}
                  value={settingsForm.syncIntervalHours}
                  onChange={(e) =>
                    setSettingsForm({
                      ...settingsForm,
                      syncIntervalHours: Number(e.target.value) || 6,
                    })
                  }
                  className="w-20 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-white"
                />
              </label>

              <button
                type="submit"
                disabled={!canConfigure || savingSettings}
                className="px-4 py-1.5 rounded-lg bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50 text-white text-xs font-bold transition"
              >
                {savingSettings ? 'Saving...' : 'Save Feed Settings'}
              </button>
            </div>
          </form>
        )}

        {/* Sync History & Diagnostics */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-3 flex flex-col">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-white">
              Sync Execution History & Diagnostics
            </h3>
            <p className="text-xs text-slate-300 mt-0.5">
              Live request telemetry from OSV.dev, FIRST EPSS, and CISA KEV.
            </p>
          </div>

          <div className="space-y-2.5 overflow-y-auto max-h-[360px] pr-1">
            {(!feedStatus || feedStatus.syncHistory.length === 0) && (
              <div className="text-xs text-slate-300 py-8 text-center border border-dashed border-slate-800 rounded-lg">
                No sync executions recorded in this session yet. Click{' '}
                <b>Sync Global Feeds Now</b> to run a live feed sync and inspect
                results.
              </div>
            )}
            {feedStatus?.syncHistory.map((log) => (
              <div
                key={log.id}
                className="p-3 rounded-lg bg-slate-950/90 border border-slate-800 space-y-2 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-bold text-white">
                    {new Date(log.syncedAt).toLocaleString()}
                  </span>
                  <span className="text-[11px] font-mono text-slate-300">
                    {log.trigger} • {log.durationMs}ms •{' '}
                    {log.uniquePackagesQueried} pkgs / {log.uniqueCvesQueried}{' '}
                    CVEs
                  </span>
                </div>
                <div className="space-y-1 text-[11px]">
                  <div className="flex items-start gap-2">
                    <span
                      className={`px-1.5 py-0.5 rounded border font-mono font-bold shrink-0 ${statusBadgeStyle(
                        log.osvStatus
                      )}`}
                    >
                      OSV: {log.osvStatus}
                    </span>
                    <span className="text-slate-200">{log.osvMessage}</span>
                  </div>
                  <div className="flex items-start gap-2">
                    <span
                      className={`px-1.5 py-0.5 rounded border font-mono font-bold shrink-0 ${statusBadgeStyle(
                        log.epssStatus
                      )}`}
                    >
                      EPSS: {log.epssStatus}
                    </span>
                    <span className="text-slate-200">{log.epssMessage}</span>
                  </div>
                  <div className="flex items-start gap-2">
                    <span
                      className={`px-1.5 py-0.5 rounded border font-mono font-bold shrink-0 ${statusBadgeStyle(
                        log.kevStatus
                      )}`}
                    >
                      KEV: {log.kevStatus}
                    </span>
                    <span className="text-slate-200">{log.kevMessage}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live OSV.dev Lookup Tool */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-3">
        <div>
          <h3 className="text-sm font-bold text-white">
            Live OSV.dev CVE / GHSA Lookup
          </h3>
          <p className="text-xs text-slate-300 mt-0.5">
            Query OSV.dev directly for any CVE or GHSA identifier (e.g.{' '}
            <code className="font-mono text-indigo-200">CVE-2024-3094</code> or{' '}
            <code className="font-mono text-indigo-200">
              GHSA-rv95-896h-c2vc
            </code>
            ) to inspect upstream advisory data.
          </p>
        </div>

        <form onSubmit={handleLiveLookup} className="flex flex-wrap gap-2">
          <input
            type="text"
            value={liveLookupId}
            onChange={(e) => setLiveLookupId(e.target.value)}
            placeholder="Enter CVE-YYYY-NNNN or GHSA-xxxx-xxxx-xxxx..."
            className="flex-1 min-w-[240px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white placeholder-slate-400"
          />
          <button
            type="submit"
            disabled={liveLookupLoading || !liveLookupId.trim()}
            className="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-white text-xs font-bold border border-slate-600 transition"
          >
            {liveLookupLoading ? 'Querying OSV.dev...' : 'Lookup on OSV.dev'}
          </button>
        </form>

        {liveLookupError && (
          <div className="text-xs text-red-200 bg-red-950/70 border border-red-500/50 rounded-lg px-3 py-2">
            {liveLookupError}
          </div>
        )}

        {liveLookupItem && (
          <div className="p-4 rounded-lg bg-slate-950 border border-indigo-500/50 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono font-bold text-sm text-white">
                  {liveLookupItem.id}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-100 font-mono text-xs">
                  CVSS {liveLookupItem.cvssBaseScore.toFixed(1)}
                </span>
                {liveLookupItem.aliases.length > 0 && (
                  <span className="text-[11px] font-mono text-slate-300">
                    Aliases: {liveLookupItem.aliases.join(', ')}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => setLiveLookupItem(null)}
                className="text-xs text-slate-300 hover:text-white underline"
              >
                Close
              </button>
            </div>
            <div className="text-xs font-semibold text-indigo-200">
              {liveLookupItem.summary}
            </div>
            <p className="text-xs text-slate-200 whitespace-pre-wrap max-h-40 overflow-y-auto">
              {liveLookupItem.details}
            </p>
            {liveLookupItem.affectedPackages.length > 0 && (
              <div className="pt-2 border-t border-slate-800 flex flex-wrap gap-1.5">
                {liveLookupItem.affectedPackages.map((p, idx) => (
                  <span
                    key={`${p.packageId}-${idx}`}
                    className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-[11px] font-mono text-slate-200"
                  >
                    {p.ecosystem}:{p.name}
                    {p.fixedVersion ? ` (fix >= ${p.fixedVersion})` : ''}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Global Vulnerability Catalog Explorer & Search */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div>
            <h3 className="text-sm font-bold text-white">
              Global Vulnerability Catalog Explorer
            </h3>
            <p className="text-xs text-slate-300 mt-0.5">
              Search and filter all vulnerabilities stored in the global threat
              catalog, including affected packages and organization findings.
            </p>
          </div>
          {vulnResults && (
            <span className="text-xs font-mono text-slate-200">
              {vulnResults.total} matching vulnerability(s)
            </span>
          )}
        </div>

        {/* Search & Filter Controls */}
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
              setPage(1);
            }}
            placeholder="Search CVE ID, alias, package name, or summary..."
            aria-label="Search global vulnerabilities"
            className="flex-1 min-w-[240px] px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white placeholder-slate-400"
          />

          <select
            value={minCvss}
            onChange={(e) => {
              setMinCvss(Number(e.target.value));
              setPage(1);
            }}
            aria-label="Minimum CVSS score"
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
          >
            <option value={0}>All CVSS</option>
            <option value={4}>CVSS ≥ 4.0 (Medium+)</option>
            <option value={7}>CVSS ≥ 7.0 (High+)</option>
            <option value={9}>CVSS ≥ 9.0 (Critical)</option>
          </select>

          <select
            value={ecosystem}
            onChange={(e) => {
              setEcosystem(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by ecosystem"
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
          >
            <option value="">All Ecosystems</option>
            <option value="npm">npm</option>
            <option value="pypi">pypi</option>
            <option value="golang">golang</option>
            <option value="maven">maven</option>
            <option value="githubactions">githubactions</option>
          </select>

          <label className="flex items-center gap-1.5 text-xs font-bold text-slate-200 cursor-pointer px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-700">
            <input
              type="checkbox"
              checked={inCisaKevOnly}
              onChange={(e) => {
                setInCisaKevOnly(e.target.checked);
                setPage(1);
              }}
              className="h-3.5 w-3.5 accent-red-500"
            />
            <span>CISA KEV Only</span>
          </label>
        </div>

        {/* Results List */}
        {searching && (
          <div className="text-xs text-slate-300 py-4">
            Searching global vulnerability catalog...
          </div>
        )}

        {!searching && vulnResults && vulnResults.items.length === 0 && (
          <div className="text-xs text-slate-300 py-8 text-center border border-dashed border-slate-800 rounded-lg">
            No vulnerabilities matched your current search criteria.
          </div>
        )}

        <div className="space-y-2.5">
          {vulnResults?.items.map((vuln) => {
            const isExpanded = expandedVulnId === vuln.id;
            return (
              <div
                key={vuln.id}
                className="bg-slate-950/90 border border-slate-800 rounded-lg p-3.5 space-y-2"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-bold text-sm text-white">
                        {vuln.id}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-xs font-bold border ${
                          vuln.cvssBaseScore >= 9.0
                            ? 'bg-red-950 text-red-200 border-red-500/60'
                            : vuln.cvssBaseScore >= 7.0
                              ? 'bg-amber-950 text-amber-200 border-amber-500/60'
                              : 'bg-slate-800 text-slate-100 border-slate-600'
                        }`}
                      >
                        CVSS {vuln.cvssBaseScore.toFixed(1)}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-indigo-950 text-indigo-200 border border-indigo-500/50 font-mono text-xs">
                        EPSS {(vuln.epssProbability * 100).toFixed(1)}%
                      </span>
                      {vuln.inCisaKev && (
                        <span className="px-2 py-0.5 rounded bg-red-950 text-red-200 border border-red-500/70 text-xs font-bold">
                          CISA KEV ({vuln.kevDateAdded})
                        </span>
                      )}
                      {vuln.orgFindingsCount > 0 && (
                        <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-200 border border-emerald-500/50 text-xs font-bold">
                          {vuln.orgFindingsCount} Org Finding(s)
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-200">{vuln.summary}</p>
                  </div>

                  <button
                    type="button"
                    onClick={() =>
                      setExpandedVulnId(isExpanded ? null : vuln.id)
                    }
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-bold border border-slate-700"
                  >
                    {isExpanded ? 'Hide Details' : 'Inspect'}
                  </button>
                </div>

                {isExpanded && (
                  <div className="pt-2.5 mt-2 border-t border-slate-800 space-y-2.5 text-xs">
                    <p className="text-slate-200 whitespace-pre-wrap">
                      {vuln.details}
                    </p>
                    {vuln.aliases.length > 0 && (
                      <div className="text-[11px] font-mono text-slate-300">
                        Aliases: {vuln.aliases.join(', ')}
                      </div>
                    )}
                    <div>
                      <div className="text-[11px] font-bold text-slate-200 mb-1">
                        Affected Cataloged Packages (
                        {vuln.affectedPackages.length}):
                      </div>
                      {vuln.affectedPackages.length === 0 ? (
                        <span className="text-[11px] text-slate-400">
                          No packages in local catalog linked yet.
                        </span>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {vuln.affectedPackages.map((pkg) => (
                            <span
                              key={pkg.packageId}
                              className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[11px] text-slate-100"
                            >
                              {pkg.ecosystem}:{pkg.name}@{pkg.version}
                              {pkg.fixedVersion
                                ? ` → fix: ${pkg.fixedVersion}`
                                : ' (no fix)'}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                    {vuln.affectedRepositoryNames.length > 0 && (
                      <div className="text-[11px] text-slate-200">
                        <b>Affected Repositories in Active Org:</b>{' '}
                        <span className="font-mono text-indigo-200">
                          {vuln.affectedRepositoryNames.join(', ')}
                        </span>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Pagination */}
        {vulnResults && vulnResults.totalPages > 1 && (
          <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs text-slate-200">
            <span>
              Page {vulnResults.page} of {vulnResults.totalPages}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={vulnResults.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white font-bold border border-slate-700"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={vulnResults.page >= vulnResults.totalPages}
                onClick={() =>
                  setPage((p) => Math.min(vulnResults.totalPages, p + 1))
                }
                className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white font-bold border border-slate-700"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
