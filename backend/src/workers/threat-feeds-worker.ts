import {
  calculateSlaDueDate,
  evaluateRiskScore,
  type FeedSourceSyncStatus,
  type GlobalFeedSyncLogDto,
} from '../../../packages/shared/src/index.ts';
import type { BlastSurfaceStore } from '../db/store.ts';
import {
  resolveMinimalNonVulnerableVersion,
  type OsvRangeEvent,
} from '../patcher/version-resolver.ts';
import type { ResendNotifierService } from '../services/resend-notifier.ts';
import type {
  ReEvaluationSummary,
  RiskEvaluationService,
} from '../services/risk-evaluator.ts';

export interface OsvVulnerabilityPayload {
  packageTuple: { ecosystem: string; name: string; version: string };
  cveId: string;
  aliases?: string[];
  summary: string;
  details: string;
  cvssBaseScore: number;
  attackVector?: string;
  events: OsvRangeEvent[];
  isComplexUpgrade?: boolean;
  releaseNotesUrl?: string | null;
}

export interface EpssScoreDelta {
  cveId: string;
  epssProbability: number;
  epssPercentile: number;
}

export interface CisaKevEntry {
  cveID: string;
  dateAdded: string;
}

export interface GlobalFeedSyncResult {
  uniquePackagesQueriedInSingleOsvBatch: number;
  uniqueCvesQueriedInSingleEpssBatch: number;
  cisaKevCatalogChecked: boolean;
  newFindingsDiscoveredCount: number;
  newVulnerabilitiesAddedCount: number;
  syncLog: GlobalFeedSyncLogDto;
  reEvaluation: ReEvaluationSummary;
}

function mapToOsvEcosystem(ecosystem: string): string | null {
  const normalized = ecosystem.toLowerCase();
  if (normalized === 'npm') return 'npm';
  if (normalized === 'pypi' || normalized === 'pip') return 'PyPI';
  if (normalized === 'golang' || normalized === 'go') return 'Go';
  if (normalized === 'maven') return 'Maven';
  if (normalized === 'cargo') return 'crates.io';
  if (normalized === 'nuget') return 'NuGet';
  if (normalized === 'gem' || normalized === 'rubygems') return 'RubyGems';
  if (normalized === 'githubactions') return 'GitHub Actions';
  return null;
}

function parseCvssFromOsv(vulnData: {
  severity?: Array<{ type?: string; score?: string }>;
  database_specific?: { severity?: string; cvss?: { score?: number } };
}): number {
  if (typeof vulnData.database_specific?.cvss?.score === 'number') {
    return vulnData.database_specific.cvss.score;
  }
  const sevLabel = vulnData.database_specific?.severity?.toUpperCase();
  if (sevLabel === 'CRITICAL') return 9.2;
  if (sevLabel === 'HIGH') return 7.8;
  if (sevLabel === 'MODERATE' || sevLabel === 'MEDIUM') return 5.5;
  if (sevLabel === 'LOW') return 3.1;
  return 7.0;
}

/**
 * Global Threat Enrichment Feed Worker (OSV.dev, FIRST EPSS, CISA KEV).
 *
 * Efficiency Guarantee:
 * - Queries external feeds ONCE globally across all deduplicated (ecosystem, name, version)
 *   packages and unique CVE IDs—never per-product or per-repository.
 * - Continuously re-evaluates lower-scored issues when EPSS probabilities or CISA KEV status update,
 *   triggering auto-remediation and Resend admin alerts when any finding crosses threshold.
 */
export class ThreatFeedsWorker {
  private readonly store: BlastSurfaceStore;
  private readonly riskEvaluator: RiskEvaluationService;
  private readonly notifier: ResendNotifierService;

  constructor(
    storeInstance: BlastSurfaceStore,
    riskEvaluator: RiskEvaluationService,
    notifier: ResendNotifierService
  ) {
    this.store = storeInstance;
    this.riskEvaluator = riskEvaluator;
    this.notifier = notifier;
  }

  public async syncGlobalFeedsAndReEvaluate(inject?: {
    osvPayloads?: OsvVulnerabilityPayload[];
    epssDeltas?: EpssScoreDelta[];
    cisaKevEntries?: CisaKevEntry[];
    trigger?: 'MANUAL' | 'SCHEDULED' | 'STARTUP';
  }): Promise<GlobalFeedSyncResult> {
    const startedAt = Date.now();
    const settings = this.store.globalFeedSettings;

    // 1. Deduplicate all packages globally by (ecosystem, name, version)
    const uniquePackageMap = new Map<string, string>();
    for (const pkg of this.store.packages.values()) {
      const tupleKey = `${pkg.ecosystem}:${pkg.name}@${pkg.version}`;
      uniquePackageMap.set(tupleKey, pkg.id);
      pkg.lastOsvSyncedAt = new Date();
    }
    this.store.feedMetrics.osvBatchCalls += 1;

    let newFindingsDiscoveredCount = 0;
    let newVulnerabilitiesAddedCount = 0;

    let osvStatus: FeedSourceSyncStatus = 'OK';
    let osvMessage = '';
    let epssStatus: FeedSourceSyncStatus = 'OK';
    let epssMessage = '';
    let kevStatus: FeedSourceSyncStatus = 'OK';
    let kevMessage = '';

    // 2. Process OSV.dev batch payloads (either injected or live from api.osv.dev)
    let osvPayloadsToProcess: OsvVulnerabilityPayload[] =
      inject?.osvPayloads ?? [];

    if (!inject?.osvPayloads) {
      if (!settings.osvEnabled) {
        osvStatus = 'SKIPPED';
        osvMessage = 'OSV.dev feed disabled in Global Feed Settings.';
      } else {
        try {
          const liveOsv = await this.fetchLiveOsvBatch(
            settings.osvApiBaseUrl
          );
          osvPayloadsToProcess = liveOsv.payloads;
          osvStatus = 'OK';
          osvMessage = `Queried ${liveOsv.queriedCount} package(s) via ${settings.osvApiBaseUrl}/querybatch; ${liveOsv.payloads.length} vulnerability match(es).`;
        } catch (err) {
          osvStatus = 'ERROR';
          osvMessage =
            err instanceof Error ? err.message : 'OSV.dev batch query failed';
        }
      }
    } else {
      osvMessage = `Processed ${osvPayloadsToProcess.length} injected OSV payload(s).`;
    }

    if (osvPayloadsToProcess.length > 0) {
      for (const item of osvPayloadsToProcess) {
        const tupleKey = `${item.packageTuple.ecosystem}:${item.packageTuple.name}@${item.packageTuple.version}`;
        const pkgId = uniquePackageMap.get(tupleKey);
        if (!pkgId) continue;

        const existingVuln = this.store.vulnerabilities.get(item.cveId);
        if (!existingVuln) {
          newVulnerabilitiesAddedCount++;
          this.store.vulnerabilities.set(item.cveId, {
            id: item.cveId,
            aliases: item.aliases ?? [],
            summary: item.summary,
            details: item.details,
            cvssBaseScore: item.cvssBaseScore,
            attackVector: item.attackVector ?? 'NETWORK',
            epssProbability: 0.05,
            epssPercentile: 0.5,
            inCisaKev: false,
            kevDateAdded: null,
            publishedAt: new Date(),
            lastEnrichedAt: new Date(),
          });
        } else {
          existingVuln.cvssBaseScore = item.cvssBaseScore;
          existingVuln.summary = item.summary;
          existingVuln.details = item.details;
          existingVuln.lastEnrichedAt = new Date();
        }

        const versionRes = resolveMinimalNonVulnerableVersion(
          item.packageTuple.version,
          item.events
        );

        const pvKey = `pv-${pkgId}-${item.cveId}`;
        this.store.packageVulnerabilities.set(pvKey, {
          id: pvKey,
          packageId: pkgId,
          vulnerabilityId: item.cveId,
          fixedVersion: versionRes.minimalFixedVersion,
          isComplexUpgrade:
            item.isComplexUpgrade ?? versionRes.isMajorBreakingUpgrade,
          releaseNotesUrl: item.releaseNotesUrl ?? null,
        });

        // Create RepoVulnerabilityFinding for every repository using this global package
        const dependentEdges = Array.from(
          this.store.dependencyMap.values()
        ).filter((d) => d.packageId === pkgId);

        for (const edge of dependentEdges) {
          const alreadyExists = Array.from(this.store.findings.values()).some(
            (f) =>
              f.repositoryId === edge.repositoryId &&
              f.packageId === pkgId &&
              f.vulnerabilityId === item.cveId &&
              f.gitRef === edge.gitRef
          );
          if (alreadyExists) continue;

          const repo = this.store.repositories.get(edge.repositoryId)!;
          const product = this.store.products.get(repo.productId)!;
          const vuln = this.store.vulnerabilities.get(item.cveId)!;

          const breakdown = evaluateRiskScore({
            cvssBaseScore: vuln.cvssBaseScore,
            epssProbability: vuln.epssProbability,
            inCisaKev: vuln.inCisaKev,
            hostingMitigationFactor: product.defaultMitigationScore,
          });
          const discoveredAt = new Date();
          const { slaDueAt } = calculateSlaDueDate(discoveredAt, {
            riskScore: breakdown.finalRiskScore,
            cvssBaseScore: vuln.cvssBaseScore,
            inCisaKev: vuln.inCisaKev,
          });

          const findingId = `finding-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
          this.store.findings.set(findingId, {
            id: findingId,
            repositoryId: repo.id,
            packageId: pkgId,
            vulnerabilityId: vuln.id,
            gitRef: edge.gitRef,
            riskScore: breakdown.finalRiskScore,
            baseFormulaScore: breakdown.rawThreatScore,
            hostingMitigationApplied: breakdown.hostingMitigationDeduction,
            aiMitigationApplied: 0.0,
            copilotAnalysisDoc: null,
            lastCopilotEvaluatedAt: null,
            status: 'OPEN',
            remediationPrNumber: null,
            remediationPrUrl: null,
            remediationBranch: null,
            remediationIssueNumber: null,
            remediationIssueUrl: null,
            copilotAssignedToIssue: false,
            discoveredAt,
            resolvedAt: null,
            slaDueAt,
          });
          newFindingsDiscoveredCount++;

          await this.notifier.sendEmail({
            productId: product.id,
            findingId,
            eventType: 'NEW_VULNERABILITY',
            to: product.adminEmails,
            subject: `[BlastSurface New Vulnerability] ${vuln.id} detected in ${product.name} (${repo.owner}/${repo.name})`,
            markdownOrTextBody: `New vulnerability ${vuln.id} (${vuln.summary}) detected in ${item.packageTuple.name}@${item.packageTuple.version}. Initial Risk Score: ${breakdown.finalRiskScore.toFixed(2)}.`,
          });
        }
      }
    }

    // 3. Process FIRST EPSS Daily Delta once globally across unique CVEs
    const uniqueCveIds = Array.from(this.store.vulnerabilities.keys());
    this.store.feedMetrics.epssBatchCalls += 1;
    let epssDeltasToApply: EpssScoreDelta[] = inject?.epssDeltas ?? [];

    if (!inject?.epssDeltas) {
      if (!settings.epssEnabled) {
        epssStatus = 'SKIPPED';
        epssMessage = 'FIRST EPSS feed disabled in Global Feed Settings.';
      } else {
        try {
          epssDeltasToApply = await this.fetchLiveEpssBatch(
            settings.epssApiBaseUrl,
            uniqueCveIds
          );
          epssStatus = 'OK';
          epssMessage = `Enriched ${epssDeltasToApply.length} CVE(s) via ${settings.epssApiBaseUrl}.`;
        } catch (err) {
          epssStatus = 'ERROR';
          epssMessage =
            err instanceof Error ? err.message : 'FIRST EPSS query failed';
        }
      }
    } else {
      epssMessage = `Applied ${epssDeltasToApply.length} injected EPSS delta(s).`;
    }

    for (const delta of epssDeltasToApply) {
      const vuln = this.store.vulnerabilities.get(delta.cveId);
      if (vuln) {
        vuln.epssProbability = Math.min(
          1.0,
          Math.max(0.0, delta.epssProbability)
        );
        vuln.epssPercentile = Math.min(
          1.0,
          Math.max(0.0, delta.epssPercentile)
        );
        vuln.lastEnrichedAt = new Date();
      }
    }

    // 4. Process CISA KEV 6-Hour JSON Sync once globally
    this.store.feedMetrics.kevSyncCalls += 1;
    let kevEntriesToApply: CisaKevEntry[] = inject?.cisaKevEntries ?? [];

    if (!inject?.cisaKevEntries) {
      if (!settings.cisaKevEnabled) {
        kevStatus = 'SKIPPED';
        kevMessage = 'CISA KEV feed disabled in Global Feed Settings.';
      } else {
        try {
          const liveKev = await this.fetchLiveCisaKev(settings.cisaKevFeedUrl);
          kevEntriesToApply = liveKev.entries;
          kevStatus = 'OK';
          kevMessage = `Synced ${liveKev.totalCatalogCount} CISA KEV catalog entry/entries; ${liveKev.matchedCount} matched known CVEs.`;
        } catch (err) {
          kevStatus = 'ERROR';
          kevMessage =
            err instanceof Error ? err.message : 'CISA KEV sync failed';
        }
      }
    } else {
      kevMessage = `Applied ${kevEntriesToApply.length} injected CISA KEV entry/entries.`;
    }

    for (const entry of kevEntriesToApply) {
      const vuln = this.store.vulnerabilities.get(entry.cveID);
      if (vuln) {
        vuln.inCisaKev = true;
        vuln.kevDateAdded = entry.dateAdded;
        vuln.lastEnrichedAt = new Date();
      }
    }

    this.store.feedMetrics.lastGlobalFeedSyncAt = new Date();

    // 5. Re-evaluate all findings (including lower-scored issues that may now cross >= 7.0 or KEV!)
    const reEvaluation = await this.riskEvaluator.reEvaluateAll();

    const syncLog: GlobalFeedSyncLogDto = {
      id: `sync-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      syncedAt: new Date().toISOString(),
      trigger: inject?.trigger ?? 'MANUAL',
      durationMs: Date.now() - startedAt,
      osvStatus,
      osvMessage,
      epssStatus,
      epssMessage,
      kevStatus,
      kevMessage,
      uniquePackagesQueried: uniquePackageMap.size,
      uniqueCvesQueried: uniqueCveIds.length,
      newVulnerabilitiesAdded: newVulnerabilitiesAddedCount,
      newFindingsDiscovered: newFindingsDiscoveredCount,
    };
    this.store.feedSyncHistory.unshift(syncLog);
    if (this.store.feedSyncHistory.length > 50) {
      this.store.feedSyncHistory.length = 50;
    }
    this.store.schedulePersist();

    return {
      uniquePackagesQueriedInSingleOsvBatch: uniquePackageMap.size,
      uniqueCvesQueriedInSingleEpssBatch: uniqueCveIds.length,
      cisaKevCatalogChecked: settings.cisaKevEnabled || Boolean(inject?.cisaKevEntries),
      newFindingsDiscoveredCount,
      newVulnerabilitiesAddedCount,
      syncLog,
      reEvaluation,
    };
  }

  private async fetchLiveOsvBatch(baseUrl: string): Promise<{
    queriedCount: number;
    payloads: OsvVulnerabilityPayload[];
  }> {
    const cleanBase = baseUrl.replace(/\/+$/, '');
    const queryPackages: Array<{
      pkgId: string;
      ecosystem: string;
      osvEcosystem: string;
      name: string;
      version: string;
    }> = [];

    for (const pkg of this.store.packages.values()) {
      const osvEco = mapToOsvEcosystem(pkg.ecosystem);
      if (!osvEco) continue;
      queryPackages.push({
        pkgId: pkg.id,
        ecosystem: pkg.ecosystem,
        osvEcosystem: osvEco,
        name: pkg.name,
        version: pkg.version,
      });
    }

    if (queryPackages.length === 0) {
      return { queriedCount: 0, payloads: [] };
    }

    const vulnIdsToFetch = new Set<string>();
    const pkgToVulnIds = new Map<number, string[]>();

    // Batch in chunks of 500
    const chunkSize = 500;
    for (let i = 0; i < queryPackages.length; i += chunkSize) {
      const chunk = queryPackages.slice(i, i + chunkSize);
      const res = await fetch(`${cleanBase}/querybatch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: chunk.map((p) => ({
            package: { name: p.name, ecosystem: p.osvEcosystem },
            version: p.version,
          })),
        }),
      });
      if (!res.ok) {
        throw new Error(`OSV querybatch HTTP ${res.status}`);
      }
      const data = (await res.json()) as {
        results?: Array<{ vulns?: Array<{ id: string }> }>;
      };
      const results = data.results ?? [];
      results.forEach((r, idx) => {
        if (r.vulns && r.vulns.length > 0) {
          const ids = r.vulns.map((v) => v.id);
          pkgToVulnIds.set(i + idx, ids);
          for (const id of ids) {
            vulnIdsToFetch.add(id);
          }
        }
      });
    }

    // Fetch full OSV details once per unique vuln id (limit concurrency)
    const vulnDetailCache = new Map<
      string,
      {
        id: string;
        aliases?: string[];
        summary?: string;
        details?: string;
        severity?: Array<{ type?: string; score?: string }>;
        database_specific?: { severity?: string; cvss?: { score?: number } };
        affected?: Array<{
          package?: { name?: string; ecosystem?: string };
          ranges?: Array<{ events?: OsvRangeEvent[] }>;
        }>;
        references?: Array<{ type?: string; url?: string }>;
      }
    >();

    for (const vulnId of vulnIdsToFetch) {
      try {
        const vRes = await fetch(
          `${cleanBase}/vulns/${encodeURIComponent(vulnId)}`
        );
        if (vRes.ok) {
          const vJson = (await vRes.json()) as {
            id: string;
            aliases?: string[];
            summary?: string;
            details?: string;
            severity?: Array<{ type?: string; score?: string }>;
            database_specific?: { severity?: string; cvss?: { score?: number } };
            affected?: Array<{
              package?: { name?: string; ecosystem?: string };
              ranges?: Array<{ events?: OsvRangeEvent[] }>;
            }>;
            references?: Array<{ type?: string; url?: string }>;
          };
          vulnDetailCache.set(vulnId, vJson);
        }
      } catch {
        // skip individual vuln fetch failure
      }
    }

    const payloads: OsvVulnerabilityPayload[] = [];
    for (const [pkgIdx, vulnIds] of pkgToVulnIds.entries()) {
      const pkg = queryPackages[pkgIdx];
      for (const osvId of vulnIds) {
        const detail = vulnDetailCache.get(osvId);
        if (!detail) continue;

        const cveAlias = detail.aliases?.find((a) => a.startsWith('CVE-'));
        const canonicalId = cveAlias ?? detail.id;
        const events: OsvRangeEvent[] = [];
        for (const aff of detail.affected ?? []) {
          if (
            !aff.package?.name ||
            aff.package.name.toLowerCase() === pkg.name.toLowerCase()
          ) {
            for (const rng of aff.ranges ?? []) {
              if (Array.isArray(rng.events)) {
                events.push(...rng.events);
              }
            }
          }
        }

        const releaseNotes =
          detail.references?.find(
            (r) => r.type === 'ADVISORY' || r.type === 'WEB'
          )?.url ?? null;

        payloads.push({
          packageTuple: {
            ecosystem: pkg.ecosystem,
            name: pkg.name,
            version: pkg.version,
          },
          cveId: canonicalId,
          aliases: detail.aliases ?? [],
          summary: detail.summary || `${canonicalId} in ${pkg.name}`,
          details:
            detail.details ||
            detail.summary ||
            `Vulnerability ${canonicalId} reported by OSV.dev.`,
          cvssBaseScore: parseCvssFromOsv(detail),
          events,
          releaseNotesUrl: releaseNotes,
        });
      }
    }

    return { queriedCount: queryPackages.length, payloads };
  }

  private async fetchLiveEpssBatch(
    baseUrl: string,
    cveIds: string[]
  ): Promise<EpssScoreDelta[]> {
    const cves = cveIds.filter((id) => id.startsWith('CVE-'));
    if (cves.length === 0) return [];

    const cleanBase = baseUrl.replace(/\/+$/, '');
    const deltas: EpssScoreDelta[] = [];
    const chunkSize = 100;

    for (let i = 0; i < cves.length; i += chunkSize) {
      const chunk = cves.slice(i, i + chunkSize);
      const url = `${cleanBase}?cve=${encodeURIComponent(chunk.join(','))}`;
      const res = await fetch(url, {
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) {
        throw new Error(`FIRST EPSS HTTP ${res.status}`);
      }
      const json = (await res.json()) as {
        data?: Array<{ cve: string; epss: string; percentile: string }>;
      };
      for (const row of json.data ?? []) {
        deltas.push({
          cveId: row.cve,
          epssProbability: Number(row.epss),
          epssPercentile: Number(row.percentile),
        });
      }
    }

    return deltas;
  }

  private async fetchLiveCisaKev(feedUrl: string): Promise<{
    totalCatalogCount: number;
    matchedCount: number;
    entries: CisaKevEntry[];
  }> {
    const res = await fetch(feedUrl, {
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      throw new Error(`CISA KEV HTTP ${res.status}`);
    }
    const json = (await res.json()) as {
      vulnerabilities?: Array<{ cveID: string; dateAdded: string }>;
    };
    const catalog = json.vulnerabilities ?? [];
    const matched: CisaKevEntry[] = [];
    for (const item of catalog) {
      if (this.store.vulnerabilities.has(item.cveID)) {
        matched.push({ cveID: item.cveID, dateAdded: item.dateAdded });
      }
    }
    return {
      totalCatalogCount: catalog.length,
      matchedCount: matched.length,
      entries: matched,
    };
  }
}
