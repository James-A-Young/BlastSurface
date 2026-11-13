import {
  CRITICAL_RISK_SCORE_THRESHOLD,
  calculateHostingMitigation,
  calculateMaxRiskScore,
  calculateRiskDensity,
  calculateSlaDueDate,
  evaluateRiskScore,
  resolveCustomerMitigationConfig,
} from '../../../packages/shared/src/index.ts';
import type { BlastSurfaceStore } from '../db/store.ts';
import type { RemediationOrchestrator } from '../patcher/remediation-orchestrator.ts';
import type { ResendNotifierService } from './resend-notifier.ts';

export interface ReEvaluationSummary {
  evaluatedFindingsCount: number;
  newlyEscalatedFindingIds: string[];
  remediatedFindingIds: string[];
  updatedProductsCount: number;
  updatedCustomersCount: number;
}

/**
 * Continuous Re-Evaluation & Product/Customer Rollup Pipeline:
 * 1. Recalculates Risk Score for all active RepoVulnerabilityFinding records
 *    (including lower-scored findings when CVE EPSS / KEV / fix ranges change).
 * 2. Triggers deterministic remediation (PR or GitHub Issue) and Resend admin alerts
 *    whenever a finding newly crosses >= 7.0 or enters CISA KEV.
 * 3. Rolls up Repository Risk Density, Product unified dependency graph & max/density scores,
 *    and Customer Environment & Customer Maximum Risk Scores.
 */
export class RiskEvaluationService {
  private readonly store: BlastSurfaceStore;
  private readonly patcher: RemediationOrchestrator;
  private readonly notifier: ResendNotifierService;

  constructor(
    storeInstance: BlastSurfaceStore,
    patcher: RemediationOrchestrator,
    notifier: ResendNotifierService
  ) {
    this.store = storeInstance;
    this.patcher = patcher;
    this.notifier = notifier;
  }

  public async reEvaluateAll(options?: {
    triggerAutoRemediation?: boolean;
  }): Promise<ReEvaluationSummary> {
    const triggerAutoRemediation = options?.triggerAutoRemediation ?? true;
    const newlyEscalatedFindingIds: string[] = [];
    const remediatedFindingIds: string[] = [];
    let evaluatedFindingsCount = 0;

    // 1. Update Product default mitigation scores
    for (const product of this.store.products.values()) {
      product.defaultMitigationScore = calculateHostingMitigation(
        product.defaultMitigationConfig
      );
    }

    // 2. Re-evaluate every active finding (including lower-scored issues!)
    for (const finding of this.store.findings.values()) {
      if (finding.status === 'PATCHED') {
        finding.riskScore = 0.0;
        continue;
      }

      const repo = this.store.repositories.get(finding.repositoryId);
      const vuln = this.store.vulnerabilities.get(finding.vulnerabilityId);
      if (!repo || !vuln) continue;

      const product = this.store.products.get(repo.productId);
      if (!product) continue;

      evaluatedFindingsCount++;
      const previousScore = finding.riskScore;
      const wasBelowThreshold = previousScore < CRITICAL_RISK_SCORE_THRESHOLD;

      const aiModifier = finding.copilotAnalysisDoc?.aiRiskModifier ?? 0.0;
      const breakdown = evaluateRiskScore({
        cvssBaseScore: vuln.cvssBaseScore,
        epssProbability: vuln.epssProbability,
        inCisaKev: vuln.inCisaKev,
        hostingMitigationFactor: product.defaultMitigationScore,
        aiRiskModifier: aiModifier,
      });

      finding.baseFormulaScore = breakdown.rawThreatScore;
      finding.hostingMitigationApplied = breakdown.hostingMitigationDeduction;
      finding.aiMitigationApplied = breakdown.aiMitigationDeduction;
      finding.riskScore = breakdown.finalRiskScore;

      const { slaDueAt } = calculateSlaDueDate(finding.discoveredAt, {
        riskScore: finding.riskScore,
        cvssBaseScore: vuln.cvssBaseScore,
        inCisaKev: vuln.inCisaKev,
      });
      finding.slaDueAt = slaDueAt;

      const activeWaiver = Array.from(this.store.waivers.values()).some(
        (w) =>
          w.findingId === finding.id &&
          w.active &&
          w.expiresAt.getTime() > Date.now()
      );
      if (activeWaiver) {
        finding.status = 'WAIVED';
        continue;
      }

      // Check if this finding newly escalated to Critical threshold (or is OPEN and meets threshold)
      if (
        breakdown.triggersCriticalThreshold &&
        finding.status === 'OPEN' &&
        finding.gitRef === 'latest'
      ) {
        if (wasBelowThreshold) {
          newlyEscalatedFindingIds.push(finding.id);
          await this.notifier.sendEmail({
            productId: product.id,
            findingId: finding.id,
            eventType: 'THRESHOLD_ESCALATION',
            to: product.adminEmails,
            subject: `[BlastSurface Escalation Alert] ${vuln.id} in ${product.name} crossed Critical Threshold (${finding.riskScore.toFixed(2)})`,
            markdownOrTextBody: `Vulnerability ${vuln.id} in ${repo.owner}/${repo.name} escalated from ${previousScore.toFixed(2)} to ${finding.riskScore.toFixed(2)} (EPSS: ${(vuln.epssProbability * 100).toFixed(1)}%, CISA KEV: ${vuln.inCisaKev}). Auto-remediation has been triggered.`,
          });
        }

        if (triggerAutoRemediation) {
          const patchRes = await this.patcher.remediateFindingIfThresholdMet(
            finding.id
          );
          if (patchRes.triggered) {
            remediatedFindingIds.push(finding.id);
          }
        }
      }
    }

    // 3. Recompute Repository Risk Density (Hotspot formula: Sum(Active Risk Scores) / Total Repo Dependencies)
    for (const repo of this.store.repositories.values()) {
      const repoActiveScores = Array.from(this.store.findings.values())
        .filter(
          (f) =>
            f.repositoryId === repo.id &&
            f.gitRef === 'latest' &&
            f.status !== 'PATCHED' &&
            f.status !== 'WAIVED'
        )
        .map((f) => f.riskScore);

      repo.riskDensity = calculateRiskDensity(
        repoActiveScores,
        repo.totalDependencies
      );
    }

    // 4. Roll up Repository Dependencies & Vulnerabilities into each top-level Product
    for (const product of this.store.products.values()) {
      const childRepos = Array.from(this.store.repositories.values()).filter(
        (r) => r.productId === product.id
      );
      const childRepoIds = new Set(childRepos.map((r) => r.id));

      // Deduplicated packages across all repos in this Product
      const uniquePkgIds = new Set<string>();
      for (const dep of this.store.dependencyMap.values()) {
        if (childRepoIds.has(dep.repositoryId) && dep.gitRef === 'latest') {
          uniquePkgIds.add(dep.packageId);
        }
      }

      const totalProductDeps = Math.max(
        uniquePkgIds.size,
        childRepos.reduce((sum, r) => sum + r.totalDependencies, 0)
      );

      // Deduplicate active findings by (packageId, vulnerabilityId) at Product level
      const dedupedProductScores = new Map<string, number>();
      for (const f of this.store.findings.values()) {
        if (
          childRepoIds.has(f.repositoryId) &&
          f.gitRef === 'latest' &&
          f.status !== 'PATCHED' &&
          f.status !== 'WAIVED'
        ) {
          const key = `${f.packageId}::${f.vulnerabilityId}`;
          const prev = dedupedProductScores.get(key) ?? 0;
          if (f.riskScore > prev) {
            dedupedProductScores.set(key, f.riskScore);
          }
        }
      }

      const activeProductScores = Array.from(dedupedProductScores.values());
      product.totalDeduplicatedPackages = totalProductDeps;
      product.maxRiskScore = calculateMaxRiskScore(activeProductScores);
      product.riskDensity = calculateRiskDensity(
        activeProductScores,
        totalProductDeps
      );
      product.updatedAt = new Date();
    }

    // 5. Recompute Customer Environment Risk Scores & Customer Maximum Risk Score
    for (const dep of this.store.customerDeployments.values()) {
      const product = this.store.products.get(dep.productId);
      if (!product) continue;

      const effectiveConfig = resolveCustomerMitigationConfig(
        product.defaultMitigationConfig,
        dep.environment,
        dep.hostingMitigationConfig,
        dep.useProductDefaultMitigations
      );
      dep.hostingMitigationConfig = effectiveConfig;
      // Enforces 0.0 for non-prod (STAGING / DEVELOPMENT)
      dep.effectiveMitigationScore =
        calculateHostingMitigation(effectiveConfig);

      const childRepos = Array.from(this.store.repositories.values()).filter(
        (r) => r.productId === product.id
      );
      const childRepoIds = new Set(childRepos.map((r) => r.id));

      const targetRef =
        dep.trackingMode === 'PINNED_TAG' && dep.pinnedReleaseTag
          ? dep.pinnedReleaseTag
          : 'latest';

      const envScores: number[] = [];
      for (const f of this.store.findings.values()) {
        if (!childRepoIds.has(f.repositoryId)) continue;
        if (f.status === 'PATCHED' || f.status === 'WAIVED') continue;
        // Include findings on 'latest' plus any findings specific to the customer's pinned release tag
        if (f.gitRef !== 'latest' && f.gitRef !== targetRef) continue;

        const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
        if (!vuln) continue;

        const breakdown = evaluateRiskScore({
          cvssBaseScore: vuln.cvssBaseScore,
          epssProbability: vuln.epssProbability,
          inCisaKev: vuln.inCisaKev,
          hostingMitigationFactor: dep.effectiveMitigationScore,
          aiRiskModifier: f.aiMitigationApplied,
        });
        envScores.push(breakdown.finalRiskScore);
      }

      dep.maxRiskScore = calculateMaxRiskScore(envScores);
      dep.riskDensity = calculateRiskDensity(
        envScores,
        Math.max(1, product.totalDeduplicatedPackages)
      );
    }

    for (const customer of this.store.customers.values()) {
      const custDeps = Array.from(
        this.store.customerDeployments.values()
      ).filter((d) => d.customerId === customer.id);

      // Customer Risk Score = Maximum Risk Score across all deployed Products and Environments
      customer.maxRiskScore = calculateMaxRiskScore(
        custDeps.map((d) => d.maxRiskScore)
      );
      customer.riskDensity =
        custDeps.length > 0
          ? Number(
              (
                custDeps.reduce((acc, d) => acc + d.riskDensity, 0) /
                custDeps.length
              ).toFixed(4)
            )
          : 0.0;

      // Count active & critical findings across the customer's deployed products
      const deployedProductIds = new Set(custDeps.map((d) => d.productId));
      const deployedRepoIds = new Set(
        Array.from(this.store.repositories.values())
          .filter((r) => deployedProductIds.has(r.productId))
          .map((r) => r.id)
      );
      const pinnedTags = new Set(
        custDeps
          .filter((d) => d.trackingMode === 'PINNED_TAG' && d.pinnedReleaseTag)
          .map((d) => d.pinnedReleaseTag!)
      );

      let activeCount = 0;
      let criticalCount = 0;
      for (const f of this.store.findings.values()) {
        if (!deployedRepoIds.has(f.repositoryId)) continue;
        if (f.status === 'PATCHED' || f.status === 'WAIVED') continue;
        if (f.gitRef !== 'latest' && !pinnedTags.has(f.gitRef)) continue;
        activeCount++;
        const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
        if (f.riskScore >= CRITICAL_RISK_SCORE_THRESHOLD || vuln?.inCisaKev) {
          criticalCount++;
        }
      }
      customer.activeFindingCount = activeCount;
      customer.criticalFindingCount = criticalCount;
    }

    return {
      evaluatedFindingsCount,
      newlyEscalatedFindingIds,
      remediatedFindingIds,
      updatedProductsCount: this.store.products.size,
      updatedCustomersCount: this.store.customers.size,
    };
  }
}
