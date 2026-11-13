import {
  CRITICAL_RISK_SCORE_THRESHOLD,
  evaluateRiskScore,
  type BlastRadiusNode,
  type CustomerEnvironmentRiskSummary,
  type CustomerSummaryDto,
  type CveProductExposure,
  type DependencyCategory,
  type DependencyTreeFinding,
  type DependencyTreeNode,
  type HotspotPoint,
  type ProductDependencyTreeResponse,
  type ProductRollupSummary,
  type SlaBreachItem,
  type VelocityWeekPoint,
} from '../../../packages/shared/src/index.ts';
import type { BlastSurfaceStore } from '../db/store.ts';

export class AnalyticsService {
  private readonly store: BlastSurfaceStore;

  constructor(storeInstance: BlastSurfaceStore) {
    this.store = storeInstance;
  }

  /**
   * Returns top-level Product Rollup summaries (rolling up all child repository dependency graphs,
   * vulnerabilities, and risk scores).
   */
  public getProductRollups(orgLogin?: string): ProductRollupSummary[] {
    const results: ProductRollupSummary[] = [];

    const products = Array.from(this.store.products.values()).filter(
      (p) => !orgLogin || p.orgLogin === orgLogin
    );

    for (const product of products) {
      const childRepos = Array.from(this.store.repositories.values()).filter(
        (r) =>
          r.productId === product.id &&
          (!orgLogin || r.orgLogin === orgLogin)
      );
      const repoIds = new Set(childRepos.map((r) => r.id));

      const activeFindings = Array.from(this.store.findings.values()).filter(
        (f) =>
          repoIds.has(f.repositoryId) &&
          f.gitRef === 'latest' &&
          f.status !== 'PATCHED' &&
          f.status !== 'WAIVED'
      );

      // Deduplicate at product level by (packageId, vulnerabilityId)
      const dedupedFindings = new Map<
        string,
        { riskScore: number; inKev: boolean }
      >();
      for (const f of activeFindings) {
        const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
        const key = `${f.packageId}::${f.vulnerabilityId}`;
        const prev = dedupedFindings.get(key);
        if (!prev || f.riskScore > prev.riskScore) {
          dedupedFindings.set(key, {
            riskScore: f.riskScore,
            inKev: vuln?.inCisaKev ?? false,
          });
        }
      }

      const criticalCount = Array.from(dedupedFindings.values()).filter(
        (item) =>
          item.riskScore >= CRITICAL_RISK_SCORE_THRESHOLD || item.inKev
      ).length;

      const customerDeploymentCount = Array.from(
        this.store.customerDeployments.values()
      ).filter((d) => d.productId === product.id).length;

      results.push({
        productId: product.id,
        productName: product.name,
        productSlug: product.slug,
        description: product.description,
        repositoryCount: childRepos.length,
        totalDeduplicatedPackages: product.totalDeduplicatedPackages,
        activeFindingCount: dedupedFindings.size,
        criticalFindingCount: criticalCount,
        maxRiskScore: product.maxRiskScore,
        riskDensity: product.riskDensity,
        defaultMitigationScore: product.defaultMitigationScore,
        customerDeploymentCount,
      });
    }

    return results.sort((a, b) => b.maxRiskScore - a.maxRiskScore);
  }

  /**
   * Returns Customer summaries with their Maximum Active Risk Score and per-Environment deployments.
   */
  public getCustomersWithDeployments(orgLogin?: string): CustomerSummaryDto[] {
    const out: CustomerSummaryDto[] = [];

    const customers = Array.from(this.store.customers.values()).filter(
      (c) => !orgLogin || c.orgLogin === orgLogin
    );

    for (const customer of customers) {
      const custDeps = Array.from(
        this.store.customerDeployments.values()
      ).filter((d) => d.customerId === customer.id);

      const deployments: CustomerEnvironmentRiskSummary[] = custDeps.map(
        (dep) => {
          const product = this.store.products.get(dep.productId)!;
          const childRepoIds = new Set(
            Array.from(this.store.repositories.values())
              .filter(
                (r) =>
                  r.productId === product.id &&
                  (!orgLogin || r.orgLogin === orgLogin)
              )
              .map((r) => r.id)
          );
          const targetRef =
            dep.trackingMode === 'PINNED_TAG' && dep.pinnedReleaseTag
              ? dep.pinnedReleaseTag
              : 'latest';

          let activeFindingCount = 0;
          let criticalFindingCount = 0;

          for (const f of this.store.findings.values()) {
            if (!childRepoIds.has(f.repositoryId)) continue;
            if (f.status === 'PATCHED' || f.status === 'WAIVED') continue;
            if (f.gitRef !== 'latest' && f.gitRef !== targetRef) continue;
            activeFindingCount++;
            const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
            if (!vuln) continue;
            const breakdown = evaluateRiskScore({
              cvssBaseScore: vuln.cvssBaseScore,
              epssProbability: vuln.epssProbability,
              inCisaKev: vuln.inCisaKev,
              hostingMitigationFactor: dep.effectiveMitigationScore,
              aiRiskModifier: f.aiMitigationApplied,
            });
            if (breakdown.triggersCriticalThreshold) {
              criticalFindingCount++;
            }
          }

          return {
            deploymentId: dep.id,
            customerId: customer.id,
            customerName: customer.name,
            productId: product.id,
            productName: product.name,
            environment: dep.environment,
            trackingMode: dep.trackingMode,
            pinnedReleaseTag: dep.pinnedReleaseTag,
            useProductDefaultMitigations: dep.useProductDefaultMitigations,
            effectiveMitigationConfig: dep.hostingMitigationConfig,
            effectiveMitigationScore: dep.effectiveMitigationScore,
            maxRiskScore: dep.maxRiskScore,
            riskDensity: dep.riskDensity,
            activeFindingCount,
            criticalFindingCount,
          };
        }
      );

      out.push({
        customerId: customer.id,
        name: customer.name,
        slug: customer.slug,
        tier: customer.tier,
        contactEmails: customer.contactEmails,
        maxRiskScore: customer.maxRiskScore,
        riskDensity: customer.riskDensity,
        activeFindingCount: customer.activeFindingCount,
        criticalFindingCount: customer.criticalFindingCount,
        deployments,
      });
    }

    return out.sort((a, b) => b.maxRiskScore - a.maxRiskScore);
  }

  /**
   * Package Blast Radius (Treemap / Network):
   * Visualizes packages with highest cross-repo / cross-product dependency count,
   * color-coded by max vulnerability severity.
   */
  public getPackageBlastRadius(
    productId?: string,
    orgLogin?: string
  ): BlastRadiusNode[] {
    const allowedRepoIds = new Set(
      Array.from(this.store.repositories.values())
        .filter(
          (r) =>
            (!productId || r.productId === productId) &&
            (!orgLogin || r.orgLogin === orgLogin)
        )
        .map((r) => r.id)
    );

    const nodes: BlastRadiusNode[] = [];

    for (const pkg of this.store.packages.values()) {
      const edges = Array.from(this.store.dependencyMap.values()).filter(
        (d) =>
          d.packageId === pkg.id &&
          allowedRepoIds.has(d.repositoryId)
      );
      if (edges.length === 0) continue;

      const uniqueRepoIds = new Set(edges.map((e) => e.repositoryId));
      const uniqueProductNames = new Set<string>();
      for (const repoId of uniqueRepoIds) {
        const repo = this.store.repositories.get(repoId);
        if (repo) {
          const prod = this.store.products.get(repo.productId);
          if (prod) uniqueProductNames.add(prod.name);
        }
      }

      const pkgFindings = Array.from(this.store.findings.values()).filter(
        (f) =>
          f.packageId === pkg.id &&
          f.status !== 'PATCHED' &&
          allowedRepoIds.has(f.repositoryId)
      );

      let maxRiskScore = 0.0;
      let maxCvssScore = 0.0;
      let inCisaKev = false;
      const cveIds = new Set<string>();

      for (const f of pkgFindings) {
        if (f.riskScore > maxRiskScore) maxRiskScore = f.riskScore;
        cveIds.add(f.vulnerabilityId);
        const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
        if (vuln) {
          if (vuln.cvssBaseScore > maxCvssScore) {
            maxCvssScore = vuln.cvssBaseScore;
          }
          if (vuln.inCisaKev) inCisaKev = true;
        }
      }

      const severity: BlastRadiusNode['severity'] =
        inCisaKev ||
        maxRiskScore >= CRITICAL_RISK_SCORE_THRESHOLD ||
        maxCvssScore >= 9.0
          ? 'CRITICAL'
          : maxRiskScore >= 4.5 || maxCvssScore >= 7.0
            ? 'HIGH'
            : maxCvssScore >= 4.0
              ? 'MEDIUM'
              : 'LOW';

      nodes.push({
        packageId: pkg.id,
        packageName: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        dependentRepoCount: uniqueRepoIds.size,
        dependentProductCount: uniqueProductNames.size,
        productNames: Array.from(uniqueProductNames),
        maxRiskScore,
        maxCvssScore,
        inCisaKev,
        cveIds: Array.from(cveIds),
        severity,
      });
    }

    return nodes.sort(
      (a, b) =>
        b.dependentRepoCount - a.dependentRepoCount ||
        b.maxRiskScore - a.maxRiskScore
    );
  }

  /**
   * Vulnerability Velocity (Rolling 12-week Stacked Area Chart):
   * Tracks New Discovered vs. Patched/Resolved CVEs.
   */
  public getVulnerabilityVelocity(
    productId?: string,
    orgLogin?: string
  ): VelocityWeekPoint[] {
    const now = Date.now();
    const weekMs = 7 * 24 * 60 * 60 * 1000;
    const points: VelocityWeekPoint[] = [];

    // Demo numbers are only baseline-seeded for demo org (acme-sec-org)
    const isDemoOrg = !orgLogin || orgLogin === 'acme-sec-org';
    const baselineDiscovered = isDemoOrg
      ? [4, 6, 5, 8, 7, 9, 6, 11, 8, 7, 5, 4]
      : [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const baselinePatched = isDemoOrg
      ? [3, 5, 6, 7, 8, 8, 7, 9, 10, 8, 6, 5]
      : [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    const scale = productId ? 0.5 : 1.0;

    for (let i = 11; i >= 0; i--) {
      const weekStart = new Date(now - (i + 1) * weekMs);
      const idx = 11 - i;
      const newDiscoveredCount = Math.round(baselineDiscovered[idx] * scale);
      const patchedResolvedCount = Math.round(baselinePatched[idx] * scale);
      const netOpenCriticalCount = isDemoOrg
        ? Math.max(1, Math.round((6 - idx * 0.25) * scale))
        : 0;

      points.push({
        weekLabel: `W-${i === 0 ? 'Current' : `${i}w`}`,
        weekStartIso: weekStart.toISOString().slice(0, 10),
        newDiscoveredCount,
        patchedResolvedCount,
        netOpenCriticalCount,
      });
    }

    return points;
  }

  /**
   * Product & Repository Hotspots (Scatter Plot):
   * X-axis: Days since scan / commit
   * Y-axis: Risk Density
   * Bubble radius: Total dependency count
   */
  public getHotspots(
    granularity: 'PRODUCT' | 'REPOSITORY' = 'PRODUCT',
    productId?: string,
    orgLogin?: string
  ): HotspotPoint[] {
    const now = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;

    if (granularity === 'PRODUCT') {
      const rollups = this.getProductRollups(orgLogin);
      return rollups
        .filter((p) => !productId || p.productId === productId)
        .map((p) => {
          const repos = Array.from(this.store.repositories.values()).filter(
            (r) =>
              r.productId === p.productId &&
              (!orgLogin || r.orgLogin === orgLogin)
          );
          const oldestScanMs =
            repos.length > 0
              ? Math.min(...repos.map((r) => r.lastScannedAt.getTime()))
              : now;
          const daysSince = Math.max(
            1,
            Math.round((now - oldestScanMs) / dayMs)
          );

          return {
            id: p.productId,
            entityType: 'PRODUCT',
            name: p.productName,
            productId: p.productId,
            productName: p.productName,
            daysSinceLastScanOrCommit: daysSince,
            riskDensity: p.riskDensity,
            totalDependencies: p.totalDeduplicatedPackages,
            activeFindingCount: p.activeFindingCount,
            criticalFindingCount: p.criticalFindingCount,
            maxRiskScore: p.maxRiskScore,
          };
        });
    }

    const repos = Array.from(this.store.repositories.values()).filter(
      (r) =>
        (!productId || r.productId === productId) &&
        (!orgLogin || r.orgLogin === orgLogin)
    );

    return repos.map((repo) => {
      const product = this.store.products.get(repo.productId)!;
      const activeFindings = Array.from(this.store.findings.values()).filter(
        (f) =>
          f.repositoryId === repo.id &&
          f.gitRef === 'latest' &&
          f.status !== 'PATCHED' &&
          f.status !== 'WAIVED'
      );
      const criticalCount = activeFindings.filter((f) => {
        const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
        return (
          f.riskScore >= CRITICAL_RISK_SCORE_THRESHOLD ||
          (vuln?.inCisaKev ?? false)
        );
      }).length;
      const maxScore =
        activeFindings.length > 0
          ? Math.max(...activeFindings.map((f) => f.riskScore))
          : 0.0;
      const daysSince = Math.max(
        1,
        Math.round((now - repo.lastCommitAt.getTime()) / dayMs)
      );

      return {
        id: repo.id,
        entityType: 'REPOSITORY',
        name: `${repo.owner}/${repo.name}`,
        productId: product.id,
        productName: product.name,
        daysSinceLastScanOrCommit: daysSince,
        riskDensity: repo.riskDensity,
        totalDependencies: repo.totalDependencies,
        activeFindingCount: activeFindings.length,
        criticalFindingCount: criticalCount,
        maxRiskScore: maxScore,
      };
    });
  }

  /**
   * SLA Breach Matrix:
   * Table/Heatmap highlighting unpatched CVEs older than SLA thresholds (Critical: 14 days; High: 30 days).
   */
  public getSlaBreachMatrix(
    productId?: string,
    orgLogin?: string
  ): SlaBreachItem[] {
    const now = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;
    const items: SlaBreachItem[] = [];

    for (const f of this.store.findings.values()) {
      if (f.status === 'PATCHED' || f.status === 'WAIVED') continue;

      const repo = this.store.repositories.get(f.repositoryId);
      if (!repo) continue;
      if (orgLogin && repo.orgLogin !== orgLogin) continue;
      if (productId && repo.productId !== productId) continue;

      const product = this.store.products.get(repo.productId)!;
      const pkg = this.store.packages.get(f.packageId)!;
      const vuln = this.store.vulnerabilities.get(f.vulnerabilityId)!;
      const pkgVuln = Array.from(
        this.store.packageVulnerabilities.values()
      ).find(
        (pv) => pv.packageId === pkg.id && pv.vulnerabilityId === vuln.id
      );

      const isCritical =
        vuln.inCisaKev ||
        f.riskScore >= CRITICAL_RISK_SCORE_THRESHOLD ||
        vuln.cvssBaseScore >= 9.0;

      const daysOpen = Math.max(
        0,
        Math.floor((now - f.discoveredAt.getTime()) / dayMs)
      );
      const daysOverdue = Math.floor((now - f.slaDueAt.getTime()) / dayMs);
      const isBreached = daysOverdue > 0;

      items.push({
        findingId: f.id,
        cveId: vuln.id,
        packageName: pkg.name,
        packageVersion: pkg.version,
        fixedVersion: pkgVuln?.fixedVersion ?? null,
        repositoryFullName: `${repo.owner}/${repo.name}${f.gitRef !== 'latest' ? ` (${f.gitRef})` : ''}`,
        productId: product.id,
        productName: product.name,
        severity: isCritical ? 'CRITICAL' : 'HIGH',
        riskScore: f.riskScore,
        inCisaKev: vuln.inCisaKev,
        epssProbability: vuln.epssProbability,
        discoveredAt: f.discoveredAt.toISOString(),
        slaDueAt: f.slaDueAt.toISOString(),
        daysOpen,
        daysOverdue,
        isBreached,
        status: f.status,
        remediationPrUrl: f.remediationPrUrl,
        remediationIssueUrl: f.remediationIssueUrl,
      });
    }

    return items.sort(
      (a, b) =>
        Number(b.isBreached) - Number(a.isBreached) ||
        b.daysOverdue - a.daysOverdue ||
        b.riskScore - a.riskScore
    );
  }

  /**
   * CVE-First View:
   * Shows each CVE -> affected Products (rolled up) -> impacted Customers & Environments -> underlying Repositories.
   */
  public getCveFirstView(
    productId?: string,
    orgLogin?: string
  ): CveProductExposure[] {
    const out: CveProductExposure[] = [];

    for (const vuln of this.store.vulnerabilities.values()) {
      const matchingFindings = Array.from(this.store.findings.values()).filter(
        (f) => {
          if (f.vulnerabilityId !== vuln.id || f.status === 'PATCHED') {
            return false;
          }
          const repo = this.store.repositories.get(f.repositoryId);
          if (!repo) return false;
          if (orgLogin && repo.orgLogin !== orgLogin) return false;
          if (productId && repo.productId !== productId) return false;
          return true;
        }
      );
      if (matchingFindings.length === 0) continue;

      const byProduct = new Map<
        string,
        CveProductExposure['affectedProducts'][number]
      >();

      for (const f of matchingFindings) {
        const repo = this.store.repositories.get(f.repositoryId)!;
        const product = this.store.products.get(repo.productId)!;
        const pkg = this.store.packages.get(f.packageId)!;
        const pkgVuln = Array.from(
          this.store.packageVulnerabilities.values()
        ).find(
          (pv) => pv.packageId === pkg.id && pv.vulnerabilityId === vuln.id
        );

        const activeWaiver = Array.from(this.store.waivers.values()).some(
          (w) =>
            w.findingId === f.id &&
            w.active &&
            w.expiresAt.getTime() > Date.now()
        );

        let prodGroup = byProduct.get(product.id);
        if (!prodGroup) {
          // Find all customer deployments on this product impacted by this CVE
          const prodDeployments = Array.from(
            this.store.customerDeployments.values()
          ).filter((d) => d.productId === product.id);

          const affectedCustomers = prodDeployments
            .filter((d) => {
              const ref =
                d.trackingMode === 'PINNED_TAG' && d.pinnedReleaseTag
                  ? d.pinnedReleaseTag
                  : 'latest';
              return f.gitRef === 'latest' || f.gitRef === ref;
            })
            .map((d) => {
              const customer = this.store.customers.get(d.customerId)!;
              const custContextual = evaluateRiskScore({
                cvssBaseScore: vuln.cvssBaseScore,
                epssProbability: vuln.epssProbability,
                inCisaKev: vuln.inCisaKev,
                hostingMitigationFactor: d.effectiveMitigationScore,
                aiRiskModifier: f.aiMitigationApplied,
              });
              return {
                customerId: customer.id,
                customerName: customer.name,
                environment: d.environment,
                trackingRef:
                  d.trackingMode === 'PINNED_TAG' && d.pinnedReleaseTag
                    ? d.pinnedReleaseTag
                    : 'latest',
                customerRiskScore: custContextual.finalRiskScore,
              };
            });

          prodGroup = {
            productId: product.id,
            productName: product.name,
            productMaxRiskScore: f.riskScore,
            affectedCustomers,
            repositories: [],
          };
          byProduct.set(product.id, prodGroup);
        }

        if (f.riskScore > prodGroup.productMaxRiskScore) {
          prodGroup.productMaxRiskScore = f.riskScore;
        }

        prodGroup.repositories.push({
          findingId: f.id,
          repositoryId: repo.id,
          repoFullName: `${repo.owner}/${repo.name}`,
          gitRef: f.gitRef,
          packageName: pkg.name,
          currentVersion: pkg.version,
          fixedVersion: pkgVuln?.fixedVersion ?? null,
          riskScore: f.riskScore,
          status: f.status,
          remediationPrUrl: f.remediationPrUrl,
          remediationIssueUrl: f.remediationIssueUrl,
          hasActiveWaiver: activeWaiver,
          copilotEvaluated: Boolean(f.copilotAnalysisDoc),
        });
      }

      if (byProduct.size > 0) {
        out.push({
          cveId: vuln.id,
          summary: vuln.summary,
          cvssBaseScore: vuln.cvssBaseScore,
          epssProbability: vuln.epssProbability,
          epssPercentile: vuln.epssPercentile,
          inCisaKev: vuln.inCisaKev,
          kevDateAdded: vuln.kevDateAdded,
          affectedProducts: Array.from(byProduct.values()).sort(
            (a, b) => b.productMaxRiskScore - a.productMaxRiskScore
          ),
        });
      }
    }

    return out.sort(
      (a, b) =>
        Number(b.inCisaKev) - Number(a.inCisaKev) ||
        b.cvssBaseScore - a.cvssBaseScore
    );
  }

  /**
   * Returns a complete two-way dependency tree for a Product, cleanly separated
   * between Software (npm, pypi, cargo, etc.) and Containers (Docker/OCI base images & OS packages).
   * Direct first: Top-level nodes are direct dependencies, each containing their transitive child dependencies.
   */
  public getProductDependencyTree(
    productId: string,
    orgLogin?: string
  ): ProductDependencyTreeResponse {
    const product = this.store.products.get(productId);
    if (!product || (orgLogin && product.orgLogin !== orgLogin)) {
      throw new Error(`Product not found or not in organization: ${productId}`);
    }

    const repos = Array.from(this.store.repositories.values()).filter(
      (r) => r.productId === product.id && (!orgLogin || r.orgLogin === orgLogin)
    );
    const repoMap = new Map(repos.map((r) => [r.id, r]));
    const childRepoIds = new Set(repos.map((r) => r.id));

    // Gather all dependency map entries for these repositories (preferring 'latest' ref)
    const depEntries = Array.from(this.store.dependencyMap.values()).filter(
      (dep) => childRepoIds.has(dep.repositoryId) && dep.gitRef === 'latest'
    );

    // Active findings for these repos
    const findingsByRepoAndPkg = new Map<string, DependencyTreeFinding[]>();
    for (const f of this.store.findings.values()) {
      if (!childRepoIds.has(f.repositoryId)) continue;
      if (f.gitRef !== 'latest') continue;

      const vuln = this.store.vulnerabilities.get(f.vulnerabilityId);
      if (!vuln) continue;

      const pv = Array.from(this.store.packageVulnerabilities.values()).find(
        (p) =>
          p.packageId === f.packageId && p.vulnerabilityId === f.vulnerabilityId
      );

      const severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' =
        f.riskScore >= 7.0 || vuln.cvssBaseScore >= 9.0
          ? 'CRITICAL'
          : f.riskScore >= 4.0 || vuln.cvssBaseScore >= 7.0
            ? 'HIGH'
            : vuln.cvssBaseScore >= 4.0
              ? 'MEDIUM'
              : 'LOW';

      const findingItem: DependencyTreeFinding = {
        id: f.id,
        vulnerabilityId: f.vulnerabilityId,
        summary: vuln.summary,
        cvssBaseScore: vuln.cvssBaseScore,
        epssProbability: vuln.epssProbability,
        inCisaKev: vuln.inCisaKev,
        riskScore: f.riskScore,
        severity,
        status: f.status,
        fixedVersion: pv?.fixedVersion ?? null,
        remediationPrUrl: f.remediationPrUrl,
        remediationIssueUrl: f.remediationIssueUrl,
      };

      const key = `${f.repositoryId}::${f.packageId}`;
      const existing = findingsByRepoAndPkg.get(key) ?? [];
      existing.push(findingItem);
      findingsByRepoAndPkg.set(key, existing);
    }

    const createTreeNode = (
      dep: (typeof depEntries)[0],
      category: DependencyCategory
    ): DependencyTreeNode => {
      const pkg = this.store.packages.get(dep.packageId);
      const repo = repoMap.get(dep.repositoryId);
      const pkgName = pkg?.name || dep.packageId;
      const pkgVersion = pkg?.version || 'unknown';
      const ecosystem =
        pkg?.ecosystem || (category === 'CONTAINER' ? 'container' : 'generic');
      const purl = pkg?.purl || `pkg:${ecosystem}/${pkgName}@${pkgVersion}`;
      const findings =
        findingsByRepoAndPkg.get(`${dep.repositoryId}::${dep.packageId}`) ?? [];
      const maxRisk =
        findings.length > 0
          ? Math.max(...findings.map((f) => f.riskScore))
          : 0;

      return {
        id: dep.id,
        packageId: dep.packageId,
        name: pkgName,
        version: pkgVersion,
        ecosystem,
        purl,
        category,
        isDirect: dep.isDirect,
        manifestPath: dep.manifestPath,
        repositoryId: dep.repositoryId,
        repositoryName: repo?.name || dep.repositoryId,
        parentPackageId: dep.parentPackageId ?? null,
        transitiveCount: 0,
        vulnerabilityCount: findings.length,
        maxRiskScore: maxRisk,
        findings,
        children: [],
      };
    };

    const softwareDirect: DependencyTreeNode[] = [];
    const softwareTransitive: DependencyTreeNode[] = [];
    const containerDirect: DependencyTreeNode[] = [];
    const containerTransitive: DependencyTreeNode[] = [];

    for (const dep of depEntries) {
      const isContainer =
        dep.category === 'CONTAINER' ||
        dep.manifestPath.toLowerCase().includes('docker') ||
        dep.manifestPath.toLowerCase().includes('container');
      const category: DependencyCategory = isContainer
        ? 'CONTAINER'
        : 'SOFTWARE';

      const node = createTreeNode(dep, category);
      if (category === 'SOFTWARE') {
        if (dep.isDirect) {
          softwareDirect.push(node);
        } else {
          softwareTransitive.push(node);
        }
      } else {
        if (dep.isDirect) {
          containerDirect.push(node);
        } else {
          containerTransitive.push(node);
        }
      }
    }

    const nestChildren = (
      directNodes: DependencyTreeNode[],
      transitiveNodes: DependencyTreeNode[]
    ): DependencyTreeNode[] => {
      const directRepoMap = new Map<string, DependencyTreeNode>();
      const directPkgMap = new Map<string, DependencyTreeNode>();
      for (const d of directNodes) {
        directRepoMap.set(`${d.repositoryId}::${d.packageId}`, d);
        if (!directPkgMap.has(d.packageId)) {
          directPkgMap.set(d.packageId, d);
        }
      }

      for (const t of transitiveNodes) {
        const repoParent = t.parentPackageId
          ? directRepoMap.get(`${t.repositoryId}::${t.parentPackageId}`)
          : null;
        const fallbackParent = t.parentPackageId
          ? directPkgMap.get(t.parentPackageId)
          : null;
        const parent = repoParent ?? fallbackParent;

        if (parent) {
          parent.children.push(t);
        } else {
          directNodes.push(t);
        }
      }

      for (const d of directNodes) {
        d.transitiveCount = d.children.length;
        const allFindings = [
          ...d.findings,
          ...d.children.flatMap((c) => c.findings),
        ];
        d.vulnerabilityCount = allFindings.length;
        if (allFindings.length > 0) {
          d.maxRiskScore = Math.max(...allFindings.map((f) => f.riskScore));
        }
      }

      return directNodes;
    };

    const softwareTree = nestChildren(softwareDirect, softwareTransitive);
    const containerTree = nestChildren(containerDirect, containerTransitive);

    const allSoftwareNodes = [...softwareDirect, ...softwareTransitive];
    const allContainerNodes = [...containerDirect, ...containerTransitive];

    const vulnerableSoftwareCount = allSoftwareNodes.filter(
      (n) => n.findings.length > 0
    ).length;
    const vulnerableContainerCount = allContainerNodes.filter(
      (n) => n.findings.length > 0
    ).length;

    const criticalFindingsCount = [...allSoftwareNodes, ...allContainerNodes]
      .flatMap((n) => n.findings)
      .filter((f) => f.severity === 'CRITICAL').length;

    return {
      productId: product.id,
      productName: product.name,
      productSlug: product.slug,
      description: product.description,
      repositories: repos.map((r) => ({
        id: r.id,
        name: r.name,
        fullName: `${r.owner}/${r.name}`,
      })),
      stats: {
        totalDirectSoftware: softwareDirect.length,
        totalTransitiveSoftware: softwareTransitive.length,
        totalDirectContainers: containerDirect.length,
        totalTransitiveContainers: containerTransitive.length,
        vulnerableSoftwareCount,
        vulnerableContainerCount,
        criticalFindingsCount,
      },
      softwareTree,
      containerTree,
    };
  }
}
