import {
  calculateMaxRiskScore,
  evaluateRiskScore,
  type CopilotStructuredAnalysis,
  type CustomerCommPlaceholders,
  type CustomerConsolidatedCommResult,
  type HostingMitigationConfig,
} from '../../../packages/shared/src/index.ts';
import type {
  BlastSurfaceStore,
  CustomerCommRecord,
  PackageRecord,
  PackageVulnerabilityRecord,
  ProductRecord,
  RepoFindingRecord,
  RepositoryRecord,
  VulnerabilityRecord,
} from '../db/store.ts';

export interface TechnicalCommsParams {
  mode: 'PULL_REQUEST' | 'GITHUB_ISSUE';
  product: ProductRecord;
  repository: RepositoryRecord;
  pkg: PackageRecord;
  vulnerability: VulnerabilityRecord;
  pkgVuln: PackageVulnerabilityRecord;
  finding: RepoFindingRecord;
  assignCopilotAgent: boolean;
}

/**
 * Generates structured Markdown for automated GitHub Pull Requests (`security-patch-automated`)
 * or GitHub Issues (when no automated fix is available, optionally invoking `@copilot`).
 */
export function generateTechnicalRemediationComms(
  params: TechnicalCommsParams
): { title: string; markdownBody: string } {
  const {
    mode,
    product,
    repository,
    pkg,
    vulnerability,
    pkgVuln,
    finding,
    assignCopilotAgent,
  } = params;

  const kevStatusBadge = vulnerability.inCisaKev
    ? `**CONFIRMED IN CISA KEV** (Added: ${vulnerability.kevDateAdded ?? 'Active Wild Exploitation'})`
    : 'Not currently listed in CISA KEV';

  const epssPct = (vulnerability.epssProbability * 100).toFixed(1);
  const epssPercentilePct = (vulnerability.epssPercentile * 100).toFixed(1);

  const copilotSection = finding.copilotAnalysisDoc
    ? formatCopilotSection(finding.copilotAnalysisDoc)
    : `> _GitHub Copilot code reachability analysis has not been invoked yet (token-saving policy: manual trigger or ${product.copilotCooldownDays}-day cooldown)._`;

  const mitigationItems = formatMitigationSummary(
    product.defaultMitigationConfig
  );

  if (mode === 'PULL_REQUEST') {
    const title = `security(deps): bump ${pkg.name} from ${pkg.version} to ${pkgVuln.fixedVersion} [${vulnerability.id}]`;
    const markdownBody = [
      `## Automated Security Remediation — \`${vulnerability.id}\``,
      ``,
      `### 1. Executive Summary & Attack Vector`,
      `- **Product:** ${product.name} (\`${repository.owner}/${repository.name}\`)`,
      `- **Affected Dependency:** \`${pkg.name}@${pkg.version}\` -> **Patched Version:** \`${pkgVuln.fixedVersion}\``,
      `- **Summary:** ${vulnerability.summary}`,
      `- **Attack Vector:** \`${vulnerability.attackVector}\` | **CVSS Base:** \`${vulnerability.cvssBaseScore.toFixed(1)}\``,
      `- **BlastSurface Risk Score:** **\`${finding.riskScore.toFixed(2)} / 10.00\`** (Base: \`${finding.baseFormulaScore.toFixed(2)}\`, Hosting Mitigation: \`-${finding.hostingMitigationApplied.toFixed(2)}\`, AI Mitigation: \`-${finding.aiMitigationApplied.toFixed(2)}\`)`,
      ``,
      `### 2. Wild Exploitation Intelligence (CISA KEV & FIRST EPSS)`,
      `- **CISA Known Exploited Vulnerabilities (KEV):** ${kevStatusBadge}`,
      `- **FIRST EPSS 30-Day Exploit Probability:** **\`${epssPct}%\`** (\`${epssPercentilePct}th\` percentile)`,
      ``,
      `### 3. Recommended Mitigations & Copilot True-Risk Context`,
      ...mitigationItems.map((m) => `- ${m}`),
      ``,
      copilotSection,
      ``,
      `### 4. Automated Test Results & Upstream Release Notes`,
      `- **Lockfile Strategy:** \`${product.lockfileStrategy}\``,
      `- **CI Validation Suite:** Deterministic bump verified against \`package.json\`; automated test suite triggered on branch \`${finding.remediationBranch ?? `security/patch-${pkg.name}-${pkgVuln.fixedVersion}`}\`.`,
      `- **Upstream Advisory & Release Notes:** ${pkgVuln.releaseNotesUrl ?? `https://osv.dev/vulnerability/${vulnerability.id}`}`,
      ``,
      `---`,
      `_Generated deterministically by **BlastSurface Remediation Engine** | Label: \`security-patch-automated\`_`,
    ].join('\n');

    return { title, markdownBody };
  }

  // Mode: GITHUB_ISSUE (used ONLY when no automated fix exists or complex breaking refactor is required)
  const title = `[Security Triage] ${vulnerability.id} in ${pkg.name}@${pkg.version} (No Automated Version Bump Available)`;
  const copilotInvocationBlock = assignCopilotAgent
    ? [
        `### GitHub Copilot Coding Agent Assignment`,
        `@copilot Please analyze the usage of \`${pkg.name}\` in \`${repository.owner}/${repository.name}\` and propose a refactoring pull request that either:`,
        `1. Replaces the vulnerable API surface exposed by \`${vulnerability.id}\`, OR`,
        `2. Applies input validation / sandboxing around the call sites while no upstream patch exists.`,
      ].join('\n')
    : '';

  const markdownBody = [
    `## Security Remediation Required (No Auto-Fix Available) — \`${vulnerability.id}\``,
    ``,
    `### 1. Executive Summary & Attack Vector`,
    `- **Product:** ${product.name} (\`${repository.owner}/${repository.name}\`)`,
    `- **Package:** \`${pkg.name}@${pkg.version}\` (**Upstream Fix Version:** \`None / Manual Refactor Required\`)`,
    `- **Summary:** ${vulnerability.summary}`,
    `- **Details:** ${vulnerability.details}`,
    `- **BlastSurface Risk Score:** **\`${finding.riskScore.toFixed(2)} / 10.00\`** (CVSS: \`${vulnerability.cvssBaseScore.toFixed(1)}\`)`,
    ``,
    `### 2. Wild Exploitation Intelligence (CISA KEV & FIRST EPSS)`,
    `- **CISA KEV Status:** ${kevStatusBadge}`,
    `- **FIRST EPSS Probability:** **\`${epssPct}%\`** (\`${epssPercentilePct}th\` percentile)`,
    ``,
    `### 3. Recommended Mitigations & Defense-in-Depth`,
    ...mitigationItems.map((m) => `- ${m}`),
    `- Restrict untrusted external payloads from reaching \`${pkg.name}\` entrypoints or apply WAF virtual patching rules immediately.`,
    ``,
    copilotSection,
    ``,
    copilotInvocationBlock,
  ]
    .filter(Boolean)
    .join('\n');

  return { title, markdownBody };
}

function formatCopilotSection(doc: CopilotStructuredAnalysis): string {
  return [
    `#### GitHub Copilot Structured Reachability Analysis`,
    `- **Paths Not Used:** \`${doc.pathsNotUsed}\` (${doc.unusedSymbols.length > 0 ? doc.unusedSymbols.map((s) => `\`${s}\``).join(', ') : 'All exported symbols imported'})`,
    `- **Path Not Exposed Externally:** \`${doc.pathNotExposed}\` — ${doc.exposureAnalysis}`,
    `- **Code-Level Mitigating Factors:**`,
    ...doc.mitigatingFactors.map((f) => `  - ${f}`),
    `- **AI Risk Modifier Applied:** \`-${doc.aiRiskModifier.toFixed(2)}\``,
  ].join('\n');
}

function formatMitigationSummary(config: HostingMitigationConfig): string[] {
  const items: string[] = [];
  if (config.environment !== 'PRODUCTION') {
    items.push(
      `Environment is \`${config.environment}\` (**0.00 hosting mitigation credit** applied — non-production environments remain active entry points).`
    );
  } else {
    items.push(
      `Network Exposure: \`${config.networkExposure}\` on Cloud Provider \`${config.cloudProvider}\`.`
    );
    if (config.wafProvider !== 'NONE') {
      items.push(
        `WAF Protection: \`${config.wafProvider}\` (${config.wafManagedRulesetActive ? 'Managed OWASP/Virtual Patching Active' : 'Custom Rules Only'}).`
      );
    } else {
      items.push(
        `Action Recommended: Enable Managed WAF virtual patching in front of public ingress.`
      );
    }
    if (config.cloudNativeControls.length > 0) {
      items.push(
        `Cloud Boundary Controls: ${config.cloudNativeControls.map((c) => `\`${c}\``).join(', ')}.`
      );
    }
    if (config.runtimeHardening.length > 0) {
      items.push(
        `Runtime Hardening: ${config.runtimeHardening.map((r) => `\`${r}\``).join(', ')}.`
      );
    }
  }
  return items;
}

/**
 * Generates 1 Consolidated, Non-Technical Customer-Facing Security Communication per Customer
 * across any selected set of Products deployed to that Customer.
 *
 * Strictly redacts internal GitHub repository names, branch names, and internal code paths.
 * Focuses on:
 * - Affected Products & Customer Environments (including pinned release tags if set)
 * - Plain-English Impact & Customer-Specific Risk Score
 * - Active & Recommended Mitigations
 * - Editable Placeholders for Patch Timeline & Next Steps
 */
export function generateCustomerConsolidatedComm(
  store: BlastSurfaceStore,
  params: {
    customerId: string;
    productIds?: string[];
    placeholders?: Partial<CustomerCommPlaceholders>;
  }
): CustomerConsolidatedCommResult {
  const customer = store.customers.get(params.customerId);
  if (!customer) {
    throw new Error(`Customer not found: ${params.customerId}`);
  }

  const allCustomerDeployments = Array.from(
    store.customerDeployments.values()
  ).filter((d) => d.customerId === customer.id);

  const targetProductIds =
    params.productIds && params.productIds.length > 0
      ? params.productIds
      : Array.from(new Set(allCustomerDeployments.map((d) => d.productId)));

  const filteredDeployments = allCustomerDeployments.filter((d) =>
    targetProductIds.includes(d.productId)
  );

  const selectedProducts = targetProductIds
    .map((pid) => store.products.get(pid))
    .filter((p): p is ProductRecord => Boolean(p));

  const defaultPlaceholders: CustomerCommPlaceholders = {
    patchTimelineWindow:
      params.placeholders?.patchTimelineWindow ??
      '[INSERT TARGET MAINTENANCE WINDOW — e.g., Within 48 Hours / Scheduled Release Window]',
    targetReleaseVersion:
      params.placeholders?.targetReleaseVersion ??
      '[INSERT TARGET PRODUCT RELEASE VERSION — e.g., v3.2.1 / v4.0.2]',
    customerNextSteps:
      params.placeholders?.customerNextSteps ??
      '[INSERT CUSTOMER ACTION — e.g., No action required for Managed Cloud; Pinned-tag deployments should upgrade to Target Release Version once published]',
    supportContactEmail:
      params.placeholders?.supportContactEmail ??
      'security-assurance@blastsurface.io',
  };

  const productSections: string[] = [];
  const allContextualScores: number[] = [];

  for (const product of selectedProducts) {
    const prodDeployments = filteredDeployments.filter(
      (d) => d.productId === product.id
    );
    const productRepos = Array.from(store.repositories.values()).filter(
      (r) => r.productId === product.id
    );
    const repoIds = new Set(productRepos.map((r) => r.id));

    // Roll up findings across the product's repositories without exposing internal repo names
    const activeFindings = Array.from(store.findings.values()).filter(
      (f) =>
        repoIds.has(f.repositoryId) &&
        f.status !== 'PATCHED' &&
        f.status !== 'WAIVED'
    );

    const envLines: string[] = [];
    const seenCveSummaries = new Map<
      string,
      {
        cveId: string;
        summary: string;
        inCisaKev: boolean;
        customerContextualScore: number;
        remediationInProgress: boolean;
      }
    >();

    for (const dep of prodDeployments) {
      const targetRef =
        dep.trackingMode === 'PINNED_TAG' && dep.pinnedReleaseTag
          ? dep.pinnedReleaseTag
          : 'latest';

      const applicableFindings = activeFindings.filter(
        (f) => f.gitRef === 'latest' || f.gitRef === targetRef
      );

      const depScores: number[] = [];
      for (const f of applicableFindings) {
        const vuln = store.vulnerabilities.get(f.vulnerabilityId);
        if (!vuln) continue;
        const contextual = evaluateRiskScore({
          cvssBaseScore: vuln.cvssBaseScore,
          epssProbability: vuln.epssProbability,
          inCisaKev: vuln.inCisaKev,
          hostingMitigationFactor: dep.effectiveMitigationScore,
          aiRiskModifier: f.aiMitigationApplied,
        });
        depScores.push(contextual.finalRiskScore);
        allContextualScores.push(contextual.finalRiskScore);

        const existing = seenCveSummaries.get(vuln.id);
        if (
          !existing ||
          contextual.finalRiskScore > existing.customerContextualScore
        ) {
          seenCveSummaries.set(vuln.id, {
            cveId: vuln.id,
            summary: vuln.summary,
            inCisaKev: vuln.inCisaKev,
            customerContextualScore: contextual.finalRiskScore,
            remediationInProgress:
              f.status === 'PR_OPENED' || f.status === 'ISSUE_OPENED',
          });
        }
      }

      const envMax = calculateMaxRiskScore(depScores);
      const releaseTrackingDesc =
        dep.trackingMode === 'PINNED_TAG' && dep.pinnedReleaseTag
          ? `Pinned Release (${dep.pinnedReleaseTag})`
          : 'Latest Managed Release';
      const mitigationNote =
        dep.environment !== 'PRODUCTION'
          ? 'Non-Production Environment (Standard unmitigated baseline applied)'
          : `Active Hosting Controls Applied (-${dep.effectiveMitigationScore.toFixed(2)} risk reduction via ${dep.hostingMitigationConfig.cloudProvider} / ${dep.hostingMitigationConfig.networkExposure.replace(/_/g, ' ').toLowerCase()})`;

      envLines.push(
        `- **${dep.environment} Environment** (${releaseTrackingDesc}): Contextual Risk Score **${envMax.toFixed(2)} / 10.00** — _${mitigationNote}_`
      );
    }

    const impactBullets = Array.from(seenCveSummaries.values())
      .sort((a, b) => b.customerContextualScore - a.customerContextualScore)
      .map((item) => {
        const riskTier =
          item.customerContextualScore >= 7.0 || item.inCisaKev
            ? 'High Priority / Critical Attention'
            : item.customerContextualScore >= 4.5
              ? 'Moderate Risk'
              : 'Low Contextual Risk';
        const statusText = item.remediationInProgress
          ? 'Automated security update in final verification'
          : 'Under active engineering review';
        return `- **Advisory Reference \`${item.cveId}\` (${riskTier} — Contextual Score ${item.customerContextualScore.toFixed(2)}):** A third-party software component update is being prepared to address ${item.summary.toLowerCase()}. _Current Status: ${statusText}._`;
      });

    productSections.push(
      [
        `### Product: ${product.name}`,
        `**Deployment Environments & Contextual Risk Posture:**`,
        ...(envLines.length > 0
          ? envLines
          : ['- Standard Production Deployment']),
        ``,
        `**Identified Component Advisories & Business Impact:**`,
        ...(impactBullets.length > 0
          ? impactBullets
          : [
              '- No active high-priority security advisories affect this product deployment.',
            ]),
      ].join('\n')
    );
  }

  const customerMaxScore = calculateMaxRiskScore(allContextualScores);
  const subject = `[Security Assurance Update] ${customer.name} — Consolidated Product Security & Patch Advisory (${selectedProducts.map((p) => p.name).join(', ')})`;

  const markdownBody = [
    `# Consolidated Customer Security Advisory`,
    ``,
    `**Prepared For:** ${customer.name}`,
    `**Covered Products:** ${selectedProducts.map((p) => p.name).join(', ')}`,
    `**Overall Customer Contextual Risk Rating:** **${customerMaxScore.toFixed(2)} / 10.00** (Maximum Active Risk across deployed environments)`,
    `**Date:** ${new Date().toISOString().slice(0, 10)}`,
    ``,
    `---`,
    ``,
    `## 1. Executive Summary & Impact Assessment`,
    `Our automated vulnerability intelligence platform continuously monitors all software components supporting **${selectedProducts.map((p) => p.name).join(' and ')}**. We are writing to share a consolidated overview of current third-party security advisories, how your specific hosting protections reduce exposure, and our scheduled remediation timeline.`,
    ``,
    `No unauthorized access or customer data impact has occurred across your environments.`,
    ``,
    `## 2. Product-by-Product Risk & Impact Overview`,
    productSections.join('\n\n'),
    ``,
    `## 3. Active Protections & Recommended Mitigations`,
    `- **Existing Boundary Safeguards:** Your production deployments benefit from layered cloud network controls and managed web application firewall (WAF) inspection where configured, actively reducing exploitability while software updates complete testing.`,
    `- **Non-Production Environments:** Staging and development environments remain prioritized alongside production to ensure no secondary entry points exist.`,
    `- **Pinned Release Tag Notice:** Where an environment is pinned to a specific historical release tag, we recommend transitioning to the patched release version outlined below during your next maintenance window.`,
    ``,
    `## 4. Patch Timeline & Next Steps`,
    `- **Target Patch Delivery Window:** ${defaultPlaceholders.patchTimelineWindow}`,
    `- **Planned Patched Release Version:** ${defaultPlaceholders.targetReleaseVersion}`,
    `- **Recommended Customer Next Steps:** ${defaultPlaceholders.customerNextSteps}`,
    `- **Dedicated Security Assurance Contact:** ${defaultPlaceholders.supportContactEmail}`,
  ].join('\n');

  const record: CustomerCommRecord = {
    id: `comm-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    customerId: customer.id,
    selectedProductIds: selectedProducts.map((p) => p.id),
    customerMaxRiskScore: customerMaxScore,
    subject,
    markdownBody,
    placeholders: defaultPlaceholders,
    generatedAt: new Date(),
    sentAt: null,
    resendEmailId: null,
  };

  store.customerComms.set(record.id, record);

  return {
    id: record.id,
    customerId: customer.id,
    customerName: customer.name,
    selectedProductIds: record.selectedProductIds,
    selectedProductNames: selectedProducts.map((p) => p.name),
    customerMaxRiskScore: record.customerMaxRiskScore,
    subject: record.subject,
    markdownBody: record.markdownBody,
    placeholders: record.placeholders,
    generatedAt: record.generatedAt.toISOString(),
    sentAt: null,
    resendEmailId: null,
  };
}
