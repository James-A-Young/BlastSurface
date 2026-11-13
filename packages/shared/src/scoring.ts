import type {
  DeploymentEnvironment,
  HostingMitigationConfig,
  RemediationDecision,
  RiskScoreBreakdown,
  RiskScoreInput,
} from './types.ts';

export const CRITICAL_RISK_SCORE_THRESHOLD = 7.0;
export const MAX_HOSTING_MITIGATION_FACTOR = 2.5;
export const MAX_AI_RISK_MODIFIER = 2.0;

export const SLA_DAYS_CRITICAL = 14;
export const SLA_DAYS_HIGH = 30;

const NETWORK_EXPOSURE_WEIGHTS: Record<
  HostingMitigationConfig['networkExposure'],
  number
> = {
  PUBLIC_INTERNET: 0.0,
  INTERNAL_VPC_ONLY: 0.8,
  AIRGAPPED_PRIVATE_SUBNET: 1.2,
};

const CLOUD_CONTROL_WEIGHTS: Record<
  HostingMitigationConfig['cloudNativeControls'][number],
  number
> = {
  PRIVATE_LINK_IAP: 0.3,
  IMDSV2_ENFORCED: 0.15,
  EGRESS_FIREWALL_LOCKED: 0.25,
  VPC_SERVICE_CONTROLS: 0.3,
};

const WAF_PROVIDER_WEIGHTS: Record<
  HostingMitigationConfig['wafProvider'],
  number
> = {
  NONE: 0.0,
  CLOUDFLARE_ENTERPRISE: 0.4,
  AWS_WAF_MANAGED: 0.35,
  GCP_CLOUD_ARMOR: 0.35,
  AKAMAI: 0.4,
  FASTLY: 0.35,
};

const RUNTIME_HARDENING_WEIGHTS: Record<
  HostingMitigationConfig['runtimeHardening'][number],
  number
> = {
  ZERO_TRUST_MTLS_GATE: 0.4,
  DISTROLESS_READONLY_ROOTFS: 0.2,
  SECCOMP_APPARMOR_ENFORCED: 0.15,
};

/**
 * Merges a Product's default HostingMitigationConfig with optional Customer-Environment overrides,
 * enforcing the target deployment environment.
 */
export function resolveCustomerMitigationConfig(
  productDefault: HostingMitigationConfig,
  environment: DeploymentEnvironment,
  overrides?: Partial<Omit<HostingMitigationConfig, 'environment'>> | null,
  useProductDefault = true
): HostingMitigationConfig {
  if (useProductDefault || !overrides) {
    return {
      ...productDefault,
      environment,
    };
  }
  return {
    environment,
    networkExposure:
      overrides.networkExposure ?? productDefault.networkExposure,
    cloudProvider: overrides.cloudProvider ?? productDefault.cloudProvider,
    cloudNativeControls:
      overrides.cloudNativeControls ?? productDefault.cloudNativeControls,
    wafProvider: overrides.wafProvider ?? productDefault.wafProvider,
    wafManagedRulesetActive:
      overrides.wafManagedRulesetActive ??
      productDefault.wafManagedRulesetActive,
    runtimeHardening:
      overrides.runtimeHardening ?? productDefault.runtimeHardening,
  };
}

/**
 * Computes the Hosting Mitigation Factor for a Product or Customer Environment.
 *
 * Explicit security policy rule:
 * Non-production environments ('STAGING' | 'DEVELOPMENT') ALWAYS return 0.0
 * mitigation credit because non-prod environments remain valid attacker entry points.
 */
export function calculateHostingMitigation(
  config: HostingMitigationConfig
): number {
  if (config.environment !== 'PRODUCTION') {
    return 0.0;
  }

  let total = 0.0;

  // 1. Network Exposure
  total += NETWORK_EXPOSURE_WEIGHTS[config.networkExposure] ?? 0.0;

  // 2. Cloud Provider & Native Boundary Controls
  if (config.cloudProvider !== 'NONE') {
    const uniqueCloudControls = new Set(config.cloudNativeControls);
    for (const control of uniqueCloudControls) {
      total += CLOUD_CONTROL_WEIGHTS[control] ?? 0.0;
    }
  }

  // 3. WAF Provider & Managed OWASP/Virtual Patching Ruleset
  const wafBase = WAF_PROVIDER_WEIGHTS[config.wafProvider] ?? 0.0;
  total += wafBase;
  if (config.wafProvider !== 'NONE' && config.wafManagedRulesetActive) {
    total += 0.3;
  }

  // 4. Runtime & Access Hardening
  const uniqueRuntimeControls = new Set(config.runtimeHardening);
  for (const control of uniqueRuntimeControls) {
    total += RUNTIME_HARDENING_WEIGHTS[control] ?? 0.0;
  }

  const clamped = Math.min(MAX_HOSTING_MITIGATION_FACTOR, Math.max(0.0, total));
  return Number(clamped.toFixed(3));
}

/**
 * Risk Engine Formula defined in ARCHITECTURE.md and PRODUCT_SPEC.md:
 *
 * Risk Score = (CVSS Base * 0.4) + (EPSS Probability * 3.0) + (In CISA KEV ? 3.0 : 0.0) - (Hosting Mitigation Factor) [- AI Mitigation Modifier]
 *
 * Critical Threshold: Score >= 7.0 OR (In CISA KEV == true)
 */
export function evaluateRiskScore(input: RiskScoreInput): RiskScoreBreakdown {
  const cvssClamped = Math.min(10.0, Math.max(0.0, input.cvssBaseScore));
  const epssClamped = Math.min(1.0, Math.max(0.0, input.epssProbability));
  const hostingDeduction = Math.min(
    MAX_HOSTING_MITIGATION_FACTOR,
    Math.max(0.0, input.hostingMitigationFactor)
  );
  const aiDeduction = Math.min(
    MAX_AI_RISK_MODIFIER,
    Math.max(0.0, input.aiRiskModifier ?? 0.0)
  );

  const cvssComponent = Number((cvssClamped * 0.4).toFixed(4));
  const epssComponent = Number((epssClamped * 3.0).toFixed(4));
  const cisaKevComponent = input.inCisaKev ? 3.0 : 0.0;

  const rawThreatScore = Number(
    (cvssComponent + epssComponent + cisaKevComponent).toFixed(4)
  );

  const rawFinal = rawThreatScore - hostingDeduction - aiDeduction;
  const finalRiskScore = Number(
    Math.min(10.0, Math.max(0.0, rawFinal)).toFixed(2)
  );

  const scoreTrigger = finalRiskScore >= CRITICAL_RISK_SCORE_THRESHOLD;
  const kevTrigger = input.inCisaKev === true;
  const triggersCriticalThreshold = scoreTrigger || kevTrigger;

  let triggerReason: RiskScoreBreakdown['triggerReason'] = 'NONE';
  if (scoreTrigger && kevTrigger) {
    triggerReason = 'SCORE_AND_KEV';
  } else if (kevTrigger) {
    triggerReason = 'CISA_KEV';
  } else if (scoreTrigger) {
    triggerReason = 'SCORE_GTE_7';
  }

  return {
    cvssComponent,
    epssComponent,
    cisaKevComponent,
    rawThreatScore,
    hostingMitigationDeduction: Number(hostingDeduction.toFixed(3)),
    aiMitigationDeduction: Number(aiDeduction.toFixed(3)),
    finalRiskScore,
    triggersCriticalThreshold,
    triggerReason,
  };
}

/**
 * Convenience wrapper returning just the numeric Risk Score.
 */
export function calculateRiskScore(input: RiskScoreInput): number {
  return evaluateRiskScore(input).finalRiskScore;
}

/**
 * Hotspot Calculation defined in PRODUCT_SPEC.md:
 * Risk Density = Sum(Active Risk Scores) / Total Repo (or Product) Dependencies
 */
export function calculateRiskDensity(
  activeRiskScores: number[],
  totalDependencies: number
): number {
  if (totalDependencies <= 0 || activeRiskScores.length === 0) {
    return 0.0;
  }
  const sum = activeRiskScores.reduce(
    (acc, score) => acc + Math.max(0, score),
    0
  );
  return Number((sum / totalDependencies).toFixed(4));
}

/**
 * Computes the Maximum Active Risk Score across a Product's or Customer's findings/environments.
 */
export function calculateMaxRiskScore(scores: number[]): number {
  if (scores.length === 0) {
    return 0.0;
  }
  return Number(Math.max(0.0, ...scores).toFixed(2));
}

/**
 * Determines the deterministic remediation action for a finding:
 * - Only triggers if Risk Score >= 7.0 OR CISA_KEV == true (and not waived).
 * - If a deterministic non-vulnerable fixedVersion is available and not a complex breaking upgrade:
 *   Opens a Remediation PR on branch `security/patch-{package}-{version}` (no duplicate issue).
 * - If no automated fix is available (or upgrade is complex/breaking):
 *   Opens a GitHub Issue (and optionally assigns @copilot when configured).
 */
export function determineRemediationAction(params: {
  packageName: string;
  riskScore: number;
  inCisaKev: boolean;
  fixedVersion: string | null;
  isComplexUpgrade: boolean;
  isWaived: boolean;
  enableCopilotPatchAgent: boolean;
}): RemediationDecision {
  if (params.isWaived) {
    return {
      shouldRemediate: false,
      action: 'NONE',
      targetVersion: null,
      branchName: null,
      assignCopilotAgent: false,
      reason: 'Finding has an active governance waiver.',
    };
  }

  const meetsThreshold =
    params.riskScore >= CRITICAL_RISK_SCORE_THRESHOLD ||
    params.inCisaKev === true;

  if (!meetsThreshold) {
    return {
      shouldRemediate: false,
      action: 'NONE',
      targetVersion: null,
      branchName: null,
      assignCopilotAgent: false,
      reason: `Risk Score (${params.riskScore.toFixed(2)}) is below threshold (${CRITICAL_RISK_SCORE_THRESHOLD.toFixed(1)}) and CVE is not in CISA KEV.`,
    };
  }

  const sanitizedPkg = params.packageName
    .replace(/^@/, '')
    .replace(/[^a-zA-Z0-9._-]/g, '-');

  if (params.fixedVersion && !params.isComplexUpgrade) {
    const sanitizedVer = params.fixedVersion.replace(/[^a-zA-Z0-9._-]/g, '-');
    return {
      shouldRemediate: true,
      action: 'OPEN_REMEDIATION_PR',
      targetVersion: params.fixedVersion,
      branchName: `security/patch-${sanitizedPkg}-${sanitizedVer}`,
      assignCopilotAgent: false,
      reason:
        'Critical threshold met with deterministic OSV fix version available; opening automated Remediation PR.',
    };
  }

  return {
    shouldRemediate: true,
    action: 'OPEN_GITHUB_ISSUE',
    targetVersion: params.fixedVersion,
    branchName: null,
    assignCopilotAgent: params.enableCopilotPatchAgent,
    reason: params.fixedVersion
      ? 'Critical threshold met, but upgrade requires complex/breaking changes; opening GitHub Issue.'
      : 'Critical threshold met with no automated fix version available; opening GitHub Issue.',
  };
}

/**
 * Computes the SLA due date based on vulnerability severity/risk:
 * - Critical (Risk Score >= 7.0 or CISA KEV or CVSS >= 9.0): 14 days
 * - High (Risk Score >= 4.5 or CVSS >= 7.0): 30 days
 */
export function calculateSlaDueDate(
  discoveredAt: Date,
  params: { riskScore: number; cvssBaseScore: number; inCisaKev: boolean }
): { severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'; slaDueAt: Date } {
  const isCritical =
    params.inCisaKev ||
    params.riskScore >= CRITICAL_RISK_SCORE_THRESHOLD ||
    params.cvssBaseScore >= 9.0;
  const isHigh =
    !isCritical && (params.riskScore >= 4.5 || params.cvssBaseScore >= 7.0);

  const daysToAdd = isCritical
    ? SLA_DAYS_CRITICAL
    : isHigh
      ? SLA_DAYS_HIGH
      : 90;

  const slaDueAt = new Date(
    discoveredAt.getTime() + daysToAdd * 24 * 60 * 60 * 1000
  );

  const severity = isCritical
    ? 'CRITICAL'
    : isHigh
      ? 'HIGH'
      : params.cvssBaseScore >= 4.0
        ? 'MEDIUM'
        : 'LOW';

  return { severity, slaDueAt };
}
