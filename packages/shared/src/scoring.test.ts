import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateHostingMitigation,
  calculateMaxRiskScore,
  calculateRiskDensity,
  calculateRiskScore,
  determineRemediationAction,
  evaluateRiskScore,
  resolveCustomerMitigationConfig,
} from './scoring.ts';
import type { HostingMitigationConfig } from './types.ts';

describe('Threat Enrichment & Risk Engine Formulas (@blast-surface/shared)', () => {
  it('enforces 0.0 Hosting Mitigation for non-production environments (STAGING / DEVELOPMENT)', () => {
    const nonProdStaging = calculateHostingMitigation({
      environment: 'STAGING',
      networkExposure: 'AIRGAPPED_PRIVATE_SUBNET',
      cloudProvider: 'AWS',
      cloudNativeControls: ['PRIVATE_LINK_IAP', 'IMDSV2_ENFORCED'],
      wafProvider: 'CLOUDFLARE_ENTERPRISE',
      wafManagedRulesetActive: true,
      runtimeHardening: ['ZERO_TRUST_MTLS_GATE', 'DISTROLESS_READONLY_ROOTFS'],
    });
    assert.equal(nonProdStaging, 0.0);

    const nonProdDev = calculateHostingMitigation({
      environment: 'DEVELOPMENT',
      networkExposure: 'INTERNAL_VPC_ONLY',
      cloudProvider: 'GCP',
      cloudNativeControls: ['VPC_SERVICE_CONTROLS'],
      wafProvider: 'GCP_CLOUD_ARMOR',
      wafManagedRulesetActive: true,
      runtimeHardening: ['ZERO_TRUST_MTLS_GATE'],
    });
    assert.equal(nonProdDev, 0.0);
  });

  it('supports Product default mitigations with per-Customer-Environment overrides', () => {
    const productDefault: HostingMitigationConfig = {
      environment: 'PRODUCTION',
      networkExposure: 'PUBLIC_INTERNET',
      cloudProvider: 'AWS',
      cloudNativeControls: ['IMDSV2_ENFORCED'],
      wafProvider: 'AWS_WAF_MANAGED',
      wafManagedRulesetActive: true,
      runtimeHardening: [],
    };

    // Customer A inherits Product defaults in PRODUCTION => 0.15 + 0.35 + 0.3 = 0.8
    const customerAProd = resolveCustomerMitigationConfig(
      productDefault,
      'PRODUCTION',
      null,
      true
    );
    assert.equal(calculateHostingMitigation(customerAProd), 0.8);

    // Customer A in STAGING => 0.0 (non-prod rule)
    const customerAStaging = resolveCustomerMitigationConfig(
      productDefault,
      'STAGING',
      null,
      true
    );
    assert.equal(calculateHostingMitigation(customerAStaging), 0.0);

    // Customer B overrides to INTERNAL_VPC_ONLY (0.8) + ZERO_TRUST_MTLS_GATE (0.4)
    const customerBProd = resolveCustomerMitigationConfig(
      productDefault,
      'PRODUCTION',
      {
        networkExposure: 'INTERNAL_VPC_ONLY',
        runtimeHardening: ['ZERO_TRUST_MTLS_GATE'],
      },
      false
    );
    // 0.8 (internal) + 0.15 (IMDSv2) + 0.65 (AWS WAF + managed) + 0.4 (mTLS) = 2.0
    assert.equal(calculateHostingMitigation(customerBProd), 2.0);
  });

  it('strictly implements Risk Score = (CVSS * 0.4) + (EPSS * 3.0) + (CISA_KEV ? 3.0 : 0.0) - Hosting_Mitigation', () => {
    const breakdown = evaluateRiskScore({
      cvssBaseScore: 9.8,
      epssProbability: 0.9,
      inCisaKev: true,
      hostingMitigationFactor: 0.5,
    });

    assert.equal(breakdown.cvssComponent, 3.92);
    assert.equal(breakdown.epssComponent, 2.7);
    assert.equal(breakdown.cisaKevComponent, 3.0);
    assert.equal(breakdown.finalRiskScore, 9.12);
    assert.equal(breakdown.triggersCriticalThreshold, true);
    assert.equal(breakdown.triggerReason, 'SCORE_AND_KEV');

    const lowScore = calculateRiskScore({
      cvssBaseScore: 7.5,
      epssProbability: 0.1,
      inCisaKev: false,
      hostingMitigationFactor: 0.8,
    });
    assert.equal(lowScore, 2.5);
  });

  it('calculates Hotspot Risk Density and Customer Maximum Risk Score', () => {
    const density = calculateRiskDensity([8.2, 6.4, 3.4], 45);
    assert.equal(density, 0.4);
    assert.equal(calculateMaxRiskScore([4.2, 8.95, 7.1]), 8.95);
    assert.equal(calculateMaxRiskScore([]), 0.0);
  });

  it('routes to OPEN_REMEDIATION_PR when auto-fix exists and OPEN_GITHUB_ISSUE when no auto-fix exists', () => {
    const prDecision = determineRemediationAction({
      packageName: 'lodash',
      riskScore: 7.4,
      inCisaKev: false,
      fixedVersion: '4.17.21',
      isComplexUpgrade: false,
      isWaived: false,
      enableCopilotPatchAgent: true,
    });
    assert.equal(prDecision.shouldRemediate, true);
    assert.equal(prDecision.action, 'OPEN_REMEDIATION_PR');
    assert.equal(prDecision.branchName, 'security/patch-lodash-4.17.21');
    assert.equal(prDecision.assignCopilotAgent, false);

    const issueDecision = determineRemediationAction({
      packageName: '@acme/legacy-xml',
      riskScore: 6.2,
      inCisaKev: true,
      fixedVersion: null,
      isComplexUpgrade: false,
      isWaived: false,
      enableCopilotPatchAgent: true,
    });
    assert.equal(issueDecision.shouldRemediate, true);
    assert.equal(issueDecision.action, 'OPEN_GITHUB_ISSUE');
    assert.equal(issueDecision.branchName, null);
    assert.equal(issueDecision.assignCopilotAgent, true);
  });
});
