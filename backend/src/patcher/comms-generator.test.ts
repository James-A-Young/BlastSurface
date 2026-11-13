import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BlastSurfaceStore } from '../db/store.ts';
import {
  generateCustomerConsolidatedComm,
  generateTechnicalRemediationComms,
} from './comms-generator.ts';

describe('Dual Comms Generator (Technical PR/Issue & 1-per-Customer Consolidated Comms)', () => {
  it('generates structured Technical PR Markdown with CISA KEV, EPSS, and release notes', () => {
    const store = new BlastSurfaceStore();
    const finding = Array.from(store.findings.values()).find(
      (f) => f.vulnerabilityId === 'CVE-2023-36665'
    )!;
    const repo = store.repositories.get(finding.repositoryId)!;
    const product = store.products.get(repo.productId)!;
    const pkg = store.packages.get(finding.packageId)!;
    const vuln = store.vulnerabilities.get(finding.vulnerabilityId)!;
    const pkgVuln = Array.from(store.packageVulnerabilities.values()).find(
      (pv) => pv.packageId === pkg.id && pv.vulnerabilityId === vuln.id
    )!;

    const prComms = generateTechnicalRemediationComms({
      mode: 'PULL_REQUEST',
      product,
      repository: repo,
      pkg,
      vulnerability: vuln,
      pkgVuln,
      finding,
      assignCopilotAgent: false,
    });

    assert.ok(prComms.title.includes('protobufjs'));
    assert.ok(prComms.title.includes('7.2.5'));
    assert.ok(prComms.markdownBody.includes('CONFIRMED IN CISA KEV'));
    assert.ok(prComms.markdownBody.includes('security-patch-automated'));
  });

  it('generates Technical Issue Markdown with @copilot assignment when no automated fix exists', () => {
    const store = new BlastSurfaceStore();
    const finding = Array.from(store.findings.values()).find(
      (f) => f.vulnerabilityId === 'CVE-2024-51999'
    )!;
    const repo = store.repositories.get(finding.repositoryId)!;
    const product = store.products.get(repo.productId)!;
    const pkg = store.packages.get(finding.packageId)!;
    const vuln = store.vulnerabilities.get(finding.vulnerabilityId)!;
    const pkgVuln = Array.from(store.packageVulnerabilities.values()).find(
      (pv) => pv.packageId === pkg.id && pv.vulnerabilityId === vuln.id
    )!;

    const issueComms = generateTechnicalRemediationComms({
      mode: 'GITHUB_ISSUE',
      product,
      repository: repo,
      pkg,
      vulnerability: vuln,
      pkgVuln,
      finding,
      assignCopilotAgent: true,
    });

    assert.ok(issueComms.title.includes('No Automated Version Bump Available'));
    assert.ok(issueComms.markdownBody.includes('@copilot'));
    assert.ok(issueComms.markdownBody.includes('CVE-2024-51999'));
  });

  it('generates 1 Consolidated Customer Comm across multiple Products with non-technical language and zero internal repo leakage', () => {
    const store = new BlastSurfaceStore();
    const comm = generateCustomerConsolidatedComm(store, {
      customerId: 'cust-hsbc-fin',
      productIds: ['prod-payments', 'prod-identity'],
      placeholders: {
        patchTimelineWindow: 'Saturday 01:00 UTC Maintenance Window',
        targetReleaseVersion: 'v3.2.1',
        customerNextSteps: 'Approve change request CR-9021.',
      },
    });

    assert.ok(comm.markdownBody.includes('Meridian Global Banking Corp'));
    assert.ok(comm.markdownBody.includes('BlastPay Core Gateway'));
    assert.ok(comm.markdownBody.includes('ZeroTrust Identity Fabric'));
    assert.ok(
      comm.markdownBody.includes('Saturday 01:00 UTC Maintenance Window')
    );
    assert.ok(comm.markdownBody.includes('Approve change request CR-9021.'));
    // Internal repo names must never appear in customer-facing comms
    assert.ok(!comm.markdownBody.includes('payments-gateway-api'));
    assert.ok(!comm.markdownBody.includes('settlement-ledger-worker'));
    assert.ok(!comm.markdownBody.includes('identity-sso-broker'));
  });
});
