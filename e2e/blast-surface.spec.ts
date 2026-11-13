import { test, expect } from '@playwright/test';

test.describe('BlastSurface End-to-End Governance, GitHub Org Boundary & Patching UI Suite', () => {
  test('displays GitHub Login identity badge, Active GitHub Organization Switcher, and top-level Product Rollup cards', async ({
    page,
  }) => {
    await page.goto('/');

    // Verify GitHub Login & Active Organization boundary badge is displayed in header
    const githubBadge = page.getByTestId('github-auth-badge');
    await expect(githubBadge).toBeVisible();
    await expect(githubBadge).toContainText('GitHub Login:');
    await expect(githubBadge).toContainText('@alex-chen-secops');
    await expect(githubBadge).toContainText('ORG_ADMIN');

    const orgSwitcher = page.getByTestId('github-org-switcher');
    await expect(orgSwitcher).toBeVisible();

    // Verify Top-Level Product Rollups are rendered
    await expect(
      page.getByRole('heading', { name: 'BlastPay Core Gateway' })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: 'ZeroTrust Identity Fabric' })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: 'Telemetry & Compliance Cloud' })
    ).toBeVisible();

    // Verify Package Blast Radius, Vulnerability Velocity, and Hotspots sections render
    await expect(
      page.getByText('Package Blast Radius (Treemap)')
    ).toBeVisible();
    await expect(
      page.getByText('Vulnerability Velocity (12-Week Rolling Stacked Area)')
    ).toBeVisible();
    await expect(
      page.getByText('Product Rollup Hotspots (Scatter Plot)')
    ).toBeVisible();

    // Toggle Hotspots granularity from Product Rollup to Repositories
    await page.getByRole('button', { name: 'Repositories' }).click();
    await expect(
      page.getByText('Repository Hotspots (Scatter Plot)')
    ).toBeVisible();
  });

  test('manages Shared GitHub Organization Configuration, First-Use Admin Onboarding Wizard, and MEMBER view-only permissions', async ({
    page,
  }) => {
    await page.goto('/');

    // Launch First-Use Admin Onboarding Wizard
    await page.getByTestId('header-onboarding-btn').click();
    const wizard = page.getByTestId('admin-onboarding-wizard');
    await expect(wizard).toBeVisible();
    await expect(wizard).toContainText('First-Use Admin Onboarding Wizard');

    // Step through Products -> Repos -> Customers & Environments -> Complete
    await page.getByTestId('onboarding-step-2-btn').click();
    await page.getByTestId('wizard-new-product-name').fill('Acme Fraud Shield');
    await page.getByTestId('wizard-add-product-btn').click();

    await page.getByTestId('onboarding-step-3-btn').click();
    await page.getByTestId('wizard-discover-repos-btn').click();

    await page.getByTestId('onboarding-step-4-btn').click();
    await page.getByTestId('wizard-finish-onboarding-btn').click();
    await expect(wizard).toBeHidden();

    // Navigate to Organization Configuration
    await page
      .getByRole('button', {
        name: 'Organization Configuration (Shared GitHub Org)',
      })
      .click();

    const orgConfigView = page.getByTestId('organization-config-view');
    await expect(orgConfigView).toBeVisible();
    await expect(orgConfigView).toContainText(
      'GitHub Organization: @acme-sec-org'
    );

    // Trigger User-Delegated GitHub Repo Discovery
    await page.getByTestId('discover-org-repos-btn').click();
    await expect(page.getByTestId('org-config-status-banner')).toContainText(
      "delegated GitHub access token"
    );

    // Save Shared Organization Configuration
    await page.getByTestId('save-org-config-btn').click();
    await expect(page.getByTestId('org-config-status-banner')).toContainText(
      "Saved shared configuration for GitHub Organization 'acme-sec-org'"
    );

    // Verify switching to MEMBER role shows read-only banner while keeping view access
    await page.getByTestId('github-role-switcher').selectOption('MEMBER');
    await expect(page.getByTestId('member-readonly-banner')).toBeVisible();
    await page.getByTestId('github-role-switcher').selectOption('ORG_ADMIN');
  });

  test('filters SLA Breach Matrix and opens Finding Governance Drawer for Manual Org Copilot True-Risk & Waivers', async ({
    page,
  }) => {
    await page.goto('/');

    await expect(
      page.getByText('SLA Breach Matrix & Automated Remediation Tracker')
    ).toBeVisible();

    // Click on CVE-2023-36665 in the SLA Breach table to open Finding Governance Drawer
    await page.getByText('CVE-2023-36665').first().click();

    await expect(
      page.getByText('Vulnerability Triage, Copilot True-Risk & Waivers')
    ).toBeVisible();
    await expect(page.getByText('Risk Score Formula Breakdown')).toBeVisible();

    // Invoke Manual Org-Billed GitHub Copilot Analysis
    await page
      .getByRole('button', { name: 'Invoke Manual Copilot Analysis' })
      .click();
    await expect(page.getByText('pathsNotUsed:')).toBeVisible();
    await expect(page.getByText('pathNotExposed:')).toBeVisible();

    // Add an audit comment
    const commentInput = page.getByPlaceholder(
      'Add triage note or discussion comment...'
    );
    await commentInput.fill('Playwright E2E verified WAF rule active.');
    await page.getByRole('button', { name: 'Post Comment' }).click();
    await expect(
      page.getByText('Playwright E2E verified WAF rule active.')
    ).toBeVisible();

    await page.getByRole('button', { name: 'Close' }).click();
  });

  test('navigates to CVE-First View showing affected Products, Customers & Environments, and Repositories', async ({
    page,
  }) => {
    await page.goto('/');
    await page
      .getByRole('button', { name: 'CVE-First View (Products & Customers)' })
      .click();

    await expect(
      page.getByText(
        'CVE-First View — Affected Products, Customers & Repositories'
      )
    ).toBeVisible();
    await expect(page.getByText('CVE-2025-29775')).toBeVisible();
    await expect(
      page.getByText('Impacted Customers & Environments:').first()
    ).toBeVisible();
  });

  test('manages Customer Environment Deployments (Pinned Release Tag & Non-Prod 0.00 Mitigation rule) and generates 1 Consolidated Customer Comm', async ({
    page,
  }) => {
    await page.goto('/');

    // Open Customers & Environments tab
    await page
      .getByRole('button', { name: 'Customers & Environments Risk' })
      .click();

    await expect(
      page.getByText('Meridian Global Banking Corp')
    ).toBeVisible();
    await expect(
      page.getByText('Non-Prod Policy: 0.00 mitigation credit (entry point)')
    ).toBeVisible();

    // Click "Generate 1-Comm Customer Advisory" for Meridian Global Banking Corp
    await page
      .getByRole('button', { name: 'Generate 1-Comm Customer Advisory' })
      .first()
      .click();

    // Now on Customer Comms Studio tab
    await expect(
      page.getByText(
        'Consolidated Customer Comms Customisation (1 Comm per Customer)'
      )
    ).toBeVisible();

    await page
      .getByRole('button', { name: 'Send to Customer via Resend' })
      .click();

    await expect(
      page.getByText(/Consolidated Customer Comm dispatched via Resend/)
    ).toBeVisible();
  });
});
