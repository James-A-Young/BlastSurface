# Product Specifications & Feature Requirements

## 1. Primary User Journey & Outcomes
- **Outcome:** Zero unmanaged critical vulnerabilities. The system acts as an automated triage engineer: detecting dependencies, evaluating exploit likelihood, and auto-submitting pull requests for high-confidence fixes without human intervention.
- **Audience:** Engineering Leads, DevOps, and Security Compliance Officers needing audit-ready vulnerability velocity tracking (ISO 27001 / Cyber Essentials Plus).

## 2. Core Functional Modules

### A. Ingestion & Catalog Service (`/backend`)
- **Repository Onboarding:** Discovers all organization repos via GitHub REST API. (use a github app), Once discovered allows the user to specify various aspecs about attack surface mitigrations that factor into the score
- **SBOM Pipeline:** Asynchronously calls `/dependency-graph/sbom/generate-report` and polls until the SPDX JSON is complete.
- **Deduplicated Dependency Graph:** Shreds the SBOM into normalized relational rows (`packages`, `repositories`, `dependency_map`). Re-scans occur daily via a cron worker or via GitHub `push` webhooks.

### B. Threat Enrichment Engine
- **Data Ingestion:**
  - Queries OSV.dev REST API per package/version tuple for known CVE IDs.
  - Pulls daily delta from FIRST EPSS API to store current exploit probabilities (`0.000` to `1.000`).
  - Syncs the CISA Known Exploited Vulnerabilities (KEV) JSON feed every 6 hours.
- **Scoring Pipeline:**
  - `Risk Score = (CVSS * 0.4) + (EPSS * 3.0) + (CISA_KEV ? 3.0 : 0.0) - Hosting_Mitigation`
  - analyses the repo using github copilot to detect "true" risk
  - Hotspot Calculation: `Risk Density = Sum(Active Risk Scores) / Total Repo Dependencies`.

### C. Deterministic Patching & Comms Engine
- **Threshold Gate:** Trigger auto-remediation if `Risk Score >= 7.0` OR `CISA_KEV == true`.
- **Git Automation via Octokit (GitHub REST API):**
  1. Determine the minimal non-vulnerable version from the OSV fix range.
  2. Fork/branch: Create `security/patch-{package}-{version}` off `main`.
  3. Bump version in `package.json` (and `package-lock.json` via headless runner if available).
  4. Generate Comms: Produce a structured Markdown body outlining:
     - Executive summary of the vulnerability and attack vector.
     - Confirmation of whether wild exploitation is confirmed (CISA KEV / EPSS).
     - recommended mitigations
     - Automated test results and release notes.
  5. Open Pull Request with label `security-patch-automated`.

### D. Governance & Analytics Frontend (`/frontend`)
- **Package Blast Radius (Treemap/Network):** Visualizes packages with highest cross-repo dependency count, color-coded by max vulnerability severity.
- **Vulnerability Velocity (Stacked Area Chart):** Rolling 12-week chart tracking *New Discovered* vs. *Patched/Resolved* CVEs.
- **Repository Hotspots (Scatter Plot):** X-axis: Days since scan / commit; Y-axis: Risk Density; Bubble radius: Total dependency count.
- **SLA Breach Matrix:** Table/Heatmap highlighting unpatched CVEs older than SLA thresholds (Critical: 14 days; High: 30 days).
- **Ignore and comments** Track discussions and waviers against issues
- **CVE Veiw** CVE fist view shows all affected products / repos (products can be groups of repos)

### D. Product Model
- **Products are the top level:** Products can contain multiple repos and screens roll up repo dependencies into a single graph and set of vulnerabilities and scores; customers may have more than one product.
- **Customers and environments:** Products can be deployed to multiple customers and environments; each customer has its own risk score (Maximum Active Risk Score across deployed Products & Environments, with `0.00` mitigation credit for non-production environments).
- **Comms customisation:** Proposed comms are generatable for any customer and set of products — **1 consolidated comm per customer**.

### E. GitHub Login, Delegated User Access, Shared Org Configuration & Admin Onboarding
- **GitHub App User-to-Server Login (Reusing the GitHub App):** Users sign in with their GitHub account via PKCE OAuth (`read:org repo security_events`) built into the installed GitHub App.
- **Delegated User Access in the UI:** While logged into the UI, interactive operations (discovering & onboarding repositories in the GitHub Organization, triggering manual SBOM scans, running manual GitHub Copilot True-Risk evaluations, and triggering Remediation PRs/Issues) use the logged-in user's delegated GitHub access token.
- **Role-Based Access Within the GitHub Organization Boundary:**
  - **Anyone in the GitHub Org (`ORG_ADMIN`, `SECURITY_LEAD`, `MEMBER`)** can view dashboards, Product rollups, CVE-first exposure, Customer risk scores, and Organization Configuration.
  - **GitHub Org Owners (`ORG_ADMIN`) and Security Managers (`SECURITY_LEAD`)** can configure shared settings, onboard Products/Repos/Customers, and trigger scans/remediations.
- **First-Use Admin Onboarding Wizard (`AdminOnboardingWizard.tsx`):** On first login to an un-onboarded GitHub Organization (or on demand), a guided 4-step setup wizard walks the Admin/Security Manager through configuring shared Org policies, creating top-level Products & default mitigations, discovering & mapping GitHub repositories using their delegated GitHub access, and configuring Customers & multi-environment deployments (`PRODUCTION` / `STAGING` / `DEVELOPMENT`, `LATEST` vs `PINNED_TAG`).  