# BlastSurface — Vulnerability Intelligence & Deterministic Patching Platform

**BlastSurface** is an automated vulnerability intelligence, contextual risk scoring, and deterministic remediation monorepo designed for Engineering Leads, DevOps, and Security Compliance Officers (ISO 27001 / Cyber Essentials Plus).

It acts as an autonomous security triage engineer: discovering organization repositories via a GitHub App, asynchronously ingesting and shredding SPDX SBOMs into a globally deduplicated dependency graph, enriching packages once globally against **OSV.dev**, **FIRST EPSS**, and **CISA KEV**, evaluating code reachability via **GitHub Organization Copilot**, rolling up risk across **Products** and **Customer Environments**, and automatically opening **Remediation Pull Requests** (or **Copilot-assigned GitHub Issues** when no auto-fix exists).

---

## Table of Contents

1. [Architecture & Monorepo Layout](#1-architecture--monorepo-layout)
2. [Domain Model: Products, Repos, Customers & Environments](#2-domain-model-products-repos-customers--environments)
3. [Risk Engine Formulas & Security Policy Rules](#3-risk-engine-formulas--security-policy-rules)
4. [Core Pipelines & Background Workers](#4-core-pipelines--background-workers)
5. [Getting Started (Developer Quickstart)](#5-getting-started-developer-quickstart)
6. [Environment Variables Reference](#6-environment-variables-reference)
7. [Backend REST API Reference](#7-backend-rest-api-reference)
8. [Testing & Verification](#8-testing--verification)

---

## 1. Architecture & Monorepo Layout

```text
BlastSurface/
├── ARCHITECTURE.md                  # Core stack, boundaries, and risk formula specification
├── PRODUCT_SPEC.md                  # Functional module and governance requirements
├── docs/
│   └── GITHUB_APP_SETUP.md          # Step-by-step GitHub App configuration & permissions guide
├── docker-compose.yml               # Local PostgreSQL 16 instance
├── package.json                     # Root workspace configuration (Node.js >= 24 ESM)
├── tsconfig.base.json               # Shared strict ESM TypeScript configuration
├── packages/
│   └── shared/                      # @blast-surface/shared
│       └── src/
│           ├── types.ts             # Shared DTOs, SPDX types, Product/Customer/Comms contracts
│           ├── scoring.ts           # Risk Score, Hosting Mitigation, Density & Routing formulas
│           └── scoring.test.ts      # Unit tests for all mathematical formulas & policies
├── backend/                         # @blast-surface/backend
│   ├── prisma/
│   │   └── schema.prisma            # PostgreSQL relational schema (GitHubOrgs, Products, Customers, CVEs, etc.)
│   └── src/
│       ├── auth/
│       │   ├── github-auth.ts       # GitHub App User-to-Server OAuth, AES-256-GCM delegated token & Org boundary
│       │   └── github-auth.test.ts  # Unit tests for PKCE, delegated user tokens, and Org boundary isolation
│       ├── db/store.ts              # Relational store + seeded multi-org/product/customer dataset
│       ├── patcher/
│       │   ├── version-resolver.ts  # Minimal non-vulnerable version resolver from OSV fix ranges
│       │   ├── comms-generator.ts   # Dual Comms Engine: Technical PR/Issue + 1-Comm-per-Customer
│       │   └── remediation-orchestrator.ts # Octokit Git DB branch/commit/PR & Issue workflow
│       ├── services/
│       │   ├── analytics-service.ts # Product rollups, Blast Radius, Velocity, Hotspots, SLA, CVE View
│       │   ├── copilot-analyzer.ts  # Org-billed GitHub Copilot True-Risk analyzer & cooldown guard
│       │   ├── resend-notifier.ts   # Timely email alerts & Customer Comms via Resend API
│       │   └── risk-evaluator.ts    # Continuous re-evaluation & Product/Customer score rollups
│       ├── workers/
│       │   ├── sbom-worker.ts       # Async-only GitHub SBOM poller & SPDX shredder
│       │   ├── threat-feeds-worker.ts # Global deduplicated OSV, EPSS & CISA KEV sync worker
│       │   └── retention-worker.ts  # Post-fix retention janitor (purges N months after fix)
│       ├── app.ts                   # Core BlastSurfaceEngine coordinator
│       ├── server.ts                # HTTP / Fastify REST API & GitHub webhook listener
│       ├── engine.test.ts           # End-to-end backend pipeline & worker integration tests
│       └── http-api.test.ts         # REST API & GitHub Organization boundary contract tests
└── frontend/                        # @blast-surface/frontend (React + Vite + Tailwind + ECharts)
    └── src/
        ├── api/client.ts            # Typed REST API client
        ├── components/
        │   ├── charts/              # Apache ECharts (BlastRadiusTreemap, VelocityAreaChart, HotspotScatterPlot)
        │   ├── SlaBreachMatrix.tsx  # Critical (14d) & High (30d) SLA Breach table & heatmap
        │   ├── CveExplorerView.tsx  # CVE-first view -> Products -> Customers -> Repositories
        │   ├── CustomersDeploymentsView.tsx # Customer Max Risk, Tag Pinning & Mitigations UI
        │   ├── CustomerCommsStudio.tsx      # 1-Comm-per-Customer non-technical advisory studio
        │   ├── AdminOnboardingWizard.tsx    # 4-Step First-Use Admin Onboarding Wizard (Org, Products, Repos, Envs)
        │   ├── OrganizationConfigView.tsx   # Shared GitHub Org Configuration & User-Delegated Repo Sync UI
        │   └── FindingGovernanceDrawer.tsx  # Copilot True-Risk trigger, Waivers & Comments drawer
        └── App.tsx                  # Product-first governance, GitHub Org Switcher & analytics shell
```

---

## 2. Domain Model: Products, Repos, Customers & Environments

```mermaid
erDiagram
    PRODUCT ||--o{ REPOSITORY : "rolls up (1..N)"
    PRODUCT ||--o{ CUSTOMER_PRODUCT_DEPLOYMENT : "deployed as"
    CUSTOMER ||--o{ CUSTOMER_PRODUCT_DEPLOYMENT : "subscribes to (1..N)"
    CUSTOMER ||--o{ CUSTOMER_COMM_RECORD : "receives 1 consolidated comm"
    REPOSITORY ||--o{ DEPENDENCY_MAP : "contains (latest or pinned tag)"
    PACKAGE ||--o{ DEPENDENCY_MAP : "deduplicated globally"
    PACKAGE ||--o{ PACKAGE_VULNERABILITY : "affected by"
    VULNERABILITY ||--o{ PACKAGE_VULNERABILITY : "enriched globally (OSV/EPSS/KEV)"
    REPOSITORY ||--o{ REPO_VULNERABILITY_FINDING : "tracks status & PR/Issue"
```

1. **Products Are the Top-Level Entity (`Product`)**:
   - A `Product` groups multiple GitHub `Repository` records into a single unified dependency graph, deduplicated vulnerability list, **Product Maximum Risk Score**, and **Product Risk Density**.
   - Defines `defaultMitigationConfig`, `adminEmails` (for Resend alerts), `lockfileStrategy`, `enableCopilotPatchAgent`, `copilotCooldownDays`, and `retentionMonthsAfterFix`.
2. **Customers & Multi-Environment Deployments (`Customer` & `CustomerProductDeployment`)**:
   - Customers can deploy **multiple Products** across **multiple Environments** (`PRODUCTION`, `STAGING`, `DEVELOPMENT`).
   - **Release Tracking (`LATEST` vs. `PINNED_TAG`)**: By default, Customer deployments track `LATEST` (`main`). However, any Customer Environment can be pinned to a specific Git release tag (e.g., `v2.4.0`), ensuring accurate vulnerability tracking if a customer is running an older release.
   - **Customer Risk Score**: Rolled up as the **Maximum Active Risk Score** across all of that Customer's deployed Products and Environments.

---

## 3. Risk Engine Formulas & Security Policy Rules

All scoring logic lives in [`packages/shared/src/scoring.ts`](file:///home/james/projects/BlastSurface/packages/shared/src/scoring.ts) and is shared between backend workers and frontend interfaces.

### 3.1 Threat Enrichment & Contextual Risk Score Formula

$$\text{Risk Score} = \text{clamp}_{[0, 10]}\Big((\text{CVSS Base} \times 0.4) + (\text{EPSS Probability} \times 3.0) + (\text{In CISA KEV} \ ? \ 3.0 : 0.0) - \text{Hosting Mitigation} - \text{AI Mitigation}\Big)$$

- **CVSS Base Component**: $\text{CVSS} \in [0.0, 10.0] \implies \text{max } 4.0$
- **FIRST EPSS Component**: $\text{EPSS} \in [0.000, 1.000] \implies \text{max } 3.0$
- **CISA KEV Component**: $+3.0$ if confirmed in CISA Known Exploited Vulnerabilities feed, else $0.0$.

### 3.2 Hosting Mitigation Factor & Non-Production Rule

> **Strict Security Policy Rule**: Non-production environments (`STAGING` and `DEVELOPMENT`) **always receive `0.00` Hosting Mitigation credit**, because non-production environments remain valid attacker entry points.

For `PRODUCTION` deployments, mitigations are inherited from the Product's `defaultMitigationConfig` (or overridden per Customer Environment) and capped at `2.50`:
- **Network Exposure**: `PUBLIC_INTERNET` (`0.0`), `INTERNAL_VPC_ONLY` (`0.8`), `AIRGAPPED_PRIVATE_SUBNET` (`1.2`)
- **Cloud Native Boundary Controls** (`AWS`, `GCP`, `AZURE`, `ON_PREM`): `PRIVATE_LINK_IAP` (`+0.3`), `VPC_SERVICE_CONTROLS` (`+0.3`), `EGRESS_FIREWALL_LOCKED` (`+0.25`), `IMDSV2_ENFORCED` (`+0.15`)
- **WAF Provider & Ruleset**: `CLOUDFLARE_ENTERPRISE` / `AKAMAI` (`+0.4`), `AWS_WAF_MANAGED` / `GCP_CLOUD_ARMOR` / `FASTLY` (`+0.35`), plus `+0.3` when managed OWASP/virtual-patching rulesets are active
- **Runtime Hardening**: `ZERO_TRUST_MTLS_GATE` (`+0.4`), `DISTROLESS_READONLY_ROOTFS` (`+0.2`), `SECCOMP_APPARMOR_ENFORCED` (`+0.15`)

### 3.3 Hotspot Calculation (Risk Density)

$$\text{Risk Density} = \frac{\sum \text{Active Risk Scores}}{\text{Total Dependencies}}$$

### 3.4 Critical Threshold & Deterministic Remediation Routing

Auto-remediation triggers when:

$$\text{Risk Score} \ge 7.0 \quad \text{OR} \quad \text{CISA\_KEV} == \text{true}$$

When triggered (and not under an active governance waiver):
- **Auto-Fix Available (`fixedVersion != null && !isComplexUpgrade`)**:
  - Resolves minimal non-vulnerable version from OSV fix range.
  - Creates branch `security/patch-{package}-{version}` off `main` via GitHub Git Database API.
  - Commits bumped `package.json` and opens a **Remediation Pull Request** with label `security-patch-automated`.
  - **Does not** open a duplicate GitHub Issue.
- **No Auto-Fix Available (`fixedVersion == null || isComplexUpgrade`)**:
  - Opens a **GitHub Issue** with full threat intelligence and mitigation guidance.
  - If `product.enableCopilotPatchAgent` is enabled, assigns `@copilot` to author a code-level fix or refactor.

---

## 4. Core Pipelines & Background Workers

### A. Async-Only GitHub SBOM Pipeline ([`sbom-worker.ts`](file:///home/james/projects/BlastSurface/backend/src/workers/sbom-worker.ts))
- The deprecated synchronous GitHub SBOM endpoint is **not** used.
- Calls `POST /repos/{owner}/{repo}/dependency-graph/sbom/generate-report` and polls `GET /repos/{owner}/{repo}/dependency-graph/sbom/fetch-report` until the SPDX JSON is complete.
- Shreds packages into globally deduplicated `Package` rows (`@@unique([ecosystem, name, version])`) and `DependencyMap` edges (`repositoryId, packageId, gitRef`), supporting both `"latest"` and pinned release tags (e.g., `"v2.4.0"`).

### B. Globally Deduplicated Threat Feeds & Continuous Re-Evaluation ([`threat-feeds-worker.ts`](file:///home/james/projects/BlastSurface/backend/src/workers/threat-feeds-worker.ts) & [`risk-evaluator.ts`](file:///home/james/projects/BlastSurface/backend/src/services/risk-evaluator.ts))
- **Minimal API Call Guarantee**: Queries **OSV.dev**, **FIRST EPSS** (daily delta), and **CISA KEV** (6-hour sync) **once globally** across unique package tuples and unique CVE IDs—never per-product or per-repo.
- **Continuous Re-Evaluation of Lower-Scored Findings**: Whenever a CVE's EPSS probability spikes, enters CISA KEV, or receives a new OSV fix range, all open lower-scored findings are automatically re-evaluated. Any finding that crosses `>= 7.0` or `CISA_KEV` immediately triggers deterministic patching and Resend admin email alerts.

### C. Org-Billed GitHub Copilot True-Risk Analyzer ([`copilot-analyzer.ts`](file:///home/james/projects/BlastSurface/backend/src/services/copilot-analyzer.ts))
- Uses the **GitHub Organization's Copilot entitlement** (`GET /orgs/{org}/copilot/billing`). If Copilot is not enabled for the org, throws `CopilotOrgNotEnabledError` (`422 COPILOT_ORG_NOT_ENABLED`).
- **Token Cost Guardrail**: Only executes when **manually triggered** by an engineer or after a configurable **long cooldown window** (default `30 days`), never on routine cron ticks.
- Produces a structured analysis document (`pathsNotUsed`, `unusedSymbols`, `pathNotExposed`, `exposureAnalysis`, `mitigatingFactors`, `aiRiskModifier`).

### D. Consolidated Customer Comms ("1 Comm per Customer") ([`comms-generator.ts`](file:///home/james/projects/BlastSurface/backend/src/patcher/comms-generator.ts))
- Generates **1 consolidated, non-technical customer security communication per Customer** across any selected set of Products.
- Automatically redacts internal GitHub repository names, branch names, and code paths.
- Focuses on affected Products & Environments (noting pinned release tags), plain-English business impact, customer-specific risk & mitigations, and editable placeholders for **Patch Timeline** and **Next Steps**.

### E. Post-Fix Data Retention Janitor ([`retention-worker.ts`](file:///home/james/projects/BlastSurface/backend/src/workers/retention-worker.ts))
- Automatically clears down `PATCHED` vulnerability findings and comments `N` months after `resolvedAt` (`product.retentionMonthsAfterFix`, default `6` months).

---

## 5. Getting Started (Developer Quickstart)

### Prerequisites
- **Node.js**: `>= 26.0.0` (supports native ESM & TypeScript execution)
- **PostgreSQL**: `17+` (optional for local dev; the backend includes a pre-seeded in-memory relational store out of the box)
- **GitHub App**: Follow the [GitHub App Setup Guide](file:///home/james/projects/BlastSurface/docs/GITHUB_APP_SETUP.md) to generate your client credentials, private key, and configure redirects.

### 1. Configure Environment
```bash
cp .env.example .env
export $(grep -v '^#' .env | xargs)
```

### 2. Optional: Start PostgreSQL via Docker Compose
```bash
docker compose up -d
npm run db:generate
npm run db:migrate
```

### 3. Run the Test Suite
```bash
npm test
```

### 4. Start the Backend & Frontend Development Servers
```bash
# Terminal 1: Start the Backend API Server on http://localhost:4000
npm run dev:backend

# Terminal 2: Start the Vite React Frontend on http://localhost:5173
npm run dev:frontend
```

---

## 6. Environment Variables Reference

| Variable | Description | Default |
| :--- | :--- | :--- |
| `DATABASE_URL` | PostgreSQL connection string for Prisma ORM (v7 configured via `backend/prisma.config.ts`) | `postgresql://blastsurface:...@localhost:5432/blastsurface` |
| `PORT` | Backend HTTP port | `4000` |
| `GITHUB_CLIENT_ID` | GitHub App Client ID for User-to-Server OAuth login (`https://github.com/login/oauth/authorize`) | `Iv1.blastsurface-github-app` |
| `GITHUB_CLIENT_SECRET` | GitHub App Client Secret for user token exchange | — |
| `GITHUB_OAUTH_REDIRECT_URI` | GitHub OAuth PKCE callback URL (proxied via Vite on port 5173 for local dev) | `http://localhost:5173/api/auth/github/callback` |
| `SESSION_SECRET` | HMAC-SHA256 & AES-256-GCM secret key used to sign sessions and encrypt delegated GitHub user tokens | — |
| `ENFORCE_STRICT_GITHUB_AUTH` | Require valid GitHub Bearer/Cookie session on all API calls (`true` in prod) | `false` |
| `GITHUB_APP_ID` | GitHub App ID for background worker installation authentication | — |
| `GITHUB_PRIVATE_KEY` | PEM-encoded RSA private key for GitHub App | — |
| `GITHUB_WEBHOOK_SECRET` | HMAC-SHA256 secret used to verify `X-Hub-Signature-256` on GitHub webhooks | `whsec_blastsurface_secret` |
| `RESEND_API_KEY` | Resend API key (`re_...`) for dispatching admin alerts & customer advisories | — |
| `RESEND_FROM_EMAIL` | Verified sender address in Resend | `security-alerts@blastsurface.io` |

---

## 7. Backend REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check |
| `GET` | `/api/auth/github/login` | Initiates GitHub App User-to-Server OAuth PKCE `S256` login (`scopes: read:org repo security_events`) |
| `POST` | `/api/auth/github/callback` | Validates OAuth `state` (CSRF) and PKCE, verifies GitHub Organization memberships, and issues an AES-256-GCM encrypted user token session |
| `GET` | `/api/auth/me` | Returns current authenticated GitHub user profile, active `orgLogin`, and verified GitHub Organization memberships & roles (`ORG_ADMIN`, `SECURITY_LEAD`, `MEMBER`) |
| `POST` | `/api/auth/switch-org` | Switches the user's active GitHub Organization boundary (verifying membership first) |
| `GET` | `/api/org-config` | Returns the shared **Organization Configuration** and discovered repositories for the active GitHub Organization |
| `PATCH` | `/api/org-config` | Updates the shared Organization Configuration (default admin emails, Resend address, Lockfile strategy, Copilot cooldown, SLA windows, and Post-Fix retention policy) |
| `POST` | `/api/org-config/discover-repos` | Uses the **logged-in user's delegated GitHub access token** to discover and sync repositories in the active GitHub Organization |
| `POST` | `/api/products` | Creates a new top-level Product inside the active GitHub Organization |
| `POST` | `/api/repositories/assign-product` | Onboards or assigns a GitHub Organization repository to a Product |
| `GET` | `/api/dashboard/overview?productId=` | Returns Product rollups, Customer risk summaries, Blast Radius, 12-week Velocity, Hotspots, SLA Breaches, CVE-first view, and Organization Config |
| `PATCH` | `/api/products/:id` | Update Product default mitigations, admin emails, lockfile strategy, Copilot cooldown, or retention months |
| `PATCH` | `/api/customer-deployments/:id` | Update Customer Environment deployment (`PRODUCTION`/`STAGING`/`DEVELOPMENT`, `LATEST` vs `PINNED_TAG`, mitigation overrides) |
| `POST` | `/api/customers/:id/consolidated-comm` | Generate (and optionally send via Resend) **1 consolidated non-technical customer advisory** across selected Products |
| `GET` | `/api/findings/:id` | Full finding breakdown, Copilot structured analysis doc, PR/Issue links, comments, and waivers |
| `POST` | `/api/findings/:id/analyze-copilot` | Manually invoke Org-Billed GitHub Copilot True-Risk reachability analysis |
| `POST` | `/api/findings/:id/remediate` | Trigger deterministic Octokit PR (`security-patch-automated`) or GitHub Issue (`@copilot`) workflow |
| `POST` | `/api/findings/:id/comments` | Add an engineering governance comment to a finding |
| `POST` | `/api/findings/:id/waivers` | Grant a time-bound risk waiver and recalculate Product/Customer risk rollups |
| `POST` | `/api/workers/sbom-scan` | Trigger async GitHub SBOM (`generate-report` -> `fetch-report`) ingestion for a repo & ref |
| `POST` | `/api/workers/sync-feeds` | Trigger global deduplicated OSV + EPSS + CISA KEV sync and continuous re-evaluation |
| `POST` | `/api/workers/retention-cleanup` | Run Post-Fix Retention Janitor to purge `PATCHED` findings older than `N` months |
| `POST` | `/api/webhooks/github` | GitHub `push` / `pull_request` webhook listener (HMAC-SHA256 `X-Hub-Signature-256` verified) |

---

## 8. Testing, Playwright E2E & CI Pipeline

### Unit, Security & API Contract Tests (`23 tests across 6 suites`)
```bash
npm run test:unit
```
- **[`packages/shared/src/scoring.test.ts`](file:///home/james/projects/BlastSurface/packages/shared/src/scoring.test.ts)**: Verifies the Risk Engine formula, `0.0` non-prod mitigation enforcement, Product default + Customer override resolution, Risk Density, Customer Max Risk Score, and PR-vs-Issue routing.
- **[`backend/src/auth/github-auth.test.ts`](file:///home/james/projects/BlastSurface/backend/src/auth/github-auth.test.ts)**: Verifies GitHub App User-to-Server OAuth PKCE `S256` challenge generation, callback CSRF state consumption, AES-256-GCM delegated user token encryption/decryption, GitHub Organization membership boundary isolation (`403 OrgBoundaryForbiddenError`), role enforcement (`ORG_ADMIN`/`SECURITY_LEAD` vs read-only `MEMBER`), and constant-time GitHub Webhook HMAC-SHA256 verification.
- **[`backend/src/patcher/version-resolver.test.ts`](file:///home/james/projects/BlastSurface/backend/src/patcher/version-resolver.test.ts)**: Verifies OSV minimal non-vulnerable version resolution and major breaking upgrade detection.
- **[`backend/src/patcher/comms-generator.test.ts`](file:///home/james/projects/BlastSurface/backend/src/patcher/comms-generator.test.ts)**: Verifies Technical PR/Issue Markdown and 1-per-Customer Consolidated Non-Technical Comms (ensuring internal repository names are never leaked).
- **[`backend/src/engine.test.ts`](file:///home/james/projects/BlastSurface/backend/src/engine.test.ts)**: Verifies async-only SBOM polling, global package/CVE deduplication, continuous re-evaluation escalating lower-scored findings on EPSS/KEV updates, Org Copilot entitlement checks & cooldowns, and `N`-month post-fix retention cleanup.
- **[`backend/src/http-api.test.ts`](file:///home/james/projects/BlastSurface/backend/src/http-api.test.ts)**: Verifies HTTP REST API contracts, security headers, shared Organization Configuration (`GET/PATCH /api/org-config`), user-delegated repo discovery (`POST /api/org-config/discover-repos`), GitHub Org boundary `403` enforcement, and webhook signature verification.

### Playwright End-to-End UI Tests
Configured in [`playwright.config.ts`](file:///home/james/projects/BlastSurface/playwright.config.ts) and [`e2e/blast-surface.spec.ts`](file:///home/james/projects/BlastSurface/e2e/blast-surface.spec.ts):
```bash
npm run test:e2e
```

### GitHub Actions CI & Docker Hub Publish Pipelines
- **[`.github/workflows/ci.yml`](file:///home/james/projects/BlastSurface/.github/workflows/ci.yml)**: Runs on `push` to `main` / `security/patch-*` and on `pull_request`:
  1. **`unit-and-security-tests`**: Provisions a PostgreSQL 17 service container and executes all 6 unit, GitHub Auth / Org boundary security, and API contract test suites on Node.js 26.
  2. **`playwright-e2e-ui`**: Installs Chromium, boots the backend and frontend servers, runs the Playwright E2E UI suite, and uploads HTML reports and failure traces.
  3. **`docker-distroless-build`**: Verifies both multi-stage Dockerfile targets (`app` on `gcr.io/distroless/nodejs26-debian13:nonroot` and `migrator` on `node:26-alpine`).
- **[`.github/workflows/docker-publish.yml`](file:///home/james/projects/BlastSurface/.github/workflows/docker-publish.yml)**: Multi-arch (`linux/amd64`, `linux/arm64/v8`) Docker Hub publishing workflow for `iammind/blast-surface` (`target: app`) and `iammind/blast-surface-migrator` (`target: migrator`).

---

## 9. Production Deployment via Komodo

For running and managing production instances of BlastSurface using **Komodo** (Git-linked or UI stacks):
- See [`deploy/komodo/README.md`](file:///home/james/projects/BlastSurface/deploy/komodo/README.md) for full setup instructions.
- Includes [`deploy/komodo/compose.yaml`](file:///home/james/projects/BlastSurface/deploy/komodo/compose.yaml), [`deploy/komodo/template.env`](file:///home/james/projects/BlastSurface/deploy/komodo/template.env), and [`deploy/komodo/stack.toml`](file:///home/james/projects/BlastSurface/deploy/komodo/stack.toml).
