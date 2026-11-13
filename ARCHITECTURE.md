# Vulnerability Intelligence & Patching Platform (Monorepo)

## Core Stack
- Backend: Node.js (v26), Fastify, TypeScript, Prisma ORM (v7), PostgreSQL (v17), ESM modules
- Frontend: React, Vite, TypeScript, Tailwind CSS, Apache ECharts
- Authentication & Multi-Tenant Boundary:
  - **GitHub App User-to-Server OAuth Login** (`read:org repo security_events` with PKCE `S256` & AES-256-GCM encrypted user token session)
  - **Delegated User Access in the UI**: Interactive actions in the UI (discovering org repositories, manual SBOM scans, manual Copilot True-Risk evaluations, and remediation PRs/Issues) execute using the logged-in user's GitHub access token; background cron workers use the GitHub App installation token.
  - **GitHub Organization Boundary**: All configuration, Products, Repositories, Customer Deployments, Waivers, and Policies are scoped to a `GitHubOrganization` (`orgLogin`) and shared across all authenticated members of that GitHub Organization, while `Package` and `Vulnerability` records remain globally deduplicated across the platform.
- External APIs:
  - GitHub REST API: Dependency Graph SBOM (`/repos/{owner}/{repo}/dependency-graph/sbom/generate-report` and `fetch-report`)
  - Vulnerability Feeds: OSV.dev REST API, FIRST EPSS API, CISA KEV JSON feed
  - Patching: GitHub Git Database / Pull Requests API (Create branch, commit bump, open PR)
  - Notifications: Resend Email API (Admin alerts & 1-per-Customer Consolidated Security Advisories)

## Folder Boundaries
- `/backend`: Fastify API, ingestion workers, database schemas, and GitHub webhook listeners.
- `/frontend`: React/Vite dashboard (Blast Radius Treemap, Velocity Area Chart, Hotspot Scatter Plot).
- `/packages/shared`: Shared TypeScript types and risk scoring interfaces.

## Risk Engine Formula
Risk Score = (CVSS Base * 0.4) + (EPSS Probability * 3.0) + (In CISA KEV ? 3.0 : 0.0) - (Hosting Mitigation Factor)
- Critical Threshold: Score >= 7.0 OR (In CISA KEV == true).
- Trigger Action: Open GitHub Issue, create branch with bumped package.json, open Remediation PR.