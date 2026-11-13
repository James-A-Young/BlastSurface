# GitHub App Setup & Permissions Guide for BlastSurface

This guide details the step-by-step process of creating, configuring, and installing the **GitHub App** required by **BlastSurface** for both local development and production environments.

BlastSurface reuses a single GitHub App for two purposes:
1. **Interactive User Authentication & Delegated Operations:** Engineers and Security Leads log into BlastSurface via the GitHub App (OAuth User-to-Server). Operations performed in the UI (discovering org repos, triggering on-demand SBOM scans, running Copilot True-Risk reachability analyses, opening patch PRs) use the logged-in user's delegated GitHub access token.
2. **Background Automation & Feed Workers:** Routine background jobs (daily scheduled SBOM reconciliation, threat feed delta syncs, and automated retention cleanup) use the GitHub App installation token.

---

## 1. Create the GitHub App

1. Navigate to your target GitHub Organization (or personal account):
   * **GitHub Organization > Settings > Developer Settings > GitHub Apps > New GitHub App**
   * *(Personal account alternative: **Settings > Developer Settings > GitHub Apps > New GitHub App**)*.

---

## 2. Basic Configuration & Redirects

Under **General Settings**, populate the following fields:

| Field | Local Development | Production |
| :--- | :--- | :--- |
| **GitHub App name** | `BlastSurface (Local)` or custom name | `BlastSurface` |
| **Homepage URL** | `http://localhost:5173` | `https://blastsurface.yourdomain.com` |
| **User authorization callback URL** | `http://localhost:5173/api/auth/github/callback` | `https://blastsurface.yourdomain.com/api/auth/github/callback` |
| **Setup URL (Redirect after install)** | `http://localhost:5173` | `https://blastsurface.yourdomain.com` |
| **Request user authorization (OAuth) during installation** | ☑ **Checked** | ☑ **Checked** |

### User-to-Server Token Expiration & Refresh Token Support
Under **Optional Features** (or **User-to-server token expiration** in GitHub App settings):
- ☑ **Expire user authorization tokens**: **Checked (Recommended)**
- **How it works in BlastSurface:**
  - When enabled, GitHub returns an `access_token` (8-hour TTL) alongside a `refresh_token` (6-month TTL).
  - BlastSurface encrypts the refresh token using AES-256-GCM and stores it in the signed session token envelope.
  - The backend automatically detects when the access token is expiring and uses the refresh token (`grant_type: refresh_token`) to rotate both the access token and the refresh token seamlessly.
  - If the refresh token has expired or been revoked, BlastSurface immediately clears the session and prompts the user with an interactive re-authentication dialog.

> **Note on Local Development Port:** The frontend Vite dev server runs on port `5173` and proxies `/api` to the backend Node server on port `4000`. Using `http://localhost:5173/api/auth/github/callback` ensures browser session cookies (`bs_session`) are set on the active origin without cross-origin or redirect issues.

---

## 3. Webhook Configuration

* **Webhook Active**:
  * **Local Development:** Uncheck if testing UI/API only. If testing webhooks locally, keep checked and provide a tunnel URL (e.g., via [smee.io](https://smee.io) or ngrok forwarding to `http://localhost:4000/api/webhooks/github`).
  * **Production:** Keep checked and set to `https://blastsurface.yourdomain.com/api/webhooks/github`.
* **Webhook secret**:
  * Generate a strong random secret string (e.g. `whsec_blastsurface_secret`) and assign it to `GITHUB_WEBHOOK_SECRET` in your `.env`.

---

## 4. Permissions Matrix

Configure the permissions below in the GitHub App interface:

### A. Repository Permissions

| Permission | Setting | Purpose in BlastSurface |
| :--- | :--- | :--- |
| **Contents** | **Read and write** | Read repository manifests (`package.json`), commit patched dependencies, and create remediation branches (`security/patch-...`). Also grants access to async SPDX SBOM endpoints (`/dependency-graph/sbom/...`). |
| **Pull requests** | **Read and write** | Create automated Remediation Pull Requests with labels (`security-patch-automated`). |
| **Issues** | **Read and write** | Open GitHub Issues and assign `@copilot` when no automated fix exists or the upgrade is breaking. |
| **Metadata** | **Read-only** | *Mandatory* — used to search repositories and inspect collaborator access. |
| **Dependabot alerts** | **Read-only** *(Optional)* | Inspect and correlate existing repository security alerts. |
| **Repository security advisories** | **Read-only** *(Optional)* | Correlate internal security advisory advisories. |

*(All other repository permissions should remain set to **No access**)*.

### B. Organization Permissions

| Permission | Setting | Purpose in BlastSurface |
| :--- | :--- | :--- |
| **Members** | **Read-only** | **Crucial:** Verifies GitHub Organization membership and maps user roles (`admin` -> `ORG_ADMIN`, `security_manager` -> `SECURITY_LEAD`, standard member -> `MEMBER`). |
| **Administration** | **Read-only** | Inspect organization metadata and verify organization billing settings. |
| **Copilot Requests** | **Read-only** *(or Read & write)* | Enables GitHub Copilot True-Risk reachability analysis billed to the organization. |
| **Plan** | **Read-only** *(Optional)* | Inspect organization tier/plan info. |

*(All other organization permissions should remain set to **No access**)*.

### C. Account / User Permissions

These permissions are requested during the OAuth login flow:

| Permission | Setting | Purpose in BlastSurface |
| :--- | :--- | :--- |
| **Email addresses** | **Read-only** | Retrieve the user's verified primary email address for session tracking and notification delivery. |
| **Profile** | **Read-only** | Retrieve the user's name and avatar for display in the header badge. |

*(All other account permissions should remain set to **No access**)*.

---

## 5. Webhook Event Subscriptions

Under **Subscribe to events**, select:
- ☑ **Push** (Triggers SBOM re-evaluation on new commits)
- ☑ **Pull request** (Monitors merged/closed patch PRs)
- ☑ **Release** (Detects new Git release tags for customer environment tag pinning)
- ☑ **Security advisory** (Notifies platform of new CVEs affecting the catalog)

---

## 6. Installation Scope

Under **Where can this GitHub App be installed?**:
* Choose **"Only on this account"** if managing internal repositories for a single organization/user.
* Choose **"Any account"** if deploying across multiple GitHub organizations.

Click **Create GitHub App**.

---

## 7. Secrets & Installation Setup

Once created:
1. **App ID & Client ID**: Copy the numeric **App ID** and the **Client ID** (e.g., `Iv1...`).
2. **Client Secret**: Click **Generate a new client secret** and copy the secret immediately.
3. **Private Key**: Under **Private keys**, click **Generate a private key**. A `.pem` file will download.
4. **Install App**:
   * Navigate to **Install App** in the left menu.
   * Click **Install** next to your target GitHub Organization.
   * Select **All repositories** (or choose specific repositories to manage).
   * Note the numeric **Installation ID** in the address bar:
     `https://github.com/organizations/<org>/settings/installations/<INSTALLATION_ID>`

---

## 8. Environment File Configuration

Populate your `.env` file with the generated credentials:

```env
# GitHub App OAuth & Delegated User Access
GITHUB_CLIENT_ID="Iv1.xxxxxxxxxxxx"
GITHUB_CLIENT_SECRET="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
GITHUB_OAUTH_REDIRECT_URI="http://localhost:5173/api/auth/github/callback"
SESSION_SECRET="your-64-character-cryptographically-secure-hmac-key"
ENFORCE_STRICT_GITHUB_AUTH="false"

# GitHub App Installation & Target Organization
GITHUB_APP_ID="123456"
GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
GITHUB_WEBHOOK_SECRET="whsec_blastsurface_secret"
```

*(Note: Replace literal line breaks in the RSA private key with `\n` when setting as a single line in `.env`)*.
