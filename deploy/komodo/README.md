# BlastSurface — Production Deployment via Komodo

This directory contains the production infrastructure template and deployment guide for managing **BlastSurface** on a server/cluster managed by [Komodo](https://komodo.run/) (Komodo Core & Periphery).

---

## 1. Directory Structure

```text
deploy/komodo/
├── compose.yaml       # Production Docker Compose stack specification (PostgreSQL 17 + Distroless App)
├── template.env       # Production environment variable template (Secrets & OIDC)
├── stack.toml         # Komodo declarative Stack resource specification
└── README.md          # Step-by-step setup and operational runbook
```

---

## 2. Prerequisites

1. **Komodo Setup**: A running Komodo Core instance with at least one connected Periphery agent/node.
2. **GitHub App (User-to-Server Login + Installation)**:
   - Installed on your target GitHub Organization(s) with repository contents (`Read & write`), pull requests (`Read & write`), issues (`Read & write`), organization members (`Read-only`), and dependency graph / SBOM permissions.
   - User authorization callback URL configured as `https://blastsurface.yourdomain.com/api/auth/github/callback` (`GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`).
   - Private key generated (`.pem`) and Webhook Secret configured.
3. **Resend API Key**: Verified sending domain on [Resend](https://resend.com).
4. **Container Registry**: Docker Hub (`iammind/blast-surface` & `iammind/blast-surface-migrator`) or private registry where your production images are published.

---

## 3. Deployment Options in Komodo

You can manage this stack in Komodo using either **Git-linked Stack (Recommended for GitOps)** or **Direct Stack Definition in Komodo UI**.

### Option A: GitOps Config Repo (Recommended)
1. Create a dedicated configuration repository (e.g., `github.com/your-org/blastsurface-infra`).
2. Copy `compose.yaml` and `stack.toml` into that repository.
3. In Komodo UI:
   - Go to **Stacks** -> **Add Stack**.
   - Select **From Git Repository**.
   - Link your `blastsurface-infra` repo, select branch `main`, and point file path to `compose.yaml`.
   - Under **Environment**, paste your secrets based on `template.env`.
   - Set **Auto Update** to `true` (or configure the webhook URL in your CI).

### Option B: Direct Komodo Stack
1. In Komodo UI, navigate to **Stacks** -> **Add Stack**.
2. Name: `blastsurface-prod`.
3. Choose your target Periphery server/node.
4. In the Compose editor, paste the contents of `deploy/komodo/compose.yaml`.
5. In the **Environment** tab, populate the required variables from `template.env`.
6. Click **Deploy Stack**.

---

## 4. GitHub App User-to-Server Login & Organization Boundary Runbook

Ensure your `template.env` matches your GitHub App settings:

1. **Callback URL**:
   - `https://blastsurface.yourdomain.com/api/auth/github/callback`
2. **Delegated User Permissions / Scopes**:
   - `read:org`, `repo`, `security_events`
3. **GitHub Organization Boundary & Roles**:
   - The GitHub Organization (`orgLogin`) acts as the shared configuration and data boundary—all authenticated members of a GitHub Organization see and share the same Products, Repositories, Customer Deployments, and Organization Configuration.
   - `ORG_ADMIN` (GitHub Org Owner) and `SECURITY_LEAD` (GitHub Security Manager) can modify shared Organization Configuration, approve waivers, and trigger remediation PRs/Issues using their delegated GitHub access token.
   - `MEMBER` (standard GitHub Org Member) has read and comment access.

---

## 5. Reverse Proxy & SSL (Traefik / Nginx / Caddy)

If using a shared reverse proxy container managed by Komodo (e.g. Traefik or Caddy):
1. In `compose.yaml`, set `REVERSE_PROXY_NETWORK` to your proxy network (e.g. `reverse-proxy`).
2. Add proxy labels to `blastsurface-app` (example Traefik labels):
   ```yaml
   labels:
     - "traefik.enable=true"
     - "traefik.http.routers.blastsurface.rule=Host(`blastsurface.yourdomain.com`)"
     - "traefik.http.routers.blastsurface.entrypoints=websecure"
     - "traefik.http.routers.blastsurface.tls.certresolver=letsencrypt"
     - "traefik.http.services.blastsurface.loadbalancer.server.port=4000"
   ```

---

## 6. Database Migrations & Health Checks

Because the production runtime container (`blastsurface-app`) runs on **Google Distroless** (which intentionally strips `/bin/sh`, package managers, and interactive CLI shells for maximum zero-trust security), running `docker exec -it ... npx prisma` directly inside the app container will fail with `OCI runtime exec failed: exec: "sh": executable file not found`.

To solve this cleanly and idiomatically in Komodo, we provide two supported patterns:

### Option A: Automatic Migration Service in Compose (Recommended)
`deploy/komodo/compose.yaml` uses a dedicated pre-built migration runner image (`blastsurface-migrate`):
```yaml
blastsurface-migrate:
  image: ${MIGRATE_IMAGE:-ghcr.io/your-org/blastsurface-migrate:latest}
  restart: "no"
  depends_on:
    blastsurface-db:
      condition: service_healthy
  environment:
    DATABASE_URL: postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@blastsurface-db:5432/${POSTGRES_DB}?schema=public
```
The `blastsurface-app` container defines:
```yaml
depends_on:
  blastsurface-migrate:
    condition: service_completed_successfully
```
Whenever Komodo deploys or updates the stack, the migration container boots, applies pending migrations to PostgreSQL 17, exits cleanly with code `0`, and allows the distroless `blastsurface-app` container to start.

### Option B: Running Migrations from Komodo / Host Terminal
If you prefer running migrations on demand from your host machine:
```bash
docker run --rm \
  --network blastsurface-internal \
  -e DATABASE_URL="postgresql://blastsurface:<PASSWORD>@blastsurface-prod-db:5432/blastsurface?schema=public" \
  ghcr.io/your-org/blastsurface-migrate:latest
```
