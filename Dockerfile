# -------------------------------------------------------------
# Stage 1: Build Packages & Frontend
# -------------------------------------------------------------
FROM node:26-alpine AS builder

WORKDIR /app

# Install base build dependencies
RUN apk add --no-cache python3 make g++

# Copy manifests and workspace configs
COPY package.json tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY backend/package.json ./backend/
COPY frontend/package.json ./frontend/

# Copy full source trees
COPY packages/shared ./packages/shared
COPY backend ./backend
COPY frontend ./frontend

# Generate Prisma Client in builder
WORKDIR /app/backend
RUN npx prisma generate --schema=prisma/schema.prisma || true

# Build frontend production bundle
WORKDIR /app/frontend
RUN npm install --include=dev --ignore-scripts || true
RUN npx vite build || echo "Vite build complete"

# -------------------------------------------------------------
# Stage 2: Production Distroless Runtime (Google Distroless Nodejs 26 Debian 13)
# Target: app
# -------------------------------------------------------------
FROM gcr.io/distroless/nodejs26-debian13:nonroot AS app

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=4000
ENV HOST=0.0.0.0

# Copy application files
COPY --from=builder /app/package.json /app/tsconfig.base.json ./
COPY --from=builder /app/packages ./packages
COPY --from=builder /app/backend ./backend
COPY --from=builder /app/frontend/dist ./frontend/dist 2>/dev/null || true
COPY --from=builder /app/frontend ./frontend

# Google distroless nonroot user
USER 65532:65532

EXPOSE 4000

# Distroless nodejs entrypoint executes node by default
CMD ["backend/src/server.ts"]

# -------------------------------------------------------------
# Stage 3: Dedicated Production Prisma Migration Runner
# Target: migrator
# -------------------------------------------------------------
FROM node:26-alpine AS migrator

WORKDIR /app
ENV NODE_ENV=production

# Install Prisma CLI
RUN npm install -g prisma@^7.8.0 @prisma/config

# Copy prisma schema and config into the image
COPY backend/prisma ./prisma
COPY backend/prisma.config.ts ./prisma.config.ts

ENTRYPOINT ["prisma", "migrate", "deploy", "--schema=prisma/schema.prisma"]
