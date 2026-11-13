-- CreateEnum
CREATE TYPE "DeploymentEnvironment" AS ENUM ('PRODUCTION', 'STAGING', 'DEVELOPMENT');

-- CreateEnum
CREATE TYPE "DeploymentTrackingMode" AS ENUM ('LATEST', 'PINNED_TAG');

-- CreateEnum
CREATE TYPE "CustomerTier" AS ENUM ('ENTERPRISE', 'STRATEGIC', 'GROWTH');

-- CreateEnum
CREATE TYPE "LockfilePatchStrategy" AS ENUM ('GIT_DB_PACKAGE_JSON_ONLY', 'RUNNER_LOCKFILE_SYNC', 'COPILOT_AGENT_ISSUE');

-- CreateEnum
CREATE TYPE "SbomReportStatus" AS ENUM ('IDLE', 'GENERATING', 'COMPLETE', 'FAILED');

-- CreateEnum
CREATE TYPE "FindingStatus" AS ENUM ('OPEN', 'PR_OPENED', 'ISSUE_OPENED', 'PATCHED', 'WAIVED');

-- CreateEnum
CREATE TYPE "NotificationEventType" AS ENUM ('NEW_VULNERABILITY', 'THRESHOLD_ESCALATION', 'REMEDIATION_PR_OPENED', 'REMEDIATION_ISSUE_OPENED', 'SLA_BREACH_ALERT', 'CUSTOMER_CONSOLIDATED_COMM');

-- CreateEnum
CREATE TYPE "EntraUserRole" AS ENUM ('ADMIN', 'SECURITY_LEAD', 'AUDITOR');

-- CreateTable
CREATE TABLE "EntraOidcSession" (
    "id" TEXT NOT NULL,
    "oid" TEXT NOT NULL,
    "sub" TEXT NOT NULL,
    "tid" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "roles" "EntraUserRole"[],
    "issuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "EntraOidcSession_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Product" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "description" TEXT,
    "adminEmails" TEXT[],
    "defaultMitigationConfig" JSONB NOT NULL,
    "defaultMitigationScore" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "lockfileStrategy" "LockfilePatchStrategy" NOT NULL DEFAULT 'GIT_DB_PACKAGE_JSON_ONLY',
    "enableCopilotPatchAgent" BOOLEAN NOT NULL DEFAULT true,
    "copilotCooldownDays" INTEGER NOT NULL DEFAULT 30,
    "retentionMonthsAfterFix" INTEGER NOT NULL DEFAULT 6,
    "maxRiskScore" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "riskDensity" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "totalDeduplicatedPackages" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Product_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Repository" (
    "id" TEXT NOT NULL,
    "githubId" INTEGER NOT NULL,
    "owner" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "defaultBranch" TEXT NOT NULL DEFAULT 'main',
    "availableTags" TEXT[],
    "productId" TEXT NOT NULL,
    "totalDependencies" INTEGER NOT NULL DEFAULT 0,
    "riskDensity" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "sbomReportStatus" "SbomReportStatus" NOT NULL DEFAULT 'IDLE',
    "sbomReportId" TEXT,
    "lastScannedAt" TIMESTAMP(3),
    "lastCommitAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Repository_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Customer" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "tier" "CustomerTier" NOT NULL DEFAULT 'ENTERPRISE',
    "contactEmails" TEXT[],
    "maxRiskScore" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "riskDensity" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "activeFindingCount" INTEGER NOT NULL DEFAULT 0,
    "criticalFindingCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Customer_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "CustomerProductDeployment" (
    "id" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "productId" TEXT NOT NULL,
    "environment" "DeploymentEnvironment" NOT NULL DEFAULT 'PRODUCTION',
    "trackingMode" "DeploymentTrackingMode" NOT NULL DEFAULT 'LATEST',
    "pinnedReleaseTag" TEXT,
    "useProductDefaultMitigations" BOOLEAN NOT NULL DEFAULT true,
    "hostingMitigationConfig" JSONB NOT NULL,
    "effectiveMitigationScore" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "maxRiskScore" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "riskDensity" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "CustomerProductDeployment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Package" (
    "id" TEXT NOT NULL,
    "ecosystem" TEXT NOT NULL DEFAULT 'npm',
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "purl" TEXT NOT NULL,
    "lastOsvSyncedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Package_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DependencyMap" (
    "id" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "packageId" TEXT NOT NULL,
    "gitRef" TEXT NOT NULL DEFAULT 'latest',
    "isDirect" BOOLEAN NOT NULL DEFAULT true,
    "manifestPath" TEXT NOT NULL DEFAULT 'package.json',
    "discoveredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DependencyMap_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Vulnerability" (
    "id" TEXT NOT NULL,
    "aliases" TEXT[],
    "summary" TEXT NOT NULL,
    "details" TEXT NOT NULL,
    "cvssBaseScore" DOUBLE PRECISION NOT NULL,
    "attackVector" TEXT NOT NULL DEFAULT 'NETWORK',
    "epssProbability" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "epssPercentile" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "inCisaKev" BOOLEAN NOT NULL DEFAULT false,
    "kevDateAdded" TIMESTAMP(3),
    "publishedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastEnrichedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Vulnerability_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "PackageVulnerability" (
    "id" TEXT NOT NULL,
    "packageId" TEXT NOT NULL,
    "vulnerabilityId" TEXT NOT NULL,
    "fixedVersion" TEXT,
    "isComplexUpgrade" BOOLEAN NOT NULL DEFAULT false,
    "osvRangeJson" JSONB,

    CONSTRAINT "PackageVulnerability_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RepoVulnerabilityFinding" (
    "id" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "packageId" TEXT NOT NULL,
    "vulnerabilityId" TEXT NOT NULL,
    "gitRef" TEXT NOT NULL DEFAULT 'latest',
    "riskScore" DOUBLE PRECISION NOT NULL,
    "baseFormulaScore" DOUBLE PRECISION NOT NULL,
    "hostingMitigationApplied" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "aiMitigationApplied" DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    "copilotAnalysisDoc" JSONB,
    "lastCopilotEvaluatedAt" TIMESTAMP(3),
    "status" "FindingStatus" NOT NULL DEFAULT 'OPEN',
    "remediationPrNumber" INTEGER,
    "remediationPrUrl" TEXT,
    "remediationBranch" TEXT,
    "remediationIssueNumber" INTEGER,
    "remediationIssueUrl" TEXT,
    "copilotAssignedToIssue" BOOLEAN NOT NULL DEFAULT false,
    "discoveredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolvedAt" TIMESTAMP(3),
    "slaDueAt" TIMESTAMP(3) NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "RepoVulnerabilityFinding_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "FindingComment" (
    "id" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "author" TEXT NOT NULL,
    "body" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "FindingComment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "FindingWaiver" (
    "id" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "approvedBy" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "active" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "FindingWaiver_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "CustomerCommRecord" (
    "id" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "selectedProductIds" TEXT[],
    "customerMaxRiskScore" DOUBLE PRECISION NOT NULL,
    "subject" TEXT NOT NULL,
    "markdownBody" TEXT NOT NULL,
    "placeholdersJson" JSONB NOT NULL,
    "generatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "sentAt" TIMESTAMP(3),
    "resendEmailId" TEXT,

    CONSTRAINT "CustomerCommRecord_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "NotificationLog" (
    "id" TEXT NOT NULL,
    "productId" TEXT,
    "customerId" TEXT,
    "findingId" TEXT,
    "eventType" "NotificationEventType" NOT NULL,
    "recipients" TEXT[],
    "subject" TEXT NOT NULL,
    "resendEmailId" TEXT NOT NULL,
    "deliveredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "NotificationLog_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "EntraOidcSession_oid_idx" ON "EntraOidcSession"("oid");

-- CreateIndex
CREATE INDEX "EntraOidcSession_email_idx" ON "EntraOidcSession"("email");

-- CreateIndex
CREATE UNIQUE INDEX "Product_slug_key" ON "Product"("slug");

-- CreateIndex
CREATE UNIQUE INDEX "Repository_githubId_key" ON "Repository"("githubId");

-- CreateIndex
CREATE INDEX "Repository_productId_idx" ON "Repository"("productId");

-- CreateIndex
CREATE UNIQUE INDEX "Repository_owner_name_key" ON "Repository"("owner", "name");

-- CreateIndex
CREATE UNIQUE INDEX "Customer_slug_key" ON "Customer"("slug");

-- CreateIndex
CREATE INDEX "CustomerProductDeployment_productId_idx" ON "CustomerProductDeployment"("productId");

-- CreateIndex
CREATE UNIQUE INDEX "CustomerProductDeployment_customerId_productId_environment_key" ON "CustomerProductDeployment"("customerId", "productId", "environment");

-- CreateIndex
CREATE UNIQUE INDEX "Package_purl_key" ON "Package"("purl");

-- CreateIndex
CREATE INDEX "Package_name_idx" ON "Package"("name");

-- CreateIndex
CREATE UNIQUE INDEX "Package_ecosystem_name_version_key" ON "Package"("ecosystem", "name", "version");

-- CreateIndex
CREATE INDEX "DependencyMap_packageId_idx" ON "DependencyMap"("packageId");

-- CreateIndex
CREATE UNIQUE INDEX "DependencyMap_repositoryId_packageId_gitRef_key" ON "DependencyMap"("repositoryId", "packageId", "gitRef");

-- CreateIndex
CREATE INDEX "Vulnerability_inCisaKev_idx" ON "Vulnerability"("inCisaKev");

-- CreateIndex
CREATE INDEX "Vulnerability_epssProbability_idx" ON "Vulnerability"("epssProbability");

-- CreateIndex
CREATE INDEX "PackageVulnerability_vulnerabilityId_idx" ON "PackageVulnerability"("vulnerabilityId");

-- CreateIndex
CREATE UNIQUE INDEX "PackageVulnerability_packageId_vulnerabilityId_key" ON "PackageVulnerability"("packageId", "vulnerabilityId");

-- CreateIndex
CREATE INDEX "RepoVulnerabilityFinding_status_riskScore_idx" ON "RepoVulnerabilityFinding"("status", "riskScore");

-- CreateIndex
CREATE INDEX "RepoVulnerabilityFinding_vulnerabilityId_idx" ON "RepoVulnerabilityFinding"("vulnerabilityId");

-- CreateIndex
CREATE INDEX "RepoVulnerabilityFinding_resolvedAt_idx" ON "RepoVulnerabilityFinding"("resolvedAt");

-- CreateIndex
CREATE UNIQUE INDEX "RepoVulnerabilityFinding_repositoryId_packageId_vulnerabili_key" ON "RepoVulnerabilityFinding"("repositoryId", "packageId", "vulnerabilityId", "gitRef");

-- CreateIndex
CREATE INDEX "FindingComment_findingId_idx" ON "FindingComment"("findingId");

-- CreateIndex
CREATE INDEX "FindingWaiver_findingId_active_idx" ON "FindingWaiver"("findingId", "active");

-- CreateIndex
CREATE INDEX "CustomerCommRecord_customerId_idx" ON "CustomerCommRecord"("customerId");

-- CreateIndex
CREATE INDEX "NotificationLog_productId_eventType_idx" ON "NotificationLog"("productId", "eventType");

-- AddForeignKey
ALTER TABLE "Repository" ADD CONSTRAINT "Repository_productId_fkey" FOREIGN KEY ("productId") REFERENCES "Product"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CustomerProductDeployment" ADD CONSTRAINT "CustomerProductDeployment_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CustomerProductDeployment" ADD CONSTRAINT "CustomerProductDeployment_productId_fkey" FOREIGN KEY ("productId") REFERENCES "Product"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DependencyMap" ADD CONSTRAINT "DependencyMap_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DependencyMap" ADD CONSTRAINT "DependencyMap_packageId_fkey" FOREIGN KEY ("packageId") REFERENCES "Package"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PackageVulnerability" ADD CONSTRAINT "PackageVulnerability_packageId_fkey" FOREIGN KEY ("packageId") REFERENCES "Package"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PackageVulnerability" ADD CONSTRAINT "PackageVulnerability_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "Vulnerability"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RepoVulnerabilityFinding" ADD CONSTRAINT "RepoVulnerabilityFinding_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RepoVulnerabilityFinding" ADD CONSTRAINT "RepoVulnerabilityFinding_packageId_fkey" FOREIGN KEY ("packageId") REFERENCES "Package"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RepoVulnerabilityFinding" ADD CONSTRAINT "RepoVulnerabilityFinding_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "Vulnerability"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FindingComment" ADD CONSTRAINT "FindingComment_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "RepoVulnerabilityFinding"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FindingWaiver" ADD CONSTRAINT "FindingWaiver_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "RepoVulnerabilityFinding"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CustomerCommRecord" ADD CONSTRAINT "CustomerCommRecord_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NotificationLog" ADD CONSTRAINT "NotificationLog_productId_fkey" FOREIGN KEY ("productId") REFERENCES "Product"("id") ON DELETE SET NULL ON UPDATE CASCADE;
