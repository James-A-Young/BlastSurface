/*
  Warnings:

  - You are about to drop the `EntraOidcSession` table. If the table is not empty, all the data it contains will be lost.
  - A unique constraint covering the columns `[orgLogin,slug]` on the table `Customer` will be added. If there are existing duplicate values, this will fail.
  - A unique constraint covering the columns `[orgLogin,slug]` on the table `Product` will be added. If there are existing duplicate values, this will fail.

*/
-- CreateEnum
CREATE TYPE "GitHubOrgRole" AS ENUM ('ORG_ADMIN', 'SECURITY_LEAD', 'MEMBER');

-- DropIndex
DROP INDEX "Customer_slug_key";

-- DropIndex
DROP INDEX "Product_slug_key";

-- AlterTable
ALTER TABLE "Customer" ADD COLUMN     "orgLogin" TEXT NOT NULL DEFAULT 'acme-sec-org';

-- AlterTable
ALTER TABLE "CustomerCommRecord" ADD COLUMN     "orgLogin" TEXT NOT NULL DEFAULT 'acme-sec-org';

-- AlterTable
ALTER TABLE "NotificationLog" ADD COLUMN     "orgLogin" TEXT NOT NULL DEFAULT 'acme-sec-org';

-- AlterTable
ALTER TABLE "Product" ADD COLUMN     "orgLogin" TEXT NOT NULL DEFAULT 'acme-sec-org';

-- AlterTable
ALTER TABLE "Repository" ADD COLUMN     "orgLogin" TEXT NOT NULL DEFAULT 'acme-sec-org';

-- DropTable
DROP TABLE "EntraOidcSession";

-- DropEnum
DROP TYPE "EntraUserRole";

-- CreateTable
CREATE TABLE "GitHubOrganization" (
    "id" TEXT NOT NULL,
    "githubOrgId" INTEGER NOT NULL,
    "orgLogin" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "avatarUrl" TEXT NOT NULL DEFAULT '',
    "githubAppInstallationId" INTEGER,
    "onboardingCompleted" BOOLEAN NOT NULL DEFAULT false,
    "onboardingCompletedAt" TIMESTAMP(3),
    "copilotEnabled" BOOLEAN NOT NULL DEFAULT true,
    "defaultAdminEmails" TEXT[],
    "resendFromAddress" TEXT NOT NULL DEFAULT 'security-alerts@blastsurface.io',
    "defaultLockfileStrategy" "LockfilePatchStrategy" NOT NULL DEFAULT 'GIT_DB_PACKAGE_JSON_ONLY',
    "defaultEnableCopilotPatchAgent" BOOLEAN NOT NULL DEFAULT true,
    "defaultCopilotCooldownDays" INTEGER NOT NULL DEFAULT 30,
    "defaultRetentionMonthsAfterFix" INTEGER NOT NULL DEFAULT 6,
    "criticalSlaDays" INTEGER NOT NULL DEFAULT 14,
    "highSlaDays" INTEGER NOT NULL DEFAULT 30,
    "updatedByLogin" TEXT NOT NULL DEFAULT 'system',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "GitHubOrganization_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "GitHubUserSession" (
    "id" TEXT NOT NULL,
    "githubUserId" INTEGER NOT NULL,
    "login" TEXT NOT NULL,
    "displayName" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "avatarUrl" TEXT NOT NULL,
    "activeOrgLogin" TEXT NOT NULL,
    "activeOrgRole" "GitHubOrgRole" NOT NULL,
    "encryptedAccessToken" TEXT NOT NULL,
    "delegatedScopes" TEXT[],
    "orgMembershipsJson" JSONB NOT NULL,
    "issuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "GitHubUserSession_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "GitHubOrganization_githubOrgId_key" ON "GitHubOrganization"("githubOrgId");

-- CreateIndex
CREATE UNIQUE INDEX "GitHubOrganization_orgLogin_key" ON "GitHubOrganization"("orgLogin");

-- CreateIndex
CREATE INDEX "GitHubUserSession_githubUserId_idx" ON "GitHubUserSession"("githubUserId");

-- CreateIndex
CREATE INDEX "GitHubUserSession_login_idx" ON "GitHubUserSession"("login");

-- CreateIndex
CREATE INDEX "GitHubUserSession_activeOrgLogin_idx" ON "GitHubUserSession"("activeOrgLogin");

-- CreateIndex
CREATE INDEX "Customer_orgLogin_idx" ON "Customer"("orgLogin");

-- CreateIndex
CREATE UNIQUE INDEX "Customer_orgLogin_slug_key" ON "Customer"("orgLogin", "slug");

-- CreateIndex
CREATE INDEX "CustomerCommRecord_orgLogin_idx" ON "CustomerCommRecord"("orgLogin");

-- CreateIndex
CREATE INDEX "NotificationLog_orgLogin_idx" ON "NotificationLog"("orgLogin");

-- CreateIndex
CREATE INDEX "Product_orgLogin_idx" ON "Product"("orgLogin");

-- CreateIndex
CREATE UNIQUE INDEX "Product_orgLogin_slug_key" ON "Product"("orgLogin", "slug");

-- CreateIndex
CREATE INDEX "Repository_orgLogin_idx" ON "Repository"("orgLogin");

-- AddForeignKey
ALTER TABLE "Product" ADD CONSTRAINT "Product_orgLogin_fkey" FOREIGN KEY ("orgLogin") REFERENCES "GitHubOrganization"("orgLogin") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Repository" ADD CONSTRAINT "Repository_orgLogin_fkey" FOREIGN KEY ("orgLogin") REFERENCES "GitHubOrganization"("orgLogin") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Customer" ADD CONSTRAINT "Customer_orgLogin_fkey" FOREIGN KEY ("orgLogin") REFERENCES "GitHubOrganization"("orgLogin") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CustomerCommRecord" ADD CONSTRAINT "CustomerCommRecord_orgLogin_fkey" FOREIGN KEY ("orgLogin") REFERENCES "GitHubOrganization"("orgLogin") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NotificationLog" ADD CONSTRAINT "NotificationLog_orgLogin_fkey" FOREIGN KEY ("orgLogin") REFERENCES "GitHubOrganization"("orgLogin") ON DELETE CASCADE ON UPDATE CASCADE;
