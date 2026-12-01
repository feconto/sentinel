-- CreateEnum
CREATE TYPE "scan_status" AS ENUM ('queued', 'running', 'completed', 'failed');

-- CreateEnum
CREATE TYPE "severity" AS ENUM ('info', 'low', 'medium', 'high', 'critical');

-- CreateEnum
CREATE TYPE "finding_status" AS ENUM ('detected', 'needs_verification', 'confirmed', 'false_positive', 'accepted_risk', 'fixed', 'reopened');

-- CreateTable
CREATE TABLE "scans" (
    "id" UUID NOT NULL,
    "project_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "profile" TEXT NOT NULL,
    "status" "scan_status" NOT NULL DEFAULT 'queued',
    "requested_by_id" UUID NOT NULL,
    "engines" JSONB NOT NULL DEFAULT '[]',
    "summary" JSONB,
    "error" TEXT,
    "started_at" TIMESTAMPTZ(6),
    "finished_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "scans_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "findings" (
    "id" UUID NOT NULL,
    "scan_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "engine" TEXT NOT NULL,
    "rule_id" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "severity" "severity" NOT NULL,
    "cwe" TEXT,
    "owasp" TEXT,
    "endpoint" TEXT NOT NULL,
    "parameter" TEXT,
    "evidence" JSONB NOT NULL,
    "remediation" TEXT,
    "status" "finding_status" NOT NULL DEFAULT 'detected',
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "findings_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "scans_project_id_created_at_idx" ON "scans"("project_id", "created_at" DESC);

-- CreateIndex
CREATE INDEX "scans_asset_id_created_at_idx" ON "scans"("asset_id", "created_at" DESC);

-- CreateIndex
CREATE INDEX "findings_asset_id_fingerprint_idx" ON "findings"("asset_id", "fingerprint");

-- CreateIndex
CREATE INDEX "findings_scan_id_severity_idx" ON "findings"("scan_id", "severity");

-- CreateIndex
CREATE UNIQUE INDEX "findings_scan_id_fingerprint_key" ON "findings"("scan_id", "fingerprint");

-- AddForeignKey
ALTER TABLE "scans" ADD CONSTRAINT "scans_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "scans" ADD CONSTRAINT "scans_asset_id_fkey" FOREIGN KEY ("asset_id") REFERENCES "project_assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "findings" ADD CONSTRAINT "findings_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "findings" ADD CONSTRAINT "findings_asset_id_fkey" FOREIGN KEY ("asset_id") REFERENCES "project_assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;
