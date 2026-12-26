-- Migration Script: migration_context_v3.sql
-- Contextual attributes a4-a7 for RQ3 (filled by utils/contextEnricher.js), 1 = risk present

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS exploitability SMALLINT,
    ADD COLUMN IF NOT EXISTS "ingressExposure" SMALLINT,
    ADD COLUMN IF NOT EXISTS "privilegedContext" SMALLINT,
    ADD COLUMN IF NOT EXISTS "filesystemMutability" SMALLINT;
