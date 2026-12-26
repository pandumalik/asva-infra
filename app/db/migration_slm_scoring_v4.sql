-- Migration Script: migration_slm_scoring_v4.sql
-- SLM_VULN_SCORING: severity of the finding in its deployment (utils/contextEnricher.js scoreSeverity).
-- Equals the normalized severity unless a cited blocking control covers the attack path (one level lower)
-- or the deployment aggravates an uncovered, input-driven finding (one level higher). The gate and the
-- PDF report use this value. Rows written before this migration are back-filled with the normalized severity.

ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS "SLM_VULN_SCORING" VARCHAR(10);

UPDATE vulnerabilities SET "SLM_VULN_SCORING" = severity WHERE "SLM_VULN_SCORING" IS NULL;

-- engineerLabelled: true only when an engineer set the decision (userDecision). Retraining uses only these rows,
-- so the model never learns from its own labels (CI stores every gate run). Existing rows are unknown -> false.
ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS "engineerLabelled" BOOLEAN DEFAULT FALSE;
