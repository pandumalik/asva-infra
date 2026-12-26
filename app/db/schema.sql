-- Vulnerabilities Table Schema
-- Used for storing decisions and retraining models

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id SERIAL PRIMARY KEY,
    language VARCHAR(50) NOT NULL,
    "scanType" VARCHAR(50) NOT NULL,
    "vulnerabilityName" TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    "deploymentDecision" VARCHAR(20) NOT NULL,
    "scanId" VARCHAR(100) NOT NULL,
    "repositoryName" VARCHAR(100) NOT NULL,
    -- Tier 2 SLM Generative Remediation & Diagnostic Fields (Debug Before You Guess)
    "cweId" VARCHAR(50),
    "cveId" VARCHAR(50),
    "filePath" TEXT,
    "lineRange" VARCHAR(50),
    "remediationPatch" TEXT,
    "remediationModel" VARCHAR(50),
    "verificationStatus" VARCHAR(30), -- 'VERIFIED', 'ESCALATE_HUMAN', 'SKIPPED'
    "recommendationLatencyMs" INTEGER,
    "patchCorrectness" BOOLEAN DEFAULT FALSE,
    -- Contextual attributes a4-a7 (filled by utils/contextEnricher.js), 1 = risk present
    exploitability SMALLINT,
    "ingressExposure" SMALLINT,
    "privilegedContext" SMALLINT,
    "filesystemMutability" SMALLINT,
    "SLM_VULN_SCORING" VARCHAR(10), -- severity in its deployment (see db/migration_slm_scoring_v4.sql)
    "engineerLabelled" BOOLEAN DEFAULT FALSE, -- decision set by an engineer; only these rows are used for training
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexing for fast retrieval during comparison, model retraining, and auditing
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_repo ON vulnerabilities ("scanId", "repositoryName");
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_decision ON vulnerabilities ("deploymentDecision");
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_model ON vulnerabilities ("remediationModel");

-- Benchmarking table for RQ3 comparative evaluation (LLaMA vs Qwen vs IBM Granite)
CREATE TABLE IF NOT EXISTS model_benchmarks (
    id SERIAL PRIMARY KEY,
    "scanId" VARCHAR(100) NOT NULL,
    "modelName" VARCHAR(50) NOT NULL,
    "totalVulnerabilities" INTEGER NOT NULL,
    "validPatchesCount" INTEGER NOT NULL,
    "patchCorrectnessRate" NUMERIC(5, 2) NOT NULL,
    "avgLatencyMs" NUMERIC(8, 2) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_benchmarks_model ON model_benchmarks ("modelName");
CREATE INDEX IF NOT EXISTS idx_benchmarks_scan ON model_benchmarks ("scanId");
