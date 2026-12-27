const { Client } = require('pg');
const fs = require('fs');
const { Storage } = require('@google-cloud/storage');

const PORT = process.env.PORT || 8080;
const DATA_FILE = 'dataset.json';
const USE_DATABASE = process.env.USE_DATABASE;
const NUM_TREES_RF = 50;
const targetAttribute = 'deploymentDecision';
// repositoryName: an engineer's answer is about one service, so the trees must be able to tell services apart
// cweId: the type of weakness (CWE for packages, scanner rule for code and configuration)
const features = ['severity', 'scanType', 'language', 'exploitability', 'ingressExposure', 'privilegedContext', 'filesystemMutability', 'repositoryName', 'cweId'];
const metadataFeatures = ['"scanId"', '"repositoryName"'];

const dbConfig = {
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_DATABASE,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT || 5432,
};

const gcsConfig = {
    GCP_PROJECT_ID: process.env.GCP_PROJECT_ID,
    GCS_BUCKET_NAME: process.env.GCS_BUCKET_NAME
};

const gcsStorage = new Storage({
    projectId: gcsConfig.GCP_PROJECT_ID
});

const slmConfig = {
    enabled: process.env.SLM_ENABLED === 'true',
    host: process.env.SLM_HOST || 'localhost',
    port: process.env.SLM_PORT || 11434,
    defaultModel: process.env.SLM_MODEL || 'qwen2.5-coder:7b',
    // Context reasoning model: chosen by the 21 Nov context-judge benchmark (fastest model with full recall and always-actionable advice)
    contextModel: process.env.SLM_CONTEXT_MODEL || 'llama3.2:3b',
    // CPU-only inference of 7-8B models takes 1-6 minutes per finding; 30 s timed out every request.
    timeout: parseInt(process.env.SLM_TIMEOUT || '600000', 10),
    numCtx: parseInt(process.env.SLM_NUM_CTX || '4096', 10),
    // Level 4 verification: apply the patch and re-run Trivy (Fix Quality Score, utils/fixScorer.js)
    rescanVerify: process.env.SLM_RESCAN_VERIFY === 'true',
    trivyBin: process.env.TRIVY_BIN || 'trivy',
    candidateModels: {
        BASELINE: 'llama3.1:8b',
        QWEN_CODER: 'qwen2.5-coder:7b',
        QWEN_LIGHT: 'qwen2.5-coder:3b',
        IBM_GRANITE: 'granite3.3:8b',
        IBM_GRANITE_SMALL: 'granite3.3:2b'
    }
};

module.exports = {
    PORT,
    DATA_FILE,
    USE_DATABASE,
    NUM_TREES_RF,
    targetAttribute,
    features,
    metadataFeatures,
    dbConfig,
    gcsConfig,
    gcsStorage,
    slmConfig,
    Client,
    fs
};