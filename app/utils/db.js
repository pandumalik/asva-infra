const { Client, dbConfig, features, targetAttribute, DATA_FILE, fs } = require('../config');

async function loadDataFromDB() {
    console.log("Attempting to connect to database...");
    const client = new Client(dbConfig);
    try {
        await client.connect();
        console.log("Database connected. Fetching vulnerabilities...");
        // quoted: the camelCase columns ("scanType", a4-a7) are case-sensitive in PostgreSQL
        const cols = features.map(f => f === 'severity' ? 'COALESCE("SLM_VULN_SCORING", severity) AS severity' : `"${f}"`);
        // only engineer decisions are labels; gate runs stored by CI carry the model's own label
        const res = await client.query(`SELECT ${cols.join(', ')}, "scanId", "cveId", "${targetAttribute}" FROM vulnerabilities WHERE "engineerLabelled" IS TRUE ORDER BY id`);
        console.log(`Successfully fetched ${res.rows.length} records from DB.`);
        return res.rows;
    } catch (error) {
        console.error("Fatal: Could not fetch data from database:", error);
        throw error;
    } finally {
        await client.end();
        console.log("Database connection closed.");
    }
}

const path = require('path');

function loadDataFromFile() {
    let targetPath = DATA_FILE;
    if (!fs.existsSync(targetPath)) {
        const archiveFallback = path.join(__dirname, '../archive/dataset.json');
        if (fs.existsSync(archiveFallback)) {
            targetPath = archiveFallback;
        }
    }
    console.log(`Loading data from local file: ${targetPath}...`);
    try {
        const fileContent = fs.readFileSync(targetPath, 'utf-8');
        const data = JSON.parse(fileContent);
        console.log(`Successfully loaded ${data.length} records from file.`);
        return data;
    } catch (error) {
        console.error(`Fatal: Could not load or parse data file: ${targetPath}`, error);
        throw error;
    }
}

async function insertVulnerabilities(vulns) {
    if (!vulns || vulns.length === 0) {
        return { rowCount: 0 };
    }
    console.log(`Attempting to insert ${vulns.length} vulnerabilities into database...`);
    const client = new Client(dbConfig);

    const values = [];
    const paramGroups = [];
    let paramIndex = 1;
    for (const vuln of vulns) {
        const lineRangeStr = vuln.lineRange ? (typeof vuln.lineRange === 'object' ? `${vuln.lineRange.start}-${vuln.lineRange.end}` : String(vuln.lineRange)) : null;

        const cols = 22;
        paramGroups.push(`(${Array.from({ length: cols }, () => `$${paramIndex++}`).join(', ')})`);
        values.push(
            vuln.language,
            vuln.scanType,
            vuln.vulnerabilityName,
            vuln.severity,
            vuln.deploymentDecision,
            vuln.scanId,
            vuln.repositoryName,
            vuln.cweId || null,
            vuln.cveId || null,
            vuln.filePath || null,
            lineRangeStr,
            vuln.remediationPatch || null,
            vuln.remediationModel || null,
            vuln.verificationStatus || null,
            vuln.recommendationLatencyMs || null,
            vuln.patchCorrectness !== undefined ? vuln.patchCorrectness : false,
            vuln.exploitability ?? null,
            vuln.ingressExposure ?? null,
            vuln.privilegedContext ?? null,
            vuln.filesystemMutability ?? null,
            vuln.slmVulnScoring || vuln.severity,
            vuln.engineerLabelled === true
        );
    }
    const queryText = `
        INSERT INTO vulnerabilities (
            language, "scanType", "vulnerabilityName", severity, "deploymentDecision",
            "scanId", "repositoryName", "cweId", "cveId", "filePath", "lineRange",
            "remediationPatch", "remediationModel", "verificationStatus",
            "recommendationLatencyMs", "patchCorrectness",
            exploitability, "ingressExposure", "privilegedContext", "filesystemMutability", "SLM_VULN_SCORING", "engineerLabelled"
        )
        VALUES ${paramGroups.join(', ')}
        RETURNING id
    `;

    try {
        await client.connect();
        const query = {
            text: queryText,
            values: values,
        };
        const res = await client.query(query);
        console.log(`Successfully inserted ${res.rowCount} records into DB.`);
        return res;
    } catch (error) {
        console.error("Fatal: Could not insert data into database:", error);
        throw error;
    } finally {
        await client.end();
        console.log("Database connection closed.");
    }
}

async function getVulnerabilitiesByScan(scanId, repositoryName) {
    if (!scanId || !repositoryName) {
        return [];
    }
    const client = new Client(dbConfig);
    const queryText = `
        SELECT *
        FROM vulnerabilities
        WHERE "scanId" = $1 AND "repositoryName" = $2
    `;
    try {
        await client.connect();
        const res = await client.query({
            text: queryText,
            values: [scanId, repositoryName]
        });
        return res.rows;
    } catch (error) {
        console.error(`Failed to fetch vulnerabilities for scan ${scanId}:`, error);
        throw error;
    } finally {
        await client.end();
    }
}

async function insertBenchmarkRun(benchmarkData) {
    const { scanId, modelName, totalVulnerabilities, validPatchesCount, patchCorrectnessRate, avgLatencyMs } = benchmarkData;
    const client = new Client(dbConfig);
    const queryText = `
        INSERT INTO model_benchmarks (
            "scanId", "modelName", "totalVulnerabilities", "validPatchesCount",
            "patchCorrectnessRate", "avgLatencyMs"
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id
    `;
    try {
        await client.connect();
        const res = await client.query({
            text: queryText,
            values: [scanId, modelName, totalVulnerabilities, validPatchesCount, patchCorrectnessRate, avgLatencyMs]
        });
        return res;
    } catch (err) {
        console.error("Failed to insert benchmark run:", err);
        throw err;
    } finally {
        await client.end();
    }
}

module.exports = {
    loadDataFromDB,
    loadDataFromFile,
    insertVulnerabilities,
    getVulnerabilitiesByScan,
    insertBenchmarkRun
};