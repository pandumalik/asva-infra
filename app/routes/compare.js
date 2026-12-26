const { getVulnerabilitiesByScan } = require('../utils/db');
const { USE_DATABASE } = require('../config');

async function handleCompare(req, res) {
    if (!USE_DATABASE) {
        res.writeHead(501);
        res.end(JSON.stringify({ error: "Not Implemented", message: "This endpoint is disabled. Server is not configured to use a database (USE_DATABASE=false)." }));
        return;
    }

    let body = '';
    req.on('data', chunk => {
        body += chunk.toString();
    });

    req.on('end', async () => {
        try {
            const { uatScanId, devScanId, repositoryName } = JSON.parse(body);

            if (!uatScanId || !devScanId || !repositoryName) {
                res.writeHead(400);
                res.end(JSON.stringify({ error: "Bad Request", message: "Request body must contain 'uatScanId', 'devScanId', and 'repositoryName'." }));
                return;
            }

            // Fetch vulnerabilities for both scans
            const uatVulns = await getVulnerabilitiesByScan(uatScanId, repositoryName);
            const devVulns = await getVulnerabilitiesByScan(devScanId, repositoryName);

            // A helper to uniquely identify a vulnerability
            // same weakness = same CVE, or same rule/name, in the same file. The CVE comes first: titles are shared by many CVEs and are filled in later
            const generateVulnKey = (vuln) => `${vuln.cveId || vuln.vulnerabilityName}|${vuln.language}|${vuln.scanType}|${vuln.filePath || ''}`;

            const uatVulnsMap = new Map();
            uatVulns.forEach(v => uatVulnsMap.set(generateVulnKey(v), v));

            const devVulnsMap = new Map();
            devVulns.forEach(v => devVulnsMap.set(generateVulnKey(v), v));

            const fixedVulnerabilities = [];
            const newVulnerabilities = [];
            const persistingVulnerabilities = [];

            // UAT scan = at promotion (later), dev scan = at build (earlier).
            // In UAT only -> new since the build (drift); in both -> persisting; in dev only -> fixed.
            for (const [key, uatVuln] of uatVulnsMap.entries()) {
                if (devVulnsMap.has(key)) {
                    persistingVulnerabilities.push({
                        ...uatVuln,
                        uatDecision: uatVuln.deploymentDecision,
                        devDecision: devVulnsMap.get(key).deploymentDecision
                    });
                } else {
                    newVulnerabilities.push(uatVuln);
                }
            }

            for (const [key, devVuln] of devVulnsMap.entries()) {
                if (!uatVulnsMap.has(key)) {
                    fixedVulnerabilities.push(devVuln);
                }
            }

            res.writeHead(200);
            res.end(JSON.stringify({
                repositoryName,
                uatScanId,
                devScanId,
                devScannedAt: devVulns[0]?.created_at || null,
                summary: {
                    fixedCount: fixedVulnerabilities.length,
                    newCount: newVulnerabilities.length,
                    persistingCount: persistingVulnerabilities.length
                },
                fixedVulnerabilities,
                newVulnerabilities,
                persistingVulnerabilities
            }));

        } catch (error) {
            console.error("Error in /compare:", error.message);
            res.writeHead(400);
            res.end(JSON.stringify({ error: "Bad Request", message: "Could not process compare request. Check JSON format or database connection." }));
        }
    });
}

module.exports = handleCompare;
