const { getModels } = require('../models');
const { predictWithRandomForest, predict } = require('../utils/ml');
const { generatePDFService } = require('../utils/pdf');
const { uploadPDFToGCS } = require('../utils/gcs');
const PromptBuilder = require('../utils/promptBuilder');
const { querySLM } = require('../utils/slm');
const PatchVerifier = require('../utils/verifier');
const { enrichFindings } = require('../utils/contextEnricher');
const { emit } = require('../utils/events');

// Compact view of a finding for the dashboard
const brief = (v, i) => ({
    i, name: String(v.vulnerabilityName || '').slice(0, 160), scanType: v.scanType, severity: v.severity,
    contextualSeverity: v.contextualSeverity || null, slmVulnScoring: v.slmVulnScoring || v.severity, cwe: [].concat(v.cwe || []).join(', ') || v.cweId || null,
    cve: v.cveId || null, file: v.filePath || null, line: v.lineRange?.start || null,
});
const { slmConfig } = require('../config');

const fs = require('fs');
const path = require('path');

async function generateAndUploadReport(reportData, repositoryName) {
    try {
        console.log(`[PDF Job] Starting report generation for ${reportData.scanId}`);
        const pdfBuffer = await generatePDFService(
            reportData,
            process.env.REPORT_COMPANY_NAME || "Demo Org",
            repositoryName
        );

        // Save PDF locally first
        const localDir = path.join(__dirname, `../data/report/${repositoryName}/${reportData.scanId}`);
        if (!fs.existsSync(localDir)) {
            fs.mkdirSync(localDir, { recursive: true });
        }
        const localPath = path.join(localDir, 'vulnerability-report.pdf');
        fs.writeFileSync(localPath, Buffer.from(pdfBuffer));
        console.log(`[PDF Job] Successfully saved PDF locally to ${localPath}`);

        const destinationPath = `${repositoryName}/${reportData.scanId}/vulnerability-report.pdf`;
        await uploadPDFToGCS(Buffer.from(pdfBuffer), destinationPath);
        console.log(`[PDF Job] Successfully finished for ${reportData.scanId}`);
    } catch (error) {
        console.error(`[PDF Job] Failed for ${reportData.scanId}: ${error.message}`);
    }
}

const MAX_BODY = 20 * 1024 * 1024;     // whole request (findings + manifest)
const MAX_MANIFEST = 5 * 1024 * 1024;  // rendered Helm output; larger charts are judged without context

function handlePredict(req, res) {
    let body = '', tooLarge = false;
    req.on('data', chunk => {
        if (tooLarge) return;
        body += chunk.toString();
        if (body.length > MAX_BODY) { tooLarge = true; body = ''; }
    });
    req.on('end', async () => {
        if (tooLarge) {
            res.writeHead(413);
            res.end(JSON.stringify({ error: 'Payload Too Large', message: `Request body exceeds ${MAX_BODY} bytes.` }));
            return;
        }
        try {
            const { scanId, algorithm, vulnerabilities, repositoryName, model, enableSlm, iacManifest, contextMode, contextModel, terraformControls, adviceFor } = JSON.parse(body);
            console.log("Scanning: " + scanId);

            if (!scanId || !algorithm || !['id3', 'rf'].includes(algorithm) || !Array.isArray(vulnerabilities) || !repositoryName) {
                res.writeHead(400);
                res.end(JSON.stringify({ error: "Bad Request", message: "Invalid request body. Required fields: 'scanId', 'algorithm' ('id3' or 'rf'), 'vulnerabilities' (an array), and 'repositoryName'." }));
                return;
            }

            // severity overrides are computed here, never accepted from the caller; the service decides which engineer answers count
            for (const v of vulnerabilities) { if (v && typeof v === 'object') { v.repositoryName = repositoryName; delete v.contextualSeverity; delete v.slmVulnScoring; delete v.context; } }
            // adviceFor: patches for a run that was already decided; the dashboard shows them there, without a second gate decision
            const ev = (stage, data) => { if (!adviceFor || stage.startsWith('slm.')) emit(adviceFor || scanId, stage, data); };
            const gateStart = Date.now();
            ev('gate.start', { repositoryName, algorithm, total: vulnerabilities.length });

            const models = getModels();
            if (!models.id3 || !models.rf) {
                console.log("Scan ID: " + scanId + " is using Cold-Start method - Models not ready, but proceeding with fail-safe logic.");
            }

            // Cross-layer context (RQ3): judge code findings against the service's own IaC controls
            let contextSummary = null;
            const hasManifest = typeof iacManifest === 'string' && iacManifest.trim() && iacManifest.length <= MAX_MANIFEST;
            if (typeof iacManifest === 'string' && iacManifest.length > MAX_MANIFEST) console.warn(`[context] manifest of ${iacManifest.length} bytes exceeds ${MAX_MANIFEST}; judged without Helm context`);
            const hasTerraform = Array.isArray(terraformControls) && terraformControls.length > 0;
            if ((hasManifest || hasTerraform) && contextMode !== 'off') {
                const mode = ['slm', 'hybrid', 'assist'].includes(contextMode) ? contextMode : 'rules';
                ev('context.start', { mode });
                contextSummary = await enrichFindings(vulnerabilities, hasManifest ? iacManifest : '', {
                    mode, model: contextModel || slmConfig.contextModel, extraControls: hasTerraform ? terraformControls : [],
                    onJudged: (f, ctx) => f
                        ? ev('context.finding', { ...brief(f, vulnerabilities.indexOf(f)), covered: f.context.covered, rationale: f.context.rationale, recommendation: f.context.recommendation, capped: !!f.context.capped, reviewSuggestion: f.context.reviewSuggestion || null, scoring: f.context.scoring, evidence: f.context.evidence, judge: f.context.judge, latencyMs: f.context.latencyMs || 0 })
                        : ev('context.controls', { controls: ctx.controls, exposed: ctx.exposed, privileged: ctx.privileged, mutableFs: ctx.mutableFs }),
                });
                const { controls, ...counts } = contextSummary;
                ev('context.done', counts);
            }
            // SLM_VULN_SCORING is always filled: findings that were not judged keep their normalized severity
            vulnerabilities.forEach(v => { if (!v.slmVulnScoring) v.slmVulnScoring = v.severity; });

            let detailedDecisions = [];
            let overallRecommendation = "Deploy";

            // Tier 1: Deterministic Risk Gating
            vulnerabilities.forEach(vuln => {
                let decision;
                if (algorithm === 'rf') {
                    decision = predictWithRandomForest(models.rf, vuln);
                } else {
                    decision = predict(models.id3, vuln);
                }
                detailedDecisions.push({
                    vulnerability: vuln,
                    decision: decision,
                    userDecision: "",
                    remediation: null
                });
            });

            if (detailedDecisions.some(d => d.decision === 'Hold')) {
                overallRecommendation = "Hold";
            }
            ev('gate.decisions', {
                overall: overallRecommendation,
                findings: detailedDecisions.map((d, i) => ({ ...brief(d.vulnerability, i), decision: d.decision })),
            });

            // Tier 2: Parameterized SLM Generative Remediation for 'Hold' Findings
            // Activated when enableSlm is explicitly true or enabled in slmConfig
            const runSlm = (enableSlm === true || (enableSlm === undefined && slmConfig.enabled));
            let totalLatency = 0;
            let remediationRuns = 0;
            let verifiedCount = 0;

            if (runSlm && overallRecommendation === 'Hold') {
                for (let item of detailedDecisions) {
                    if (item.decision === 'Hold') {
                        remediationRuns++;
                        const idx = detailedDecisions.indexOf(item);
                        ev('slm.start', { ...brief(item.vulnerability, idx), model: model || slmConfig.defaultModel });
                        try {
                            // 1. Build "Debug Before You Guess" Diagnostic Prompt
                            const promptPayload = PromptBuilder.buildRemediationPrompt(item.vulnerability);

                            // 2. Query Local SLM Runner
                            const slmResult = await querySLM(promptPayload, model);
                            totalLatency += slmResult.latencyMs || 0;

                            // 3. Closed-Loop Verification Gate V(Delta(v_j))
                            const verification = await PatchVerifier.verify(slmResult, item.vulnerability);
                            if (verification.verified) {
                                verifiedCount++;
                            }

                            item.remediation = {
                                status: verification.verified ? 'VERIFIED' : 'ESCALATE_HUMAN',
                                dispatch: verification.dispatch,
                                modelUsed: slmResult.model,
                                patchDiff: slmResult.patchDiff,
                                latencyMs: slmResult.latencyMs,
                                verificationDetails: {
                                    verified: verification.verified,
                                    stage: verification.stage,
                                    reason: verification.reason
                                }
                            };
                            ev('slm.done', { i: idx, status: item.remediation.status, model: slmResult.model, latencyMs: slmResult.latencyMs, patchDiff: String(slmResult.patchDiff || '').slice(0, 6000), stage: verification.stage, reason: verification.reason });
                        } catch (slmErr) {
                            console.error(`[Tier 2 Error] Failed remediation for ${item.vulnerability.vulnerabilityName}:`, slmErr.message);
                            item.remediation = {
                                status: 'ESCALATE_HUMAN',
                                dispatch: 'ESCALATE_HUMAN_REVIEW',
                                error: slmErr.message
                            };
                            ev('slm.done', { i: idx, status: 'ESCALATE_HUMAN', reason: slmErr.message, latencyMs: 0 });
                        }
                    }
                }
            }

            const patchCorrectnessRate = remediationRuns > 0
                ? Number(((verifiedCount / remediationRuns) * 100).toFixed(2))
                : 100.0;
            const avgLatencyMs = remediationRuns > 0
                ? Number((totalLatency / remediationRuns).toFixed(2))
                : 0;

            // Summary of decisions
            const holdCount = detailedDecisions.filter(d => d.decision === 'Hold').length;
            const deployCount = detailedDecisions.filter(d => d.decision !== 'Hold').length;

            const predictionResponse = {
                scanId: scanId,
                repositoryName: repositoryName,
                overallRecommendation: overallRecommendation,
                algorithmUsed: algorithm,
                triageSummary: {
                    totalFindings: vulnerabilities.length,
                    holdCount: holdCount,
                    deployCount: deployCount,
                    overallRecommendation: overallRecommendation
                },
                contextSummary: contextSummary,
                slmRemediationSummary: {
                    tier2Triggered: runSlm && overallRecommendation === 'Hold',
                    totalHoldCount: remediationRuns,
                    verifiedPatchesCount: verifiedCount,
                    patchCorrectnessRate: patchCorrectnessRate,
                    avgLatencyMs: avgLatencyMs,
                    modelUsed: model || slmConfig.defaultModel
                },
                detailedDecisions: detailedDecisions
            };

            if (adviceFor) ev('slm.summary', { runs: remediationRuns, verified: verifiedCount, avgLatencyMs });
            ev('gate.done', { overall: overallRecommendation, hold: holdCount, ignore: deployCount, total: vulnerabilities.length, gateMs: Date.now() - gateStart, slm: runSlm && overallRecommendation === 'Hold' ? { runs: remediationRuns, verified: verifiedCount, avgLatencyMs } : null });

            try {
                await generateAndUploadReport(predictionResponse, repositoryName);
            } catch (err) {
                console.error(`[Background PDF Job Failed for ${scanId}]: ${err.message}`);
            }

            res.writeHead(200);
            res.end(JSON.stringify(predictionResponse));

        } catch (error) {
            console.error("Error in /predict:", error.message);
            res.writeHead(400);
            res.end(JSON.stringify({ error: "Bad Request", message: "Could not parse JSON body." }));
        }
    });
}

module.exports = handlePredict;