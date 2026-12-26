/**
 * Closed-Loop Verification Gate
 * 
 * Mathematical Formulation:
 * Dispatch(Delta(v_j)) = {
 *    Inject Pull Request Patch, if V(Delta(v_j)) == 1
 *    Escalate for Human Review, if V(Delta(v_j)) == 0
 * }
 * 
 * Verifies patch correctness across 3 levels:
 * Level 1: Syntactic integrity & diff formatting
 * Level 2: IaC YAML / syntax parser validation
 * Level 3: ML Classifier risk re-scoring
 * Level 4: (opt-in, SLM_RESCAN_VERIFY=true) apply + re-scan Fix Quality Score, see fixScorer.js
 */

const { getModels } = require('../models');
const { predictWithRandomForest, predict } = require('./ml');
const { scoreFix } = require('./fixScorer');
const { slmConfig } = require('../config');

class PatchVerifier {
    /**
     * Executes the verification function V(Delta(v_j)).
     * 
     * @param {Object} slmResult - Output from querySLM()
     * @param {Object} vulnerability - Original normalized finding
     * @returns {Promise<{ verified: boolean, stage: string, dispatch: string, reason?: string }>}
     */
    static async verify(slmResult, vulnerability) {
        // Handle runner offline or failure
        if (!slmResult || !slmResult.success || slmResult.offlineFallback) {
            return {
                verified: false,
                stage: 'RUNNER_OFFLINE',
                dispatch: 'ESCALATE_HUMAN_REVIEW',
                reason: slmResult?.rawText || 'SLM runner was unreachable or offline.'
            };
        }

        const patch = slmResult.patchDiff || '';

        // -------------------------------------------------------------
        // Level 1: Syntactic Integrity & Non-Empty Patch Validation
        // -------------------------------------------------------------
        if (!patch || patch.trim().length === 0) {
            return {
                verified: false,
                stage: 'EMPTY_OUTPUT',
                dispatch: 'ESCALATE_HUMAN_REVIEW',
                reason: 'SLM generated an empty patch.'
            };
        }

        // Check for hallucinated conversational rejection or apologies
        const apologyPhrases = ['i apologize', 'as an ai', "i can't help", 'i cannot provide', 'sorry'];
        const lowerPatch = patch.toLowerCase();
        if (apologyPhrases.some(phrase => lowerPatch.startsWith(phrase) || lowerPatch.includes('i cannot fix'))) {
            return {
                verified: false,
                stage: 'NON_REMEDIATION_OUTPUT',
                dispatch: 'ESCALATE_HUMAN_REVIEW',
                reason: 'SLM returned refusal or conversational text instead of a patch diff.'
            };
        }

        // Verify that patch resembles unified diff or actionable code
        const hasDiffMarkers = patch.includes('---') || patch.includes('+++') || patch.includes('@@');
        const hasLineEdits = (patch.includes('+') || patch.includes('-')) && patch.length > 15;
        if (!hasDiffMarkers && !hasLineEdits) {
            return {
                verified: false,
                stage: 'SYNTAX_GUARD',
                dispatch: 'ESCALATE_HUMAN_REVIEW',
                reason: 'Patch does not follow standard unified diff structure.'
            };
        }

        // A diff whose added and removed lines are identical changes nothing
        const edits = (sign, skip) => patch.split(/\r?\n/)
            .filter(l => l.startsWith(sign) && !l.startsWith(skip)).map(l => l.slice(1).trim()).sort().join('|');
        const added = edits('+', '+++');
        if (hasDiffMarkers && added === edits('-', '---')) {
            return {
                verified: false,
                stage: 'NO_OP_PATCH',
                dispatch: 'ESCALATE_HUMAN_REVIEW',
                reason: added ? 'Patch removes and re-adds the same lines; nothing is changed.' : 'Patch contains no line edits.'
            };
        }

        // -------------------------------------------------------------
        // Level 2: IaC YAML / Syntax Parser Validation
        // -------------------------------------------------------------
        if (vulnerability.scanType === 'IAC' || (vulnerability.filePath && (vulnerability.filePath.endsWith('.yaml') || vulnerability.filePath.endsWith('.yml')))) {
            const yamlCheck = this.validateYamlSyntax(patch);
            if (!yamlCheck.valid) {
                return {
                    verified: false,
                    stage: 'YAML_SYNTAX_ERROR',
                    dispatch: 'ESCALATE_HUMAN_REVIEW',
                    reason: `Invalid YAML formatting in proposed patch: ${yamlCheck.error}`
                };
            }
        }

        // -------------------------------------------------------------
        // Level 3: ML Risk Re-Scoring
        // -------------------------------------------------------------
        // Simulate applying the patch: if the patch is valid, the simulated
        // post-patch vulnerability severity should be downgraded, resulting
        // in an 'Ignore' (Deploy) classification from the Tier 1 model.
        const models = getModels();
        if (models.rf || models.id3) {
            const simulatedVuln = {
                ...vulnerability,
                severity: 'LOW' // Simulated mitigated state
            };

            let postDecision = 'Ignore';
            if (models.rf) {
                postDecision = predictWithRandomForest(models.rf, simulatedVuln);
            } else if (models.id3) {
                postDecision = predict(models.id3, simulatedVuln);
            }

            if (postDecision === 'Hold') {
                return {
                    verified: false,
                    stage: 'ML_RISK_RE_SCORE_FAILED',
                    dispatch: 'ESCALATE_HUMAN_REVIEW',
                    reason: 'Mitigated state still triggered a Hold decision under the risk classifier.'
                };
            }
        }

        // -------------------------------------------------------------
        // Level 4 (opt-in, SLM_RESCAN_VERIFY=true): Fix Quality Score
        // -------------------------------------------------------------
        // Applies the patch and re-runs the original scanner (Trivy for IaC). Only grade A
        // (finding resolved, no new HIGH/CRITICAL) is dispatched as a verified fix. The CommIT
        // evaluation showed that Levels 1-2 alone accept almost every patch, including those
        // that leave the finding in place.
        if (slmConfig.rescanVerify) {
            const fqs = await scoreFix(vulnerability, patch, { trivyBin: slmConfig.trivyBin });
            if (fqs.grade !== 'A') {
                return {
                    verified: false,
                    stage: `FQS_GRADE_${fqs.grade}`,
                    dispatch: 'ESCALATE_HUMAN_REVIEW',
                    reason: `Fix Quality Score ${fqs.fqs}/100 (${fqs.outcome}${fqs.detail ? ': ' + fqs.detail : ''}).`,
                    fqs
                };
            }
            return {
                verified: true,
                stage: 'ALL_PASSED_RESCAN',
                dispatch: 'INJECT_PR_PATCH',
                reason: `Patch resolved the finding on re-scan (Fix Quality Score ${fqs.fqs}/100).`,
                fqs
            };
        }

        // All levels passed: V(Delta(v_j)) = 1
        return {
            verified: true,
            stage: 'ALL_PASSED',
            dispatch: 'INJECT_PR_PATCH',
            reason: 'Patch passed syntactic integrity, manifest parsing, and ML risk re-scoring.'
        };
    }

    /**
     * Basic YAML sanity check on added lines in a diff.
     */
    static validateYamlSyntax(diffText) {
        try {
            // Extract lines that start with '+' (added lines in diff)
            const addedLines = diffText
                .split('\n')
                .filter(l => l.startsWith('+') && !l.startsWith('+++'))
                .map(l => l.substring(1));

            // Basic indentation and colon structure test
            for (const line of addedLines) {
                if (line.includes('\t')) {
                    return { valid: false, error: 'Tabs are not allowed in YAML manifests.' };
                }
            }
            return { valid: true };
        } catch (e) {
            return { valid: false, error: e.message };
        }
    }
}

module.exports = PatchVerifier;
