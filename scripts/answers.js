// What an engineer's answer to a held run means for each finding. Used by approval.js, by gate.js label and by the simulation in experiments/.
// The ID is what the gate remembers an answer by (app/utils/ml.js): the CVE of a package, else the scanner rule.
const idOf = (v) => v.cveId || v.cweId;
const isHeld = (d) => d.decision === 'Hold';
const isReleasedHigh = (d) => !isHeld(d) && d.vulnerability.slmVulnScoring === 'HIGH';

// Splits the text after /reject into IDs of this run. An ID that is not in the run is reported, never ignored:
// a typing error would otherwise accept the finding the engineer wanted to refuse.
function parseIds(text, decisions) {
    const known = new Map(decisions.filter(d => isHeld(d) || isReleasedHigh(d)).map(d => idOf(d.vulnerability)).filter(Boolean).map(id => [id.toLowerCase(), id]));
    const words = [...new Set(text.split(/[\s,]+/).filter(Boolean))];
    return { ids: words.map(w => known.get(w.toLowerCase())).filter(Boolean), unknown: words.filter(w => !known.has(w.toLowerCase())) };
}

// approved: everything held is accepted. rejected: everything held is refused, and also the High findings that an earlier approval
// released, else a refusal could never take that approval back. rejected with IDs: only those are refused, the other held ones are accepted.
function toLabels(decisions, answer, ids = []) {
    if (answer === 'rejected' && ids.length) {
        const refused = (d) => ids.includes(idOf(d.vulnerability));
        return decisions.filter(d => isHeld(d) || (isReleasedHigh(d) && refused(d))).map(d => ({ ...d, userDecision: refused(d) ? 'Hold' : 'Ignore' }));
    }
    const label = { approved: 'Ignore', rejected: 'Hold' }[answer];
    if (!label) throw new Error(`the answer must be approved or rejected, not ${answer}`);
    return decisions.filter(d => isHeld(d) || (label === 'Hold' && isReleasedHigh(d))).map(d => ({ ...d, userDecision: label }));
}

module.exports = { idOf, parseIds, toLabels };
