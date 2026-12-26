/**
 * Fix Quality Score (FQS) - graded, scanner-based verification of SLM patches.
 *
 * Replaces "does the output look like a diff" with "does the patch actually remove the
 * finding when the original scanner runs again". Same definition as
 * scripts/slm-benchmark/fix_score.py (used in the CommIT evaluation):
 *
 *   S1 Applicability    25  patch can be applied to the flagged artifact (content-anchored)
 *   S2 Syntax validity  15  patched manifest parses and keeps resource kind/name
 *   S3 Target resolved  40  original scanner no longer reports the targeted finding
 *   S4 No new risk      10  no new HIGH/CRITICAL finding (only if S3 passed)
 *   S5 Minimality       10  full points up to 10 changed lines, 0 at 50 (only if S2 passed)
 *
 *   Grade A >= 90 with S4 passed -> offer as fix (V = 1); B >= 50 otherwise -> engineer review; C < 50 -> discard.
 *
 * IaC findings are re-scanned with Trivy (seconds). Code findings can be re-scanned with
 * Snyk Code in the benchmark harness (about a minute per repository); inside the service a code
 * patch is only checked for applicability and receives grade U (unverified -> engineer review).
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { promisify } = require('util');
const execFileAsync = promisify(require('child_process').execFile);
const YAML = require('yaml');

const W = { applies: 25, syntax: 15, resolved: 40, noNewRisk: 10, minimal: 10 };

// ------------------------------------------------------------------ diff application
function parseHunks(diffText) {
    const hunks = [];
    let cur = [];
    for (const line of diffText.replace(/\r\n/g, '\n').split('\n')) {
        if (/^(--- |\+\+\+ )/.test(line) || line === '---' || line === '+++') continue;
        if (line.startsWith('diff --git') || line.startsWith('index ')) continue;
        if (/^@@.*@@/.test(line)) { if (cur.length) hunks.push(cur); cur = []; continue; }
        if (line.startsWith('\\ No newline')) continue;
        if (line.startsWith('+')) cur.push(['+', line.slice(1)]);
        else if (line.startsWith('-')) cur.push(['-', line.slice(1)]);
        else if (line.startsWith(' ')) cur.push([' ', line.slice(1)]);
        else cur.push([' ', line]); // context line whose leading space was dropped
    }
    if (cur.length) hunks.push(cur);
    return hunks.map(h => {
        while (h.length && h[0][0] === ' ' && !h[0][1].trim()) h = h.slice(1);
        while (h.length && h[h.length - 1][0] === ' ' && !h[h.length - 1][1].trim()) h = h.slice(0, -1);
        return h;
    }).filter(h => h.some(([t]) => t === '+' || t === '-'));
}

const norm = s => s.split(/\s+/).filter(Boolean).join(' ');

function applyHunk(lines, hunk, near) {
    for (let fuzz = 0; fuzz < 3; fuzz++) {
        let h = hunk.slice();
        for (let i = 0; i < fuzz; i++) {
            if (h.length && h[0][0] === ' ') h = h.slice(1);
            if (h.length && h[h.length - 1][0] === ' ') h = h.slice(0, -1);
        }
        const old = h.filter(([t]) => t !== '+').map(([, c]) => c);
        if (!old.length) continue;
        const nf = lines.map(norm), no = old.map(norm);
        const hits = [];
        for (let i = 0; i + no.length <= nf.length; i++) {
            let ok = true;
            for (let j = 0; j < no.length && ok; j++) ok = nf[i + j] === no[j];
            if (ok) hits.push(i);
        }
        if (!hits.length) continue;
        const pos = hits.reduce((a, b) => (Math.abs(b - near) < Math.abs(a - near) ? b : a));
        const out = [];
        let k = pos;
        for (const [t, c] of h) {
            if (t === ' ') { out.push(lines[k]); k++; }
            else if (t === '-') k++;
            else out.push(c);
        }
        return lines.slice(0, pos).concat(out, lines.slice(pos + old.length));
    }
    return null;
}

function applyDiff(text, diffText, nearLine = 1) {
    const hunks = parseHunks(diffText);
    if (!hunks.length) return { ok: false, reason: 'NO_HUNKS' };
    let lines = text.split('\n');
    for (const h of hunks) {
        const r = applyHunk(lines, h, Math.max(0, nearLine - 1));
        if (!r) return { ok: false, reason: 'ANCHOR_NOT_FOUND' };
        lines = r;
    }
    const out = lines.join('\n');
    if (out === text) return { ok: false, reason: 'NO_CHANGE' };
    const changed = hunks.reduce((n, h) => n + h.filter(([t]) => t !== ' ').length, 0);
    return { ok: true, text: out, changedLines: changed };
}

// ------------------------------------------------------------------ scanners
// async: a sync spawn would block every other request for the 2-6 s a Trivy run takes
async function trivyFailures(yamlText, trivyBin = 'trivy') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asva-fqs-'));
    try {
        fs.writeFileSync(path.join(dir, 'manifest.yaml'), yamlText);
        const { stdout } = await execFileAsync(trivyBin, ['config', '--quiet', '--format', 'json', '--skip-check-update', dir],
            { encoding: 'utf-8', maxBuffer: 64 * 1024 * 1024 });
        const rep = JSON.parse(stdout);
        return (rep.Results || []).flatMap(r => (r.Misconfigurations || []).filter(m => m.Status === 'FAIL'));
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

// Escalation attempts re-score the same original artifact; scan it once.
// shortcut: unbounded per-process cache, add LRU eviction if a long-lived service scores thousands of artifacts
const beforeCache = new Map();
function trivyBefore(yamlText, trivyBin) {
    if (!beforeCache.has(yamlText)) beforeCache.set(yamlText, trivyFailures(yamlText, trivyBin).catch(e => { beforeCache.delete(yamlText); throw e; }));
    return beforeCache.get(yamlText);
}

// ------------------------------------------------------------------ score
function minimality(n) {
    if (n == null) return 0;
    if (n <= 10) return W.minimal;
    return Math.round(Math.max(0, W.minimal * (1 - (n - 10) / 40)) * 10) / 10;
}

function grade(score) { return score >= 90 ? 'A' : (score >= 50 ? 'B' : 'C'); }

/**
 * @param {Object} vuln       normalized ASVA finding (scanType, cweId, codeSnippet, iacContext, lineRange)
 * @param {string} patchDiff  unified diff returned by the SLM (after extractPatchDiff)
 * @param {Object} [options]  { trivyBin }
 * @returns {Promise<{fqs:number, grade:string, outcome:string, parts:Object, detail?:string, scoreTimeMs:number}>}
 */
async function scoreFix(vuln, patchDiff, options = {}) {
    const t0 = Date.now();
    const parts = { applies: 0, syntax: 0, resolved: 0, noNewRisk: 0, minimal: 0 };
    const done = (outcome, detail) => {
        const fqs = Math.round(Object.values(parts).reduce((a, b) => a + b, 0) * 10) / 10;
        // A needs S4: a regression with a small diff also reaches 90 points
        const g = fqs >= 90 && !parts.noNewRisk ? 'B' : grade(fqs);
        return { fqs, grade: g, outcome, parts, detail, scoreTimeMs: Date.now() - t0 };
    };
    if (!patchDiff || !patchDiff.trim()) return done('NO_OUTPUT');

    const isIaC = vuln.scanType === 'IAC' || /\.ya?ml$/i.test(vuln.filePath || '');
    const original = vuln.codeSnippet || '';
    if (!original) return done('NOT_APPLICABLE', 'no original artifact in diagnostic tuple');

    const applied = applyDiff(original, patchDiff, vuln.lineRange?.start || 1);
    if (!applied.ok) return done('NOT_APPLICABLE', applied.reason);
    parts.applies = W.applies;

    if (!isIaC) {
        // Code findings: only applicability is checked here; a Snyk Code re-scan of the
        // repository is required to claim S3 (see scripts/slm-benchmark/evaluate.py).
        const r = done('UNVERIFIED_CODE', 'code patch applies; re-scan with the SAST tool is required to resolve S2-S5');
        r.grade = 'U'; // unverified: never offered as a verified fix, escalated with the patch attached
        return r;
    }

    const unverified = detail => { const r = done('UNVERIFIED', detail); r.grade = 'U'; return r; };
    let orig;
    try { orig = YAML.parse(original) || {}; } catch (e) {
        return unverified('original artifact is not a parsable manifest (fragment?); cannot re-scan');
    }
    let docs;
    try {
        docs = YAML.parseAllDocuments(applied.text);
        if (docs.some(d => d.errors.length)) throw new Error(docs.find(d => d.errors.length).errors[0].message);
        docs = docs.map(d => d.toJS()).filter(Boolean);
    } catch (e) {
        return done('INVALID_SYNTAX', `yaml: ${e.message.split('\n')[0]}`);
    }
    const same = docs.length === 1 && docs[0].kind === orig.kind &&
        (docs[0].metadata || {}).name === (orig.metadata || {}).name;
    if (!same) return done('INVALID_SYNTAX', 'resource kind/name changed or not a single resource');
    parts.syntax = W.syntax;
    parts.minimal = minimality(applied.changedLines);

    const before = await trivyBefore(original, options.trivyBin);
    const guideline = vuln.iacContext?.guideline || '';
    const target = before.find(m => m.ID === vuln.cweId && guideline.startsWith(m.Message)) ||
        before.find(m => m.ID === vuln.cweId);
    // Without the finding reproduced on the original, "gone after the patch" proves nothing.
    if (!target) return unverified(`${vuln.cweId} not reproduced on the original artifact; cannot verify`);
    const after = await trivyFailures(applied.text, options.trivyBin);
    const key = m => `${m.ID}|${m.Message}`;
    if (after.some(m => key(m) === key(target))) return done('NOT_FIXED');
    parts.resolved = W.resolved;
    const beforeHC = new Set(before.filter(m => ['HIGH', 'CRITICAL'].includes(m.Severity)).map(key));
    const newHC = after.filter(m => ['HIGH', 'CRITICAL'].includes(m.Severity) && !beforeHC.has(key(m)));
    if (newHC.length) return done('REGRESSION', `new: ${[...new Set(newHC.map(m => m.ID))].join(', ')}`);
    parts.noNewRisk = W.noNewRisk;
    return done('FIXED');
}

module.exports = { scoreFix, applyDiff, parseHunks, WEIGHTS: W };
