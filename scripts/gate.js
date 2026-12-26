#!/usr/bin/env node
// ASVA runner for the demo service. Same script in GitHub Actions and on a laptop.
//   node scripts/gate.js baseline --image REF --scan-id ID                     scan the image at build time and store it
//   node scripts/gate.js gate     --image REF --scan-id ID --baseline-id ID    full gate at promotion, plus drift since the build
//   node scripts/gate.js label    --scan-id ID                                 store the engineer's acceptance as training labels
// Env: ASVA_URL (default http://localhost:8080), SLM=off|explain|fix (default off)
// Any scanner or API failure exits 1: the gate fails closed.
const fs = require('fs');
const http = require('http');
const path = require('path');
const { execFile } = require('child_process');
const { mapVulnerabilities } = require('./transform');

const ROOT = path.join(__dirname, '..');
const SHOP = path.join(ROOT, 'demo-shop');
const OUT = path.join(ROOT, 'out');
const SERVICE = 'asva-demo-shop';
const URL_BASE = process.env.ASVA_URL || 'http://localhost:8080';
const SLM = process.env.SLM || 'off';

const mode = process.argv[2];
const arg = (k) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : undefined; };
const image = arg('image'), scanId = arg('scan-id'), baselineId = arg('baseline-id');

// async, so the scanners run side by side
function run(cmd, args, okCodes = [0]) {
    return new Promise((resolve, reject) => {
        // npm's snyk is a .cmd file on Windows, which only a shell can start
        execFile(cmd, args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, shell: process.platform === 'win32' && cmd === 'snyk' }, (err, stdout, stderr) => {
            if (!err || okCodes.includes(err.code)) return resolve(stdout);
            reject(new Error(`${cmd} failed (${err.code}): ${(stderr || stdout || err.message).slice(-1500)}`));
        });
    });
}

// plain http, because fetch gives up after five minutes and a language model on a CPU can take longer
function api(route, body, { raw = false } = {}) {
    return new Promise((resolve, reject) => {
        const req = http.request(URL_BASE + route, { method: body ? 'POST' : 'GET', agent: false, headers: body ? { 'Content-Type': 'application/json' } : {} }, (res) => {
            const chunks = [];
            res.on('data', c => chunks.push(c)).on('error', reject).on('end', () => {
                const data = Buffer.concat(chunks);
                if (res.statusCode >= 300) return reject(new Error(`${route} answered ${res.statusCode}: ${data.toString().slice(0, 500)}`));
                try { resolve(raw ? data : data.length ? JSON.parse(data) : null); } catch (e) { reject(e); }
            });
        });
        req.on('error', e => reject(new Error(`${route}: ${e.message || e.code}`)));
        req.end(body && JSON.stringify(body));
    });
}
const emit = (stage, data) => api('/events', { scanId, stage, ...data });

async function scan(tool, scanType, fn) {
    await emit('scan.stage', { tool, status: 'running' });
    const findings = mapVulnerabilities({ language: 'JS', scanType }, await fn());
    await emit('scan.stage', { tool, status: 'done' });
    console.log(`${tool}: ${findings.length} findings`);
    return findings;
}

const scanImage = () => scan('Trivy image', 'SCA', async () => {
    const report = JSON.parse(await run('trivy', ['image', '--quiet', '--scanners', 'vuln', '--format', 'json', image]));
    // the target must read the same in every scan of the artifact, because /compare matches on it
    report.Results = (report.Results || []).map(r => ({ ...r, Target: r.Target.replace(image, SERVICE) }));
    return report;
});

async function scanAll() {
    const manifest = path.join(OUT, 'rendered.yaml');
    fs.writeFileSync(manifest, await run('helm', ['template', SERVICE, path.join(SHOP, 'helm')]));
    const [tf, ...scans] = await Promise.all([
        run('node', [path.join(ROOT, 'app/scripts/terraform-context.js'), '--tf', path.join(SHOP, 'infra/terraform'), '--service', SERVICE, '--helm', manifest]),
        scan('Snyk Code', 'SAST', async () => {
            const file = path.join(OUT, 'snyk-code.json');
            fs.rmSync(file, { force: true }); // never read an earlier run's result
            await run('snyk', ['code', 'test', SHOP, `--json-file-output=${file}`], [0, 1]); // 1 = findings
            return JSON.parse(fs.readFileSync(file, 'utf8'));
        }),
        scanImage(),
        scan('Trivy config', 'IAC', async () => JSON.parse(await run('trivy', ['config', '--quiet', '--format', 'json', manifest]))),
        scan('Checkov', 'IAC', async () => JSON.parse(await run('docker', ['run', '--rm', '-v', `${path.join(SHOP, 'helm')}:/helm:ro`,
            'bridgecrew/checkov:3.3.0', '-d', '/helm', '--framework', 'helm', '-o', 'json'], [0, 1]))),
    ]);
    return { findings: scans.flat(), iacManifest: fs.readFileSync(manifest, 'utf8'), terraformControls: JSON.parse(tf).controls };
}

async function decide({ findings, ...context }) {
    const byScanType = {};
    findings.forEach(f => { byScanType[f.scanType] = (byScanType[f.scanType] || 0) + 1; });
    await emit('scan.normalized', { byScanType });
    const response = await api('/predict', {
        scanId, repositoryName: SERVICE, algorithm: 'rf', vulnerabilities: findings, ...context,
        contextMode: SLM === 'off' ? 'rules' : 'assist', enableSlm: false,
    });
    fs.writeFileSync(path.join(OUT, 'response.json'), JSON.stringify(response, null, 1));
    if (findings.length) await api('/vulnerability', response);
    return response;
}

// Runs after the decision is made and stored, so a model can never change it. Code findings only: a package is fixed by an upgrade.
async function suggestFixes(response) {
    const held = response.detailedDecisions.filter(d => d.decision === 'Hold' && d.vulnerability.scanType === 'SAST').map(d => d.vulnerability);
    if (!held.length) return;
    const fixes = await api('/predict', { scanId: `${scanId}-fix`, repositoryName: SERVICE, algorithm: 'rf', vulnerabilities: held, contextMode: 'off', enableSlm: true });
    fs.writeFileSync(path.join(OUT, 'fixes.json'), JSON.stringify(fixes, null, 1));
    say('\n### Suggested fixes for held code findings\nAdvice from a small language model. Not applied, and `VERIFIED` means the automatic checks passed, not that a person reviewed it.\n');
    fixes.detailedDecisions.filter(d => d.remediation).forEach(({ vulnerability: v, remediation: m }) =>
        say(`- ${v.filePath || ''} ${v.cweId || ''}: ${m.status} (${m.modelUsed || m.error})\n\n\`\`\`diff\n${m.patchDiff || ''}\n\`\`\``));
}

const summary = [];
const say = (line) => { console.log(line); summary.push(line); };

async function main() {
    if (!scanId || (mode !== 'label' && !image)) throw new Error('usage: gate.js baseline|gate|label --image REF --scan-id ID [--baseline-id ID]');
    if (!['off', 'explain', 'fix'].includes(SLM)) throw new Error('SLM must be off, explain or fix');
    fs.mkdirSync(OUT, { recursive: true });

    if (mode === 'label') {
        const held = JSON.parse(fs.readFileSync(path.join(OUT, 'response.json'), 'utf8')).detailedDecisions.filter(d => d.decision === 'Hold');
        await api('/vulnerability', { scanId, repositoryName: SERVICE, detailedDecisions: held.map(d => ({ ...d, userDecision: 'Ignore' })) });
        await api('/retrain');
        console.log(`${held.length} held findings stored as accepted; the models are retraining.`);
        return;
    }
    if (mode !== 'baseline' && mode !== 'gate') throw new Error(`unknown mode ${mode}`);

    fs.readdirSync(OUT).forEach(f => fs.rmSync(path.join(OUT, f))); // an earlier run's result must never pass for this one's
    await emit('scan.start', { service: SERVICE, language: 'js', helm: mode === 'gate' });
    const response = await decide(mode === 'baseline' ? { findings: await scanImage() } : await scanAll());
    const { totalFindings, holdCount } = response.triageSummary;

    if (mode === 'baseline') {
        say(`Build-time baseline \`${scanId}\`: ${totalFindings} known vulnerabilities in the image.`);
    } else {
        say(`## Gate decision: ${response.overallRecommendation === 'Deploy' ? 'DEPLOY' : 'HOLD'}`);
        say(`${holdCount} of ${totalFindings} findings are held. Scan \`${scanId}\`, image \`${image}\`.\n`);
        if (baselineId) {
            const drift = await api('/compare', { uatScanId: scanId, devScanId: baselineId, repositoryName: SERVICE });
            const fresh = drift.newVulnerabilities.filter(v => v.scanType === 'SCA');
            // an unknown baseline would report every finding as drift
            if (!drift.persistingVulnerabilities.length && !drift.fixedVulnerabilities.length) say(`Vulnerability drift: no stored findings for baseline \`${baselineId}\`, so drift cannot be told apart from old findings.\n`);
            else say(`Vulnerability drift since the build: **${fresh.length} new** dependency findings, ${fresh.filter(v => ['HIGH', 'CRITICAL'].includes(v.severity)).length} High or Critical.\n`);
            fresh.slice(0, 20).forEach(v => say(`- ${v.severity} ${v.cveId || ''} ${v.vulnerabilityName}`));
        }
        say('\n| Held finding | Layer | Scanner severity | In this deployment |\n|---|---|---|---|');
        response.detailedDecisions.filter(d => d.decision === 'Hold').slice(0, 40).forEach(({ vulnerability: v }) =>
            say(`| ${v.vulnerabilityName.replace(/[|\n]/g, ' ').slice(0, 110)} | ${v.scanType} | ${v.severity} | ${v.slmVulnScoring} |`));
        if (SLM === 'fix') await suggestFixes(response);
        fs.writeFileSync(path.join(OUT, 'report.pdf'), await api('/report', { scanId, repositoryName: SERVICE }, { raw: true }));
    }
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join('\n') + '\n');
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `decision=${response.overallRecommendation}\n`);
}

main().catch(e => { console.error(`GATE FAILED CLOSED: ${e.message}`); process.exit(1); });
