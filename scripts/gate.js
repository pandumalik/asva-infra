#!/usr/bin/env node
// ASVA runner for the demo service, or for a service of another repository (SERVICE_PATH). Same script in GitHub Actions and on a laptop.
//   node scripts/gate.js scan     --tool NAME --image REF --scan-id ID         one scanner, result in out/ (GitHub runs them as parallel jobs)
//   node scripts/gate.js baseline --image REF --scan-id ID [--scans DIR]       scan at build time and store the result
//   node scripts/gate.js gate     --image REF --scan-id ID --baseline-id ID [--scans DIR]   full gate at promotion, plus drift since the build
//   node scripts/gate.js label    --scan-id ID --decision approved|rejected [--refused "ID ID"]    store the engineer's answer as training labels
//   node scripts/gate.js event    --scan-id ID --stage NAME --data JSON        one line for the dashboard
// --scans DIR takes the results of earlier "scan" runs; without it every scanner runs here.
// Env: ASVA_URL (default http://localhost:8080), SLM=off|explain|fix (default off)
//      SERVICE_PATH=<repository>/apps/<go|java|node>/<name>, with its chart in <repository>/helm/<name>. Only the source is scanned: no image, no --image.
// Any scanner or API failure exits 1: the gate fails closed.
const fs = require('fs');
const http = require('http');
const path = require('path');
const { execFile } = require('child_process');
const { mapVulnerabilities } = require('./transform');
const { idOf, parseIds, toLabels } = require('./answers');

const ROOT = path.join(__dirname, '..');
const SHOP = path.join(ROOT, 'demo-shop');
const OUT = path.join(ROOT, 'out');
const EXTERNAL = process.env.SERVICE_PATH && path.resolve(process.env.SERVICE_PATH);
const SOURCE = EXTERNAL || SHOP;
const SERVICE = EXTERNAL ? path.basename(EXTERNAL) : 'asva-demo-shop';
const LANGUAGE = EXTERNAL ? { go: 'GO', java: 'JAVA', node: 'JS' }[path.basename(path.dirname(EXTERNAL))] : 'JS';
const CHART = EXTERNAL ? path.join(EXTERNAL, '../../../helm', SERVICE) : path.join(SHOP, 'helm');
const HAS_CHART = fs.existsSync(CHART);
// the gate decides about production, so the chart is read with its production values
const prodValues = HAS_CHART && fs.readdirSync(CHART).filter(f => /^values-(.+-)?prod\.yaml$/.test(f)).sort()[0];
const URL_BASE = process.env.ASVA_URL || 'http://localhost:8080';
const SLM = process.env.SLM || 'off';

const mode = process.argv[2];
const arg = (k) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : undefined; };
const image = arg('image'), scanId = arg('scan-id'), baselineId = arg('baseline-id'), scansDir = arg('scans');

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

// Starts an empty SonarQube, analyses the code and returns its issues and hotspots. Nothing outlives the run.
async function sonarQube() {
    const name = `asva-sonar-${process.pid}`;
    await run('docker', ['run', '-d', '--name', name, '-p', '127.0.0.1::9000', '-e', 'SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true', 'sonarqube:9.9.8-community']);
    try {
        const host = (await run('docker', ['port', name, '9000'])).trim();
        const login = ['admin', 'admin']; // the default of an empty server that only this machine can reach
        const get = async (route) => {
            const res = await fetch(`http://${host}/api/${route}`, { headers: { Authorization: `Basic ${Buffer.from(login.join(':')).toString('base64')}` } });
            if (!res.ok) throw new Error(`SonarQube ${route} answered ${res.status}`);
            return res.json();
        };
        const until = async (what, test) => {
            for (let i = 0; i < 120; i++) {
                if (await test().catch(() => false)) return;
                await new Promise(r => setTimeout(r, 2000));
            }
            throw new Error(`SonarQube: ${what} took more than 4 minutes`);
        };
        await until('start', async () => (await get('system/status')).status === 'UP');
        await run('docker', ['run', '--rm', '--network', `container:${name}`, '-v', `${SOURCE}:/usr/src:ro`, 'sonarsource/sonar-scanner-cli:11',
            '-Dsonar.host.url=http://localhost:9000', `-Dsonar.projectKey=${SERVICE}`, `-Dsonar.login=${login[0]}`, `-Dsonar.password=${login[1]}`,
            '-Dsonar.working.directory=/tmp/scanner', '-Dsonar.scm.disabled=true', '-Dsonar.java.binaries=.']); // Java is not compiled here, and the scanner refuses to start without this
        await until('analysis', async () => {
            const { queue, current } = await get(`ce/component?component=${SERVICE}`);
            return !queue.length && current?.status === 'SUCCESS';
        });
        const all = async (route, key) => {
            const items = [];
            for (let p = 1, total = 1; items.length < total; p++) {
                const page = await get(`${route}&ps=500&p=${p}`);
                if (!page[key].length && items.length < page.paging.total) throw new Error(`SonarQube sent ${items.length} of ${page.paging.total} ${key}`);
                items.push(...page[key]);
                total = page.paging.total;
            }
            return items;
        };
        const issues = await all(`issues/search?componentKeys=${SERVICE}&types=VULNERABILITY`, 'issues');
        return { paging: {}, issues, hotspots: await all(`hotspots/search?projectKey=${SERVICE}`, 'hotspots') };
    } finally {
        await run('docker', ['rm', '-f', name]);
    }
}

async function snykJson(args) {
    const file = path.join(OUT, `snyk-${args[0]}.json`);
    fs.rmSync(file, { force: true }); // never read an earlier run's result
    await run('snyk', [...args, `--json-file-output=${file}`], [0, 1]); // 1 = findings
    return JSON.parse(fs.readFileSync(file, 'utf8'));
}

async function renderChart(file) {
    fs.writeFileSync(file, await run('helm', ['template', SERVICE, CHART, ...(prodValues ? ['-f', path.join(CHART, prodValues)] : [])]));
    return file;
}

const TOOLS = {
    'SonarQube': ['SAST', sonarQube],
    'Snyk Code': ['SAST', () => snykJson(['code', 'test', SHOP])],
    'Snyk Container': ['SCA', async () => {
        const report = await snykJson(['container', 'test', image, '--exclude-app-vulns']); // Trivy covers the npm packages
        // Snyk lists a weakness once for every dependency path that leads to it
        report.vulnerabilities = [...new Map(report.vulnerabilities.map(v => [`${v.id}|${v.packageName}`, v])).values()];
        return report;
    }],
    'Trivy image': ['SCA', async () => {
        const report = JSON.parse(await run('trivy', ['image', '--quiet', '--scanners', 'vuln', '--format', 'json', image]));
        // the target must read the same in every scan of the artifact, because /compare matches on it
        report.Results = (report.Results || []).map(r => ({ ...r, Target: r.Target.replace(image, SERVICE) }));
        return report;
    }],
    'Trivy config': ['IAC', async () => {
        // a name without the folder: the target is part of the finding, and /compare matches on it
        const dir = fs.mkdtempSync(path.join(OUT, 'chart-'));
        await renderChart(path.join(dir, 'rendered.yaml'));
        return JSON.parse(await run('trivy', ['config', '--quiet', '--format', 'json', dir]));
    }],
    'Checkov': ['IAC', async () => JSON.parse(await run('docker', ['run', '--rm', '-v', `${CHART}:/helm:ro`,
        'bridgecrew/checkov:3.3.0', '-d', '/helm', '--framework', 'helm', '-o', 'json', ...(prodValues ? ['--var-file', `/helm/${prodValues}`] : [])], [0, 1]))],
    'Trivy packages': ['SCA', async () => {
        const report = JSON.parse(await run('trivy', ['fs', '--quiet', '--scanners', 'vuln', '--format', 'json', SOURCE]));
        if (!report.Results) throw new Error('no dependency list found (go.mod, pom.xml or a lock file)'); // it would look like a clean service
        return report;
    }],
};
// without an image the packages come from the dependency files; Snyk Code is left out until the owner of the code allows an upload to Snyk
(EXTERNAL ? ['Snyk Code', 'Snyk Container', 'Trivy image'] : ['Trivy packages']).forEach(tool => delete TOOLS[tool]);
const scanFile = (dir, tool) => path.join(dir, `scan-${tool.replace(' ', '-')}.json`);

async function scan(tool) {
    if (!TOOLS[tool]) throw new Error(`unknown tool ${tool}; choose from ${Object.keys(TOOLS).join(', ')}`);
    const [scanType, fn] = TOOLS[tool];
    await emit('scan.stage', { tool, status: 'running' });
    try {
        const findings = scanType === 'IAC' && !HAS_CHART ? [] : mapVulnerabilities({ language: LANGUAGE, scanType }, await fn());
        await emit('scan.stage', { tool, status: 'done', findings: findings.length });
        console.log(`${tool}: ${findings.length} findings`);
        return findings;
    } catch (e) {
        await emit('scan.stage', { tool, status: 'failed' }).catch(() => {}); // the scanner's own error matters more
        throw e;
    }
}

// a scanner without a result file stops the run: a missing scan must not look like a clean one
const loadScans = (dir) => Object.keys(TOOLS).flatMap(tool => JSON.parse(fs.readFileSync(scanFile(dir, tool), 'utf8')));

async function deploymentContext() {
    if (!HAS_CHART) return {}; // every finding then keeps the scanner's severity
    const manifest = await renderChart(path.join(OUT, 'rendered.yaml'));
    if (EXTERNAL) return { iacManifest: fs.readFileSync(manifest, 'utf8') };
    const tf = await run('node', [path.join(ROOT, 'app/scripts/terraform-context.js'), '--tf', path.join(SHOP, 'infra/terraform'), '--service', SERVICE, '--helm', manifest]);
    return { iacManifest: fs.readFileSync(manifest, 'utf8'), terraformControls: JSON.parse(tf).controls };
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
    const fixes = await api('/predict', { scanId: `${scanId}-fix`, repositoryName: SERVICE, algorithm: 'rf', vulnerabilities: held, contextMode: 'off', enableSlm: true, adviceFor: scanId });
    fs.writeFileSync(path.join(OUT, 'fixes.json'), JSON.stringify(fixes, null, 1));
    say('\n### Suggested fixes for held code findings\nAdvice from a small language model. Not applied, and `VERIFIED` means the automatic checks passed, not that a person reviewed it.\n');
    fixes.detailedDecisions.filter(d => d.remediation).forEach(({ vulnerability: v, remediation: m }) =>
        say(`- ${v.filePath || ''} ${v.cweId || ''}: ${m.status} (${m.modelUsed || m.error})\n\n\`\`\`diff\n${m.patchDiff || ''}\n\`\`\``));
}

const summary = [];
const say = (line) => { console.log(line); summary.push(line); };

async function main() {
    const usage = 'usage: gate.js scan|baseline|gate|label|event --scan-id ID [--image REF] [--tool NAME] [--baseline-id ID] [--scans DIR] [--decision approved|rejected [--refused "ID ID"]] [--stage NAME --data JSON]';
    if (!['scan', 'baseline', 'gate', 'label', 'event'].includes(mode) || !scanId) throw new Error(usage);
    if (['scan', 'baseline', 'gate'].includes(mode) && !image && !EXTERNAL) throw new Error(usage);
    if (!LANGUAGE || !fs.existsSync(SOURCE)) throw new Error(`SERVICE_PATH must be an existing apps/<go|java|node>/<name> folder, not ${SOURCE}`);
    if (!['off', 'explain', 'fix'].includes(SLM)) throw new Error('SLM must be off, explain or fix');
    fs.mkdirSync(OUT, { recursive: true });

    if (mode === 'event') return emit(arg('stage'), JSON.parse(arg('data') || '{}'));
    if (mode === 'scan') {
        const tool = arg('tool'), findings = await scan(tool);
        return fs.writeFileSync(scanFile(OUT, tool), JSON.stringify(findings));
    }
    if (mode === 'label') {
        const decisions = JSON.parse(fs.readFileSync(path.join(OUT, 'response.json'), 'utf8')).detailedDecisions;
        const { ids, unknown } = parseIds(arg('refused') || '', decisions);
        if (unknown.length) throw new Error(`not in this run: ${unknown.join(' ')}`);
        const answered = toLabels(decisions, arg('decision'), ids);
        await api('/vulnerability', { scanId, repositoryName: SERVICE, detailedDecisions: answered });
        await api('/retrain');
        console.log(`${answered.length} findings stored, ${answered.filter(d => d.userDecision === 'Hold').length} of them refused; the models are retraining.`);
        return;
    }

    const scans = scansDir && loadScans(scansDir); // read before out/ is emptied
    fs.readdirSync(OUT).forEach(f => fs.rmSync(path.join(OUT, f), { recursive: true })); // an earlier run's result must never pass for this one's
    if (!scans) await emit('scan.start', { service: SERVICE, kind: mode }); // in GitHub Actions the first job sends it
    const context = await deploymentContext();
    const response = await decide({ findings: scans || (await Promise.all(Object.keys(TOOLS).map(scan))).flat(), ...context });
    const { totalFindings, holdCount } = response.triageSummary;

    if (mode === 'baseline') {
        const sca = response.detailedDecisions.filter(d => d.vulnerability.scanType === 'SCA').length;
        say(`Build-time baseline \`${scanId}\`: ${totalFindings} findings, ${sca} of them known vulnerabilities in the image. The gate would hold ${holdCount}; before production this is a report, not a block.`);
    } else {
        say(`## Gate decision: ${response.overallRecommendation === 'Deploy' ? 'DEPLOY' : 'HOLD'}`);
        say(`${holdCount} of ${totalFindings} findings are held. Scan \`${scanId}\`, ${image ? `image \`${image}\`` : `service \`${SERVICE}\``}.\n`);
        if (!HAS_CHART) say('This service has no Helm chart: its deployment was not scanned.\n');
        if (baselineId) {
            const drift = await api('/compare', { uatScanId: scanId, devScanId: baselineId, repositoryName: SERVICE });
            const isPackage = v => v.scanType === 'SCA';
            const fresh = drift.newVulnerabilities.filter(isPackage), known = drift.persistingVulnerabilities.filter(isPackage), gone = drift.fixedVulnerabilities.filter(isPackage);
            const serious = fresh.filter(v => ['HIGH', 'CRITICAL'].includes(v.severity));
            // an unknown baseline would report every finding as drift
            const comparable = known.length + gone.length > 0;
            if (!comparable) say(`Vulnerability drift: no stored findings for baseline \`${baselineId}\`, so drift cannot be told apart from old findings.\n`);
            else say(`Vulnerability drift since the build: **${fresh.length} new** dependency findings, ${serious.length} High or Critical.\n`);
            await emit('drift', { baselineId, baselineAt: drift.devScannedAt, comparable, fresh: fresh.length, serious: serious.length, known: known.length, gone: gone.length,
                items: fresh.slice(0, 50).map(v => ({ severity: v.severity, id: v.cveId, name: v.vulnerabilityName.slice(0, 160) })) });
            if (comparable) fresh.slice(0, 20).forEach(v => say(`- ${v.severity} ${v.cveId || ''} ${v.vulnerabilityName}`));
        }
        say('\n| ID | Held finding | Layer | Scanner severity | In this deployment |\n|---|---|---|---|---|');
        response.detailedDecisions.filter(d => d.decision === 'Hold').slice(0, 200).forEach(({ vulnerability: v }) =>
            say(`| ${idOf(v)} | ${v.vulnerabilityName.replace(/[|\n]/g, ' ').slice(0, 110)} | ${v.scanType} | ${v.severity} | ${v.slmVulnScoring} |`));
        if (holdCount > 200) say(`\n${holdCount - 200} more held findings are only in the PDF report.`);
        if (SLM === 'fix') await suggestFixes(response);
        fs.writeFileSync(path.join(OUT, 'report.pdf'), await api('/report', { scanId, repositoryName: SERVICE }, { raw: true }));
    }
    fs.writeFileSync(path.join(OUT, 'summary.md'), summary.join('\n') + '\n');
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join('\n') + '\n');
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `decision=${response.overallRecommendation}\n`);
}

main().catch(e => { console.error(`GATE FAILED CLOSED: ${e.message}`); process.exit(1); });
