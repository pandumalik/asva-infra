#!/usr/bin/env node
// One simulated year of promotions that starts from real scans: what the gate asks, what it lets through, and when it says DEPLOY by itself.
//   node experiments/one-year.js SCANS.sql OUT_DIR [SEEDS=10] [ARM,ARM,...]
// SCANS.sql is a dump of the gate's database. It stays outside this repository, and only totals over all services are written.
// The classifier is the real app/utils/ml.js, the meaning of the answers the real scripts/answers.js. The engineer, the policy and the events are invented.
const fs = require('fs');
const path = require('path');
const { execFile, execFileSync } = require('child_process');
const { idOf, toLabels } = require('../scripts/answers');

const WEEKS = 52; // every service is promoted once a week, as the owner reports for the real services
const NEW_PER_WEEK = 32 / 6 / (30 / 7); // new High and Critical per service: measured on six unchanged services, 21 Nov to 21 Dec 2026
const FIXED_AFTER_REFUSAL = 0.8;        // assumed: share of refused findings that is gone at the next scan of the service
const GONE_ANYWAY = 0.024;              // assumed: share of the others that disappears in a week through ordinary updates, about 10% a month
const ATTACK_PER_WEEK = 0.002;          // assumed: chance that a public attack appears for a CVE, about one in ten per year
const POLICIES = { weakness: (f) => f.cweId, team: (f) => `${f.repositoryName}|${f.cweId}`, random: (f) => `${f.repositoryName}|${idOf(f)}` };
const ARMS = {
    today: {}, memory: { memory: true },
    expire90: { expire: 90 }, expire30: { expire: 30 },     // approvals older than this do not count
    critical30: { critical: 30 }, critical90: { critical: 90 }, // an approved Critical CVE is released for this many days
    wrong15: { wrong: 0.15 }, wrong30: { wrong: 0.3 },
    medium: { medium: true },                               // Medium is held until it is answered
    quiet: { news: 0.1 }, quietCritical90: { news: 0.1, critical: 90 }, // a tenth of the new findings
};
const ONLY = { team: ['today', 'memory', 'critical90'], random: ['today', 'memory'] }; // the other setups run with the first policy only, to save time

// a number between 0 and 1 that depends only on its arguments, so every arm meets the same events
function chance(...parts) {
    let h = 2166136261;
    for (const c of parts.join('|')) h = Math.imul(h ^ c.charCodeAt(0), 16777619);
    h = Math.imul(h ^ (h >>> 16), 2246822507); h = Math.imul(h ^ (h >>> 13), 3266489909);
    return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
}
function poisson(mean, ...parts) { let k = 0, p = chance(...parts, 0); while (p > Math.exp(-mean)) p *= chance(...parts, ++k); return k; }

function readScans(file) {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/), start = lines.findIndex(l => l.startsWith('COPY public.vulnerabilities'));
    const cols = lines[start].match(/\((.*)\)/)[1].split(', ').map(c => c.replace(/"/g, '')), services = {};
    const num = (v) => (v === null ? null : Number(v));
    for (let i = start + 1; lines[i] !== '\\.'; i++) {
        const r = Object.fromEntries(lines[i].split('\t').map((v, k) => [cols[k], v === '\\N' ? null : v]));
        const severity = r.severity === 'CRITICAL' ? 'CRITICAL' : r.SLM_VULN_SCORING;
        if (r.engineerLabelled === 't' || r.scanId.startsWith('build-') || !['MEDIUM', 'HIGH', 'CRITICAL'].includes(severity)) continue;
        (services[r.repositoryName] = services[r.repositoryName] || []).push({
            repositoryName: r.repositoryName, language: r.language, scanType: r.scanType, severity, cweId: r.cweId, cveId: r.cveId,
            exploitability: num(r.exploitability), ingressExposure: num(r.ingressExposure), privilegedContext: num(r.privilegedContext), filesystemMutability: num(r.filesystemMutability),
        });
    }
    return Object.values(services);
}

async function simulate(file, policy, armName, seed) {
    const arm = ARMS[armName], wrong = arm.wrong ?? 0.05, APP = path.join(__dirname, '../app/');
    const byFinding = new Map(), remember = (f) => `${f.repositoryName}|${f.severity}|${idOf(f)}`;
    let rows = [], usable = [];
    require.cache[require.resolve(APP + 'utils/db')] = { exports: { loadDataFromDB: async () => usable, loadDataFromFile: () => usable } };
    if (arm.memory) require(APP + 'config').NUM_TREES_RF = 1; // it never looks at the forest
    const { getModels } = require(APP + 'models'), ml = require(APP + 'utils/ml');
    const templates = readScans(file), stock = templates.map(t => t.map((f, i) => ({ ...f, key: `${f.repositoryName}|old${i}` })));
    const attacked = new Map(); // CVE -> week of the public attack
    const mustHold = (f) => attacked.has(f.cveId) || chance(seed, 'policy', policy, POLICIES[policy](f)) < 0.5;
    const answersFor = (f, week, days) => (byFinding.get(remember(f)) || []).filter(r => (week - r.week) * 7 <= days);
    const accepted = (list) => new Set(list.filter(r => r.deploymentDecision === 'Ignore').map(r => r.scanId)).size > new Set(list.filter(r => r.deploymentDecision === 'Hold').map(r => r.scanId)).size;
    const decide = (f, week) => {
        if (f.severity === 'MEDIUM') return arm.medium && !accepted(answersFor(f, week, Infinity)) ? 'Hold' : 'Ignore';
        if (f.severity === 'CRITICAL') return arm.critical && accepted(answersFor(f, week, arm.critical)) ? 'Ignore' : 'Hold';
        return !usable.length ? 'Hold' : arm.memory ? ml.predict('Ignore', f) : ml.predictWithRandomForest(getModels().rf, f);
    };
    const train = async (week) => { usable = rows.filter(r => r.severity !== 'MEDIUM' && !(arm.expire && r.deploymentDecision === 'Ignore' && (week - r.week) * 7 > arm.expire)); await ml.trainAndLoadModels(); };
    const out = [];
    for (let week = 1; week <= WEEKS; week++) {
        stock.flat().filter(f => f.cveId && !attacked.has(f.cveId)).forEach(f => { if (chance(seed, 'attack', f.cveId, week) < ATTACK_PER_WEEK) attacked.set(f.cveId, week); });
        await train(week);
        for (const i of templates.keys()) {
            const name = templates[i][0].repositoryName, scanId = `${name}-${week}`, serious = templates[i].filter(f => f.severity !== 'MEDIUM');
            const share = templates[i].length / serious.length;
            // new findings look like the ones the service already has; a new package finding is a new CVE
            const count = poisson(week === 1 ? 0 : NEW_PER_WEEK * (arm.news ?? 1) * share, seed, 'new', name, week);
            for (let n = 0; n < count; n++) { const t = templates[i][Math.floor(chance(seed, 'pick', name, week, n) * templates[i].length)]; stock[i].push({ ...t, cveId: t.cveId && `NEW-${name}-${week}-${n}`, key: `${name}|${week}|${n}` }); }
            const found = stock[i], decisions = found.map(f => ({ vulnerability: { ...f, slmVulnScoring: f.severity }, decision: decide(f, week) }));
            const held = decisions.filter(d => d.decision === 'Hold').map(d => d.vulnerability), top = decisions.filter(d => d.vulnerability.severity !== 'MEDIUM');
            const bad = top.filter(d => mustHold(d.vulnerability)), passed = bad.filter(d => d.decision === 'Ignore'), high = top.filter(d => d.vulnerability.severity === 'HIGH');
            const known = (f) => accepted(answersFor(f, week, Infinity));
            const right = (list) => list.filter(d => (d.decision === 'Hold') === mustHold(d.vulnerability)).length;
            out.push({
                policy, arm: armName, seed, week, findings: top.length, high: high.length, highRight: right(high), runs: 1, deploy: held.length ? 0 : 1, deployWrong: !held.length && passed.length ? 1 : 0, clean: bad.length ? 0 : 1,
                asked: new Set(held.map(idOf)).size, askedAgain: new Set(held.filter(known).map(idOf)).size, askedMedium: new Set(held.filter(f => f.severity === 'MEDIUM').map(idOf)).size,
                onlyAcceptedCritical: held.length && held.every(f => f.severity === 'CRITICAL' && known(f)) ? 1 : 0,
                wrongRelease: passed.length, wrongCritical: passed.filter(d => d.vulnerability.severity === 'CRITICAL').length, attackedReleased: passed.filter(d => attacked.has(d.vulnerability.cveId)).length,
            });
            const says = (f) => (chance(seed, 'mistake', scanId, idOf(f)) < wrong) !== mustHold(f); // true: refuse
            const refused = [...new Set(held.filter(says).map(idOf))];
            if (held.length) toLabels(decisions, refused.length ? 'rejected' : 'approved', refused).forEach(d => {
                const row = { ...d.vulnerability, scanId, week, deploymentDecision: d.userDecision }, k = remember(row);
                rows.push(row);
                byFinding.set(k, (byFinding.get(k) || []).concat(row));
            });
            stock[i] = found.filter(f => chance(seed, 'gone', f.key, week) >= (refused.includes(idOf(f)) ? FIXED_AFTER_REFUSAL : GONE_ANYWAY));
        }
    }
    // same answers, trained again: how many open High findings change their decision
    await train(WEEKS);
    const open = stock.flat().filter(f => f.severity === 'HIGH'), before = open.map(f => decide(f, WEEKS));
    await train(WEEKS);
    out.forEach(r => { r.flips = 0; });
    out[out.length - 1].flips = open.filter((f, k) => decide(f, WEEKS) !== before[k]).length;
    // one row per week, summed over all services: single services must not be recognisable
    return Array.from({ length: WEEKS }, (_, w) => out.filter(r => r.week === w + 1).reduce((a, b) => Object.fromEntries(Object.keys(b).map(k => [k, ['policy', 'arm', 'seed', 'week'].includes(k) ? b[k] : a[k] + b[k]]))));
}

async function main() {
    const [file, out, seeds = 10, only] = process.argv.slice(2);
    if (out === 'one') {
        const [policy, arm, seed] = process.argv.slice(4), log = console.log;
        console.log = console.warn = () => {};
        return log(JSON.stringify(await simulate(file, policy, arm, Number(seed))));
    }
    if (!out) throw new Error('usage: one-year.js SCANS.sql OUT_DIR [SEEDS] [ARM,ARM,...]');
    if (fs.existsSync(path.join(out, 'weeks.csv'))) throw new Error(`${out} already holds a result; use a new folder`);
    const arms = only ? only.split(',') : Object.keys(ARMS);
    if (arms.some(a => !(a in ARMS))) throw new Error(`arms are ${Object.keys(ARMS).join(', ')}`);
    fs.mkdirSync(out, { recursive: true });
    const git = (...a) => execFileSync('git', ['-C', __dirname, ...a], { encoding: 'utf8' }).trim();
    fs.writeFileSync(path.join(out, 'run.json'), JSON.stringify({ date: new Date().toISOString(), commit: git('rev-parse', 'HEAD'), uncommittedChanges: git('status', '--porcelain', '--untracked-files=no') !== '', weeks: WEEKS, seeds: Number(seeds), arms, assumed: { NEW_PER_WEEK, FIXED_AFTER_REFUSAL, GONE_ANYWAY, ATTACK_PER_WEEK } }, null, 1) + '\n');
    const jobs = Object.keys(POLICIES).flatMap(p => arms.filter(a => !ONLY[p] || ONLY[p].includes(a)).flatMap(a => Array.from({ length: Number(seeds) }, (_, s) => [p, a, s + 1])));
    const results = [];
    const worker = async () => { for (let j; (j = jobs.shift());) results.push(...await new Promise((ok, no) => execFile(process.execPath, [__filename, file, 'one', ...j].map(String), { maxBuffer: 1e8 }, (e, so, se) => (e ? no(new Error(se || e.message)) : ok(JSON.parse(so)))))); };
    await Promise.all(Array.from({ length: Math.max(1, require('os').cpus().length - 1) }, worker));
    const cols = Object.keys(results[0]);
    fs.writeFileSync(path.join(out, 'weeks.csv'), [cols, ...results.map(r => cols.map(c => r[c]))].join('\n') + '\n');
    // the first 12 weeks are left out: the gate has no answers yet
    const sum = (list, k) => list.reduce((s, r) => s + (r[k] || 0), 0);
    for (const p of Object.keys(POLICIES)) for (const a of arms) {
        const all = results.filter(r => r.policy === p && r.arm === a), late = all.filter(r => r.week > 12);
        if (!all.length) continue;
        const pct = (k, of) => (100 * sum(late, k) / of).toFixed(1), per = (k) => (sum(late, k) / n).toFixed(2), n = sum(late, 'runs');
        console.log(`${p.padEnd(9)} ${a.padEnd(11)} DEPLOY ${pct('deploy', n)}% (with a wrong release inside ${pct('deployWrong', n)}%, clean ${pct('clean', n)}%, only accepted Critical ${pct('onlyAcceptedCritical', n)}%) | per run: findings ${per('findings')} asked ${per('asked')} again ${per('askedAgain')} Medium ${per('askedMedium')} | wrongly released ${pct('wrongRelease', sum(late, 'findings'))}% of findings, per run ${per('wrongRelease')}, Critical ${per('wrongCritical')}, attacked ${per('attackedReleased')} | High right ${pct('highRight', sum(late, 'high'))}% | flips ${sum(all, 'flips')}`);
    }
}
main().catch(e => { console.error(e.message); process.exit(1); });
