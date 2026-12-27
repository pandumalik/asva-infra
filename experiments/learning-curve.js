#!/usr/bin/env node
// Can the classifier learn an engineer's policy? Offline simulation with the real app/utils/ml.js: no cluster, no database, no real findings.
//   node experiments/learning-curve.js OUT_DIR [ROUNDS=100] [SEEDS=10] [ARM,ARM,...]
// Every experiment gets its own OUT_DIR (experiments/results/vN); an existing result is never overwritten.
// Each round one service is scanned, the gate decides, a simulated engineer with a hidden policy answers, the models are retrained.
// Accuracy is measured on 400 High findings that are never used for training. High only: Critical is always held, and Low and Medium never are.
// The policies are invented, so the result says whether a policy CAN be learned, not how accurate the gate is on real findings.
const fs = require('fs');
const path = require('path');
const { execFile, execFileSync } = require('child_process');
const { idOf, toLabels } = require('../scripts/answers');

const POLICIES = {
    // needs only deployment facts
    context: (f) => (f.ingressExposure === 1 && f.exploitability !== 0) || (f.privilegedContext === 1 && f.filesystemMutability === 1),
    // needs the weakness type too
    weakness: (f) => f.dangerous && (f.ingressExposure === 1 || f.privilegedContext === 1),
    // every team accepts other weaknesses: needs weakness type and service
    team: (f) => f.teamRefuses,
    // as weakness, but half of the services change their exposure to the internet after round CHANGE_AT
    change: (f) => POLICIES.weakness(f),
    // control: there is nothing to learn, so accuracy must stay near 50%
    random: (f) => f.coin,
};
const CHANGE_AT = 50;
const WRONG_ANSWERS = 0.05; // share of answers in which the engineer makes a mistake
const ALL = ['severity', 'scanType', 'language', 'exploitability', 'ingressExposure', 'privilegedContext', 'filesystemMutability', 'repositoryName', 'cweId'];
// ml: the forest alone, trained on an answer for every finding. gate: the deployed rules, which learn only from what they held.
const ARMS = { hold: null, ml7: { features: ALL.slice(0, 7) }, ml9: { features: ALL },
    ml9small: { features: ALL, trees: 10 }, id3: { features: ALL, trees: 1, id3: true },
    gateFinding: { features: ALL, gate: 'finding' }, gateRun: { features: ALL, gate: 'run' }, gateNamed: { features: ALL, gate: 'named' },
    // without ML. memory: the deployed answer rule alone. lookup: majority of the answers for the same service and weakness type
    memory: { features: ALL, trees: 1, gate: 'named', memory: true }, lookup: { lookup: true } };

function rng(seed) { // mulberry32
    return () => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

function world(policy, seed) {
    const r = rng(seed * 7919), pick = (a) => a[Math.floor(r() * a.length)], bit = () => (r() < 0.5 ? 1 : 0);
    const rules = { SCA: Array.from({ length: 12 }, (_, i) => `CWE-${i}`), SAST: Array.from({ length: 6 }, (_, i) => `rule-${i}`), IAC: Array.from({ length: 6 }, (_, i) => `KSV-${i}`) };
    const dangerous = new Set(Object.values(rules).flatMap(a => a.filter((_, i) => i % 3 !== 2))); // two of three
    const services = ['JAVA', 'JAVA', 'JAVA', 'JAVA', 'JAVA', 'JAVA', 'JS', 'JS', 'JS', 'JS', 'JS', 'GO', 'GO', 'GO', 'GO'].map((language, i) => ({
        language, repositoryName: `service-${i}`, ingressExposure: bit(), privilegedContext: bit(), filesystemMutability: bit(),
        refuses: new Set(Object.values(rules).flat().filter(() => r() < 0.5)),
    }));
    let n = 0;
    const judge = (f, hidden) => (POLICIES[policy]({ ...f, ...hidden }) ? 'Hold' : 'Ignore'), secrets = new Map();
    const finding = (service) => {
        const { refuses, ...facts } = service, scanType = pick(['SCA', 'SCA', 'SCA', 'SAST', 'IAC']), cweId = pick(rules[scanType]);
        const f = { ...facts, severity: 'HIGH', scanType, cweId, cveId: scanType === 'SCA' ? `CVE-${++n}` : null, exploitability: scanType === 'SAST' ? bit() : null };
        const hidden = { dangerous: dangerous.has(cweId), teamRefuses: refuses.has(cweId), coin: r() < 0.5 };
        f.truth = judge(f, hidden);
        secrets.set(f, hidden);
        return f;
    };
    const stock = services.map(s => Array.from({ length: 12 }, () => finding(s)));
    const test = Array.from({ length: 400 }, () => finding(pick(services)));
    return {
        stock, test,
        change() { // the findings stay the same, only the deployment around them changes
            services.forEach((s, i) => { if (i % 2) return; s.ingressExposure = 1 - s.ingressExposure; stock[i].concat(test.filter(f => f.repositoryName === s.repositoryName)).forEach(f => { f.ingressExposure = s.ingressExposure; f.truth = judge(f, secrets.get(f)); }); });
        },
        // an unchanged service keeps its findings; two are fixed and three are new at every scan
        scan() { const i = Math.floor(r() * services.length); stock[i] = stock[i].slice(2).concat(finding(services[i]), finding(services[i]), finding(services[i])); return stock[i]; },
        answer: (truth) => (r() < WRONG_ANSWERS ? (truth === 'Hold' ? 'Ignore' : 'Hold') : truth),
    };
}

async function simulate(policy, armName, seed, rounds) {
    const arm = ARMS[armName], w = world(policy, seed), curve = [];
    let rows = [];
    const APP = path.join(__dirname, '../app/');
    require.cache[require.resolve(APP + 'utils/db')] = { exports: { loadDataFromDB: async () => rows, loadDataFromFile: () => rows } };
    const config = require(APP + 'config'), { features } = config;
    if (arm?.trees) config.NUM_TREES_RF = arm.trees; // before ml.js reads it
    const { getModels, setModels } = require(APP + 'models'), ml = require(APP + 'utils/ml');
    if (arm?.features) features.splice(0, features.length, ...arm.features);
    Math.random = rng(seed); // the forest draws from it
    let table = new Map();
    const kind = (f) => `${f.repositoryName}|${f.scanType}|${f.cweId}`;
    const decide = (f) => (!arm ? 'Hold' : arm.lookup ? (table.get(kind(f)) < 0 ? 'Ignore' : 'Hold') : arm.memory ? (rows.length ? ml.predict('Ignore', f) : 'Hold') : arm.id3 ? ml.predict(getModels().id3, f) : ml.predictWithRandomForest(getModels().rf, f));
    const score = (list) => {
        const d = list.map(f => [f.truth, decide(f)]), share = (t, x) => d.filter(([a, b]) => a === t && b === x).length / d.length;
        return { accuracy: share('Hold', 'Hold') + share('Ignore', 'Ignore'), unsafe: share('Hold', 'Ignore'), needless: share('Ignore', 'Hold') };
    };
    for (let round = 0; round <= rounds; round++) {
        // without the gate the labels do not depend on the decisions, so measuring every fifth round gives the same curve sooner
        const measure = arm?.gate || round % 5 === 0;
        if (policy === 'change' && round === CHANGE_AT + 1) w.change();
        if (arm?.lookup) {
            table = new Map();
            rows.forEach(d => table.set(kind(d), (table.get(kind(d)) || 0) + (d.deploymentDecision === 'Hold' ? 1 : -1)));
        } else if (arm && measure) {
            await ml.trainAndLoadModels();
            if (!arm.gate && rows.length) setModels({ ...getModels(), severities: undefined }); // no answer rules: every finding goes to the forest
        }
        const found = w.scan();
        const now = measure && score(found); // a scan as the gate would meet it: old findings and three new ones
        const open = measure && score(w.stock.flat()); // everything open in the 15 services
        if (measure) curve.push({ policy, arm: armName, seed, round, ...score(w.test), scanAccuracy: now.accuracy, scanUnsafe: now.unsafe, labels: rows.length, openAccuracy: open.accuracy, openUnsafe: open.unsafe, flips: '' });
        const label = (f, deploymentDecision) => rows.push({ ...f, scanId: `scan-${round}`, deploymentDecision });
        // the answers are drawn for every finding, so that all arms see the same sequence of scans and mistakes
        const answers = found.map(f => w.answer(f.truth)), held = arm?.gate && found.map(f => decide(f) === 'Hold');
        if (arm?.gate === 'run' || arm?.gate === 'named') { // the real code behind /approve, /reject and /reject ID ID
            const decisions = found.map((f, i) => ({ vulnerability: { ...f, slmVulnScoring: f.severity }, decision: held[i] ? 'Hold' : 'Ignore' }));
            const ids = found.filter((f, i) => held[i] && answers[i] === 'Hold').map(idOf);
            if (held.some(Boolean)) toLabels(decisions, ids.length ? 'rejected' : 'approved', arm.gate === 'named' ? ids : []).forEach(d => label(d.vulnerability, d.userDecision));
        } else if (arm) found.forEach((f, i) => (!arm.gate || held[i]) && label(f, answers[i]));
    }
    // same answers, trained ten times: the share of open findings that do not get the same decision every time
    const last = w.stock.flat(), seen = last.map(() => new Set());
    for (let i = 0; i < 10; i++) {
        if (arm?.features) { await ml.trainAndLoadModels(); if (!arm.gate) setModels({ ...getModels(), severities: undefined }); }
        last.forEach((f, k) => seen[k].add(decide(f)));
    }
    curve[curve.length - 1].flips = seen.filter(s => s.size > 1).length / last.length;
    return curve;
}

async function main() {
    const [out, rounds = 100, seeds = 10, only] = process.argv.slice(2);
    if (out === 'one') {
        const [policy, arm, seed, n] = process.argv.slice(3), log = console.log;
        console.log = console.warn = () => {};
        return log(JSON.stringify(await simulate(policy, arm, Number(seed), Number(n))));
    }
    if (!out) throw new Error('usage: learning-curve.js OUT_DIR [ROUNDS] [SEEDS]');
    if (fs.existsSync(path.join(out, 'curve.csv'))) throw new Error(`${out} already holds a result; use a new folder`);
    const arms = only ? only.split(',') : Object.keys(ARMS);
    if (arms.some(a => !(a in ARMS))) throw new Error(`arms are ${Object.keys(ARMS).join(', ')}`);
    fs.mkdirSync(out, { recursive: true }); // before the long part, so a bad path fails at once
    const git = (...a) => execFileSync('git', ['-C', __dirname, ...a], { encoding: 'utf8' }).trim();
    fs.writeFileSync(path.join(out, 'run.json'), JSON.stringify({ date: new Date().toISOString(), commit: git('rev-parse', 'HEAD'), uncommittedChanges: git('status', '--porcelain', '--untracked-files=no') !== '', rounds: Number(rounds), seeds: Number(seeds), arms }, null, 1) + '\n');
    const jobs = Object.keys(POLICIES).flatMap(p => arms.flatMap(a => Array.from({ length: Number(seeds) }, (_, s) => [p, a, s + 1])));
    const results = [];
    const worker = async () => { for (let j; (j = jobs.shift());) results.push(...await new Promise((ok, no) => execFile(process.execPath, [__filename, 'one', ...j, rounds].map(String), { maxBuffer: 1e8 }, (e, so, se) => (e ? no(new Error(se || e.message)) : ok(JSON.parse(so)))))); };
    await Promise.all(Array.from({ length: Math.max(1, require('os').cpus().length - 1) }, worker));
    const cols = Object.keys(results[0]);
    fs.writeFileSync(path.join(out, 'curve.csv'), [cols, ...results.map(r => cols.map(c => (typeof r[c] === 'number' ? +r[c].toFixed(4) : r[c])))].join('\n') + '\n');
    const avg = (rows, k) => (100 * rows.reduce((s, r) => s + r[k], 0) / rows.length).toFixed(1);
    for (const p of Object.keys(POLICIES)) for (const a of arms) {
        const at = (lo, hi) => results.filter(r => r.policy === p && r.arm === a && r.round >= lo && r.round <= hi), end = at(rounds - 9, rounds);
        console.log(p.padEnd(9), a.padEnd(12), `new findings: start ${avg(at(0, 0), 'accuracy')}  round 10 ${avg(at(10, 10), 'accuracy')}  last ten ${avg(end, 'accuracy')} (unsafe ${avg(end, 'unsafe')}, needless ${avg(end, 'needless')}) | whole scan: last ten ${avg(end, 'scanAccuracy')} (unsafe ${avg(end, 'scanUnsafe')}) | all open: last ten ${avg(end, 'openAccuracy')} (unsafe ${avg(end, 'openUnsafe')}), flips ${avg(at(Number(rounds), Number(rounds)), 'flips')}`);
    }
}
main().catch(e => { console.error(e.message); process.exit(1); });
