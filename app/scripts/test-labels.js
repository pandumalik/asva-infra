// What the gate does after an engineer's answer became training labels. Run: node scripts/test-labels.js
const assert = require('assert');
let rows;
require.cache[require.resolve('../utils/db')] = { exports: { loadDataFromDB: async () => rows, loadDataFromFile: () => rows } };
const { getModels } = require('../models');
const { trainAndLoadModels, predict, predictWithRandomForest, buildTree, buildRandomForest } = require('../utils/ml');
console.log = () => {};

const finding = (severity, scanType = 'SCA') => ({ severity, scanType, language: 'JS', repositoryName: 'a', exploitability: null, ingressExposure: null, privilegedContext: null, filesystemMutability: null, cweId: 'CWE-400', cveId: scanType === 'SCA' ? 'CVE-1' : null }); // null as in the database
let scan = 0;
const label = (deploymentDecision, n = 5, scanId = ++scan) => ['HIGH', 'CRITICAL'].flatMap(s => ['SCA', 'IAC'].flatMap(t => Array(n).fill({ ...finding(s, t), scanId, deploymentDecision })));
const decide = async (labels) => {
    rows = labels;
    await trainAndLoadModels();
    return ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(s => {
        const decision = predictWithRandomForest(getModels().rf, finding(s));
        assert.strictEqual(predict(getModels().id3, finding(s)), decision);
        return decision;
    });
};

(async () => {
    assert.deepStrictEqual(await decide([]), ['Ignore', 'Ignore', 'Hold', 'Hold']);
    assert.deepStrictEqual(await decide(label('Hold')), ['Ignore', 'Ignore', 'Hold', 'Hold'], 'a refusal must not hold Low and Medium');
    assert.deepStrictEqual(await decide(label('Ignore')), ['Ignore', 'Ignore', 'Ignore', 'Hold'], 'an approval releases High, never Critical');
    assert.strictEqual(predictWithRandomForest(getModels().rf, finding('HIGH', 'SAST')), 'Hold', 'an approval of SCA and IAC findings says nothing about SAST');
    assert.strictEqual(predictWithRandomForest(getModels().rf, { ...finding('HIGH'), repositoryName: 'b' }), 'Hold', 'an approval of one service says nothing about another');
    const high = (o, scanType) => predictWithRandomForest(getModels().rf, { ...finding('HIGH', scanType), ...o });
    assert.strictEqual(high({ cveId: 'CVE-2' }), 'Hold', 'a new vulnerability is held, also when its CWE was approved');
    assert.strictEqual(high({}, 'IAC'), 'Ignore', 'an approved rule is released wherever it is found in the service');
    assert.strictEqual(high({ cweId: 'KSV-1' }, 'IAC'), 'Hold', 'another rule was never approved');
    assert.deepStrictEqual(await decide([...label('Hold'), ...label('Ignore')]), ['Ignore', 'Ignore', 'Hold', 'Hold'], 'a tie releases nothing');
    assert.deepStrictEqual(await decide([...label('Ignore', 10), ...label('Hold', 3)]), ['Ignore', 'Ignore', 'Hold', 'Hold'], 'one refusal takes back one approval, also when it covers fewer findings');
    const elsewhere = label('Hold', 50).map(r => ({ ...r, repositoryName: 'b' }));
    assert.deepStrictEqual(await decide([...label('Ignore'), ...elsewhere]), ['Ignore', 'Ignore', 'Ignore', 'Hold'], 'a refusal of one service does not touch another');
    assert.deepStrictEqual(await decide([...label('Hold'), ...label('Ignore'), ...label('Ignore'), ...label('Ignore')]), ['Ignore', 'Ignore', 'Ignore', 'Hold'], 'a clear majority of approvals releases High');
    await decide([...label('Ignore'), ...label('Ignore', 5).map(r => ({ ...r, severity: 'LOW' }))]);
    // half of the trees for each side: the severity decides, whichever side was counted first
    const half = (a, b) => [...Array(25).fill(a), ...Array(25).fill(b)];
    for (const votes of [half('Hold', 'Ignore'), half('Ignore', 'Hold')]) assert.deepStrictEqual(['HIGH', 'LOW'].map(s => predictWithRandomForest(votes, finding(s))), ['Hold', 'Ignore'], 'a tied vote releases no High finding');
    for (const pair of [['Hold', 'Ignore'], ['Ignore', 'Hold']]) assert.strictEqual(buildTree(pair.map(d => ({ ...finding('HIGH'), deploymentDecision: d })), []), 'Hold', 'nor does a tied leaf');
    // every attribute has the same chance to be considered: without any signal, the first one drawn becomes the root
    const names = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'], same = Object.fromEntries(names.map(n => [n, 1]));
    const roots = {};
    buildRandomForest([{ ...same, deploymentDecision: 'Hold' }, { ...same, deploymentDecision: 'Ignore' }], names, 18000).filter(t => typeof t === 'object').forEach(t => { const k = Object.keys(t)[0]; roots[k] = (roots[k] || 0) + 1; });
    names.forEach(n => assert.ok(roots[n] > 850 && roots[n] < 1150, `${n} was drawn ${roots[n]} times, about 1000 expected`));
    // mixed answers, trained again: the forest must be the same one
    const mixed = Array.from({ length: 60 }, (_, i) => ({ ...finding('HIGH', ['SCA', 'IAC'][i % 2]), cweId: `CWE-${i % 7}`, ingressExposure: i % 3 ? 1 : 0, scanId: i, deploymentDecision: i % 5 < 2 ? 'Hold' : 'Ignore' }));
    await decide(mixed);
    const forest = JSON.stringify(getModels().rf);
    await decide(mixed);
    assert.strictEqual(JSON.stringify(getModels().rf), forest, 'the same answers give the same forest');
    console.info('test-labels: all checks passed');
})().catch(e => { console.error(e); process.exit(1); });
