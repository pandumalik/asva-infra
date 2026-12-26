// What the gate does after an engineer's answer became training labels. Run: node scripts/test-labels.js
const assert = require('assert');
let rows;
require.cache[require.resolve('../utils/db')] = { exports: { loadDataFromDB: async () => rows, loadDataFromFile: () => rows } };
const { getModels } = require('../models');
const { trainAndLoadModels, predict, predictWithRandomForest } = require('../utils/ml');
console.log = () => {};

const finding = (severity, scanType = 'SCA') => ({ severity, scanType, language: 'JS' });
const label = (deploymentDecision) => ['HIGH', 'CRITICAL'].flatMap(s => ['SCA', 'IAC'].flatMap(t => Array(5).fill({ ...finding(s, t), deploymentDecision })));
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
    console.info('test-labels: all checks passed');
})().catch(e => { console.error(e); process.exit(1); });
