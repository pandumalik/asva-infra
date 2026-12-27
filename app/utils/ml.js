const { targetAttribute, features, USE_DATABASE, NUM_TREES_RF } = require('../config');
const { loadDataFromDB, loadDataFromFile } = require('./db');
const { getModels, setModels, getIsTraining, setIsTraining } = require('../models');

// A cluster is the triple every normalized finding carries: (language, scanType, severity).
// Contextual attributes (a4-a7) are often missing, so a tree path can dead-end; the cluster's
// learned majority label is used then, before falling back to the severity failsafe.
const MIN_CLUSTER_SUPPORT = 3;

// Severity the gate rates: an IaC compensating control may lower it by one level (utils/contextEnricher.js).
// Training rows carry no contextualSeverity, so for them this is the scanner severity.
const effectiveSeverity = (item) => item.contextualSeverity || item.severity;

const clusterKey = (item) =>
    [item.language, item.scanType, effectiveSeverity(item)].map(v => String(v ?? '').toUpperCase()).join('|');

function buildClusters(dataset) {
    const counts = {};
    dataset.forEach(item => {
        const key = clusterKey(item);
        counts[key] = counts[key] || {};
        counts[key][item[targetAttribute]] = (counts[key][item[targetAttribute]] || 0) + 1;
    });
    const clusters = {};
    for (const key in counts) {
        const n = Object.values(counts[key]).reduce((a, b) => a + b, 0);
        if (n < MIN_CLUSTER_SUPPORT) continue;
        const label = Object.keys(counts[key]).reduce((a, b) => counts[key][a] >= counts[key][b] ? a : b);
        clusters[key] = { label, support: n };
    }
    return clusters;
}

function failsafe(item) {
    const sev = effectiveSeverity(item);
    return (sev === 'HIGH' || sev === 'CRITICAL') ? 'Hold' : 'Ignore';
}

// Scored CRITICAL is always held, whatever a trained model says (hard floor of the gating policy).
const isCritical = (item) => item.severity === 'CRITICAL' || effectiveSeverity(item) === 'CRITICAL';

// Engineers are asked only about held findings, so labels say nothing about severities that were never held:
// without this, one stored refusal (only Hold labels) would hold every Low finding too.
// And a held kind of finding is released only when approvals outnumber refusals for it in the same service: on a tie the forest is a coin flip, and a kind nobody answered yet has no lead at all.
// The kind is the exact vulnerability for a package, so a newly published one is always held, and the scanner rule for code and configuration.
const answerKey = (item) => `${item.repositoryName}|${clusterKey(item)}|${item.cveId || item.cweId}`;
const failsafeRules = (item) => {
    const { severities, refusalLead } = getModels();
    return !!severities && (!severities.has(effectiveSeverity(item)) || (failsafe(item) === 'Hold' && !(refusalLead[answerKey(item)] < 0)));
};

function fallback(item) {
    const cluster = (getModels().clusters || {})[clusterKey(item)];
    // Missing context never releases a HIGH or CRITICAL finding: a cluster majority may only hold it.
    if (cluster && (failsafe(item) === 'Ignore' || cluster.label === 'Hold')) return cluster.label;
    return failsafe(item);
}

// Seeded (mulberry32) and restarted for every forest: the same answers must always give the same decisions, also after a restart.
let seed;
function random() {
    seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}

function calculateEntropy(dataset) {
    const counts = {};
    const total = dataset.length;
    if (total === 0) return 0;

    dataset.forEach(item => {
        const label = item[targetAttribute];
        counts[label] = (counts[label] || 0) + 1;
    });
    let entropy = 0;
    for (const label in counts) {
        const probability = counts[label] / total;
        entropy -= probability * Math.log2(probability);
    }
    return entropy;
}

function calculateInformationGain(dataset, attribute) {
    const parentEntropy = calculateEntropy(dataset);
    const total = dataset.length;
    const uniqueValues = [...new Set(dataset.map(item => item[attribute]))];

    let weightedEntropy = 0;
    uniqueValues.forEach(value => {
        const subset = dataset.filter(item => item[attribute] === value);
        const subsetEntropy = calculateEntropy(subset);
        weightedEntropy += (subset.length / total) * subsetEntropy;
    });

    return parentEntropy - weightedEntropy;
}

function findBestAttribute(dataset, attributes, isRandomForest = false) {
    let bestAttribute = '';
    let maxGain = -1;

    let attributesToConsider = attributes;
    if (isRandomForest) {
        const numFeaturesToSelect = Math.floor(Math.sqrt(attributes.length)) || 1;
        attributesToConsider = attributes.map(a => [random(), a]).sort((a, b) => a[0] - b[0]).slice(0, numFeaturesToSelect).map(([, a]) => a); // every attribute has the same chance
    }

    attributesToConsider.forEach(attribute => {
        const attrKey = attribute.replace(/"/g, '');
        const gain = calculateInformationGain(dataset, attrKey);
        if (gain > maxGain) {
            maxGain = gain;
            bestAttribute = attribute;
        }
    });

    return bestAttribute;
}

function getMajorityClass(dataset) {
    if (dataset.length === 0) return 'Ignore';
    const counts = {};
    dataset.forEach(item => {
        const label = item[targetAttribute];
        counts[label] = (counts[label] || 0) + 1;
    });
    if (counts.Hold === counts.Ignore) return failsafe(dataset[0]); // a tie decides nothing
    return Object.keys(counts).reduce((a, b) => counts[a] > counts[b] ? a : b);
}

function buildTree(dataset, attributes, isRandomForest = false) {
    const uniqueLabels = [...new Set(dataset.map(item => item[targetAttribute]))];
    if (uniqueLabels.length === 1) return uniqueLabels[0];

    if (attributes.length === 0) return getMajorityClass(dataset);

    const bestAttribute = findBestAttribute(dataset, attributes, isRandomForest);

    if (!bestAttribute) return getMajorityClass(dataset);
    const tree = { [bestAttribute]: {} };
    const remainingAttributes = attributes.filter(attr => attr !== bestAttribute);

    const attrKey = bestAttribute.replace(/"/g, '');
    const uniqueValues = [...new Set(dataset.map(item => item[attrKey]))];

    uniqueValues.forEach(value => {
        const subset = dataset.filter(item => item[attrKey] === value);
        if (subset.length === 0) {
            tree[bestAttribute][value] = getMajorityClass(dataset);
        } else {
            tree[bestAttribute][value] = buildTree(subset, remainingAttributes, isRandomForest);
        }
    });

    return tree;
}

function buildRandomForest(dataset, attributes, numTrees) {
    seed = 1;
    const forest = [];
    for (let i = 0; i < numTrees; i++) {
        const sample = [];
        for (let j = 0; j < dataset.length; j++) {
            sample.push(dataset[Math.floor(random() * dataset.length)]);
        }
        forest.push(buildTree(sample, attributes, true));
    }
    return forest;
}

function predict(tree, newItem) {
    if (isCritical(newItem)) return 'Hold';
    if (failsafeRules(newItem)) return failsafe(newItem);
    if (tree === null) {
        console.log("Cold-Start (predict): Model is null (still initializing).");
        return failsafe(newItem);
    }
    if (typeof tree === 'string') return tree;
    const attribute = Object.keys(tree)[0];

    if (!attribute) {
        console.log("Cold-Start (predict): Reached empty node for:", newItem);
        return fallback(newItem);
    }

    const attrKey = attribute.replace(/"/g, '');
    // unset context attributes are stored as NULL, so trees branch on "null"; undefined must match that branch
    const value = attrKey === 'severity' ? effectiveSeverity(newItem) : (newItem[attrKey] ?? null);

    if (!tree[attribute] || tree[attribute][value] === undefined) {
        return fallback(newItem);
    }
    return predict(tree[attribute][value], newItem);
}

function predictWithRandomForest(forest, newItem) {
    if (isCritical(newItem)) return 'Hold';
    if (failsafeRules(newItem)) return failsafe(newItem);
    if (forest === null) {
        console.log("Cold-Start (RF): Model is null (still initializing).");
        return failsafe(newItem);
    }
    if (forest.length === 0) {
        console.log("Cold-Start (RF): Forest is empty (no training data).");
        return failsafe(newItem);
    }

    const predictions = forest.map(tree => predict(tree, newItem));

    const votes = {};
    predictions.forEach(p => {
        votes[p] = (votes[p] || 0) + 1;
    });

    const validVotes = Object.keys(votes);

    if (validVotes.length === 0) {
        console.log("Cold-Start (RF): No valid votes from forest.");
        return fallback(newItem);
    }

    if (votes.Hold === votes.Ignore) return failsafe(newItem); // a tie decides nothing
    return validVotes.reduce((a, b) => votes[a] > votes[b] ? a : b);
}

async function trainAndLoadModels() {
    if (getIsTraining()) {
        console.warn("Retraining request ignored: a training process is already active.");
        return;
    }
    setIsTraining(true);
    console.log("Starting model training process...");
    try {
        const data = USE_DATABASE ? await loadDataFromDB() : loadDataFromFile();
        let newModels = {};

        if (data.length === 0) {
            console.warn("Training data is empty. Models will be empty and rely on fail-safe logic.");
            newModels.id3 = {};
            newModels.rf = [];
            newModels.clusters = {};
        } else {
            console.log("Building ID3 model...");
            newModels.id3 = buildTree(data, features, false);
            console.log("ID3 model built.");
            console.log("Building Random Forest model...");
            newModels.rf = buildRandomForest(data, features, NUM_TREES_RF);
            console.log("Random Forest model built.");
            newModels.clusters = buildClusters(data);
            newModels.severities = new Set(data.map(effectiveSeverity));
            newModels.refusalLead = {};
            // one answer counts once, however many findings it covered: else refusing 5 could not take back an approval of 10
            const answers = new Map(data.map(d => [`${d.scanId}|${answerKey(d)}|${d[targetAttribute]}`, d]));
            answers.forEach(d => { const k = answerKey(d); newModels.refusalLead[k] = (newModels.refusalLead[k] || 0) + (d[targetAttribute] === 'Hold' ? 1 : -1); });
            console.log(`Built ${Object.keys(newModels.clusters).length} (language, scanType, severity) clusters.`);
        }

        setModels(newModels);
        console.log("All models are trained and loaded.");
    } catch (error) {
        console.error("CRITICAL: Model training failed:", error.message);
    } finally {
        setIsTraining(false);
    }
}

module.exports = {
    predict,
    predictWithRandomForest,
    trainAndLoadModels,
    buildClusters,
    buildTree,
    buildRandomForest,
    clusterKey
};