// Self-check for the cross-layer context enricher and the RF/ID3 cluster fallback.
// Run: node scripts/test-context.js [rendered-manifest.yaml ...]
const assert = require('assert');
const fs = require('fs');
const { extractControls, parseJudgement, enrichFindings, ruleJudge, hybridJudge } = require('../utils/contextEnricher');
const { setModels } = require('../models');
const { predict, predictWithRandomForest, buildClusters } = require('../utils/ml');

const WAF_MANIFEST = `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations:
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
    nginx.ingress.kubernetes.io/enable-owasp-core-rules: "true"
    nginx.ingress.kubernetes.io/modsecurity-snippet: |
      SecRuleEngine On
    nginx.ingress.kubernetes.io/limit-rps: "10"
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: web }
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext: { runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false }
`;
const INTERNAL_MANIFEST = `
apiVersion: v1
kind: Service
metadata: { name: api }
spec: { type: ClusterIP }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: api }
spec: { template: { spec: { containers: [{ name: api, image: api }] } } }
`;

(async () => {
    // 1. control extraction
    const c = extractControls(WAF_MANIFEST);
    assert.deepStrictEqual(c.controls.map(x => x.kind).sort(), ['nonRoot', 'rateLimit', 'readOnlyRootFs', 'waf']);
    assert.strictEqual(c.exposed, true);
    assert.strictEqual(c.privileged, false);
    assert.strictEqual(c.mutableFs, false);

    // 2. rule judge: XSS behind a WAF -> full, one level lower; CRITICAL stays >= HIGH; IaC untouched
    const findings = [
        { scanType: 'SAST', severity: 'HIGH', language: 'JS', cweId: 'CWE-79', vulnerabilityName: 'XSS' },
        { scanType: 'SAST', severity: 'CRITICAL', language: 'JAVA', cweId: 'CWE-89' },
        { scanType: 'SAST', severity: 'HIGH', language: 'GO', cweId: 'CWE-798' },
        { scanType: 'IAC', severity: 'HIGH', language: 'IAC' },
    ];
    const s = await enrichFindings(findings, WAF_MANIFEST, { mode: 'rules' });
    assert.strictEqual(findings[0].context.covered, 'full');
    assert.strictEqual(findings[0].contextualSeverity, 'MEDIUM');
    assert.strictEqual(findings[0].exploitability, 0);
    assert.strictEqual(findings[1].contextualSeverity, 'HIGH');
    assert.strictEqual(findings[2].context.covered, 'none');
    assert.strictEqual(findings[2].contextualSeverity, undefined);
    assert.strictEqual(findings[3].context, undefined);
    assert.strictEqual(findings[3].ingressExposure, 1);
    assert.deepStrictEqual([s.judged, s.full, s.none, s.downgraded], [3, 2, 1, 2]);

    // 2b. ModSecurity without SecRuleEngine On is DetectionOnly: no coverage in v2, coverage in v1 (20 Nov bug)
    const detect = extractControls(WAF_MANIFEST.replace('SecRuleEngine On', 'SecRuleEngine DetectionOnly'));
    assert.ok(detect.controls.some(x => x.kind === 'wafDetectionOnly'));
    const xss = { scanType: 'SAST', severity: 'HIGH', cwe: ['CWE-79'] };
    assert.strictEqual(ruleJudge(xss, detect.controls).covered, 'none');
    assert.strictEqual(ruleJudge(xss, detect.controls, 'v1').covered, 'full');
    assert.strictEqual(ruleJudge({ cwe: ['CWE-307'] }, [{ id: 'C1', kind: 'rateLimit' }]).covered, 'partial', 'a rate limit slows password guessing, it does not stop it');
    assert.ok(findings[0].context.recommendation.length > 10);

    // 2c. unknown security config is kept raw for the SLM
    const mesh = extractControls([
        'kind: AuthorizationPolicy',
        'metadata: {name: jwt}',
        'spec: {action: ALLOW, rules: [{from: [{source: {requestPrincipals: ["*"]}}]}]}',
    ].join('\n'));
    assert.ok(mesh.controls.some(x => x.kind === 'unclassified' && /requestPrincipals/.test(x.evidence)));

    // 2d. hybrid: SLM 'full' without rule support is capped at 'partial'
    assert.strictEqual(hybridJudge({ covered: 'full', controlIds: ['C1'], judge: 'm' }, { covered: 'partial' }).covered, 'partial');
    assert.strictEqual(hybridJudge({ covered: 'full', controlIds: ['C1'], judge: 'm' }, { covered: 'full' }).covered, 'full');
    assert.strictEqual(hybridJudge({ covered: 'none', controlIds: [], judge: 'm' }, { covered: 'full' }).covered, 'none');

    // 2d'. assist: rules decide the label; a higher SLM verdict becomes a review suggestion only
    const { assistJudge } = require('../utils/contextEnricher');
    const as = assistJudge({ covered: 'full', controlIds: ['C1'], recommendation: 'keep the WAF', rationale: 'r', judge: 'm' }, { covered: 'partial', controlIds: ['C1'] });
    assert.strictEqual(as.covered, 'partial');
    assert.ok(as.reviewSuggestion && /full/.test(as.reviewSuggestion));
    assert.notStrictEqual(as.recommendation, 'keep the WAF'); // verdicts disagree: template advice, SLM text goes to review
    assert.ok(/fix the code/i.test(as.recommendation));
    const agree = assistJudge({ covered: 'partial', controlIds: ['C1'], recommendation: 'fix in code', rationale: 'r', judge: 'm' }, { covered: 'partial', controlIds: ['C1'] });
    assert.strictEqual(agree.recommendation, 'fix in code');
    assert.strictEqual(agree.reviewSuggestion, null);
    assert.strictEqual(assistJudge({ covered: 'none', controlIds: [], judge: 'm' }, { covered: 'full', controlIds: ['C1'] }).covered, 'full');

    // 2e. per-manifest verdict cache: same rule judged once (SLM disabled here -> rules fallback path)
    const twin = [
        { scanType: 'SAST', severity: 'HIGH', cweId: 'javascript/XSS', cwe: ['CWE-79'], filePath: 'a.js' },
        { scanType: 'SAST', severity: 'MEDIUM', cweId: 'javascript/XSS', cwe: ['CWE-79'], filePath: 'b.js' },
    ];
    const ts = await enrichFindings(twin, WAF_MANIFEST, { mode: 'slm' });
    assert.deepStrictEqual([ts.slmCalls, ts.cacheHits], [1, 1]);
    assert.strictEqual(twin[1].context.cached, true);
    assert.strictEqual(twin[1].contextualSeverity, 'LOW'); // verdict reused, severity lowered from its own level

    // 3. internal-only service: XSS reduced (partial) but not downgraded
    const internal = [{ scanType: 'SAST', severity: 'HIGH', language: 'JS', cweId: 'CWE-79' }];
    await enrichFindings(internal, INTERNAL_MANIFEST, { mode: 'rules' });
    assert.strictEqual(internal[0].context.covered, 'partial');
    assert.strictEqual(internal[0].contextualSeverity, undefined);
    assert.strictEqual(internal[0].ingressExposure, 0);

    // 4. SLM output validation: invented control IDs or junk never yield coverage
    const ctl = [{ id: 'C1' }];
    assert.strictEqual(parseJudgement('{"covered":"full","controlIds":["C9"]}', ctl).covered, 'none');
    assert.strictEqual(parseJudgement('sure! {"covered":"full","controlIds":["C1"],"rationale":"waf"}', ctl).covered, 'full');
    assert.strictEqual(parseJudgement('not json', ctl), null);
    assert.strictEqual(parseJudgement('{"covered":"partial","controlIds":["C1","C7"],"recommendation":"fix"}', ctl).invalidCitations, 1);
    assert.strictEqual(parseJudgement('{"covered":"maybe","controlIds":["C1"]}', ctl), null);

    // 5. cluster fallback (language, scanType, severity) when the tree path dead-ends on a missing a4-a7 value
    const rows = [
        ...Array(3).fill({ language: 'JS', scanType: 'SAST', severity: 'HIGH', deploymentDecision: 'Ignore' }),
        ...Array(3).fill({ language: 'JAVA', scanType: 'SAST', severity: 'CRITICAL', deploymentDecision: 'Ignore' }),
        ...Array(3).fill({ language: 'JS', scanType: 'SAST', severity: 'MEDIUM', deploymentDecision: 'Hold' }),
        { language: 'GO', scanType: 'SAST', severity: 'HIGH', deploymentDecision: 'Ignore' }, // support 1 < 3
    ];
    const clusters = buildClusters(rows);
    assert.deepStrictEqual(Object.keys(clusters).sort(), ['JAVA|SAST|CRITICAL', 'JS|SAST|HIGH', 'JS|SAST|MEDIUM']);
    const tree = { exploitability: { 1: 'Hold' } }; // no branch for undefined
    setModels({ id3: tree, rf: [tree, tree], clusters });
    assert.strictEqual(predict(tree, { language: 'js', scanType: 'SAST', severity: 'MEDIUM' }), 'Hold');          // cluster label may hold
    assert.strictEqual(predictWithRandomForest([tree, tree], { language: 'JS', scanType: 'SAST', severity: 'MEDIUM' }), 'Hold');
    assert.strictEqual(predict(tree, { language: 'js', scanType: 'SAST', severity: 'HIGH' }), 'Hold');            // cluster may not release HIGH
    assert.strictEqual(predict({ severity: { CRITICAL: 'Ignore' } }, { severity: 'CRITICAL' }), 'Hold');          // trained tree cannot release CRITICAL
    assert.strictEqual(predict(tree, { language: 'JAVA', scanType: 'SAST', severity: 'CRITICAL' }), 'Hold');      // CRITICAL guard
    assert.strictEqual(predict(tree, { language: 'JAVA', scanType: 'SAST', severity: 'HIGH', contextualSeverity: 'CRITICAL' }), 'Hold'); // guard on a raised score
    assert.strictEqual(predict(tree, { language: 'GO', scanType: 'SAST', severity: 'HIGH' }), 'Hold');            // low support -> failsafe
    assert.strictEqual(predict(tree, { language: 'GO', scanType: 'SAST', severity: 'HIGH', contextualSeverity: 'MEDIUM' }), 'Ignore');
    // the tree itself rates the context-adjusted severity
    const sevTree = { severity: { HIGH: 'Hold', MEDIUM: 'Ignore' } };
    assert.strictEqual(predict(sevTree, { severity: 'HIGH' }), 'Hold');
    assert.strictEqual(predict(sevTree, { severity: 'HIGH', contextualSeverity: 'MEDIUM' }), 'Ignore');
    // unset context attributes follow the tree's "null" branch (stored as NULL), not a dead end
    const nullTree = { exploitability: { null: 'Ignore', 1: 'Hold' } };
    assert.strictEqual(predict(nullTree, { severity: 'LOW', scanType: 'IAC', language: 'GO' }), 'Ignore');
    console.log('test-context: all checks passed');

    // optional: show what real rendered manifests contain
    for (const file of process.argv.slice(2)) {
        const r = extractControls(fs.readFileSync(file, 'utf8'));
        const kinds = {};
        r.controls.forEach(x => { kinds[x.kind] = (kinds[x.kind] || 0) + 1; });
        console.log(`${file}\n  exposed=${r.exposed} privileged=${r.privileged} mutableFs=${r.mutableFs} controls=${JSON.stringify(kinds)}`);
    }
})().catch(e => { console.error(e); process.exit(1); });
