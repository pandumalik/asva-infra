// Self-check for Terraform controls and SLM_VULN_SCORING. Run: node scripts/test-scoring.js
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

// stub the SLM before the enricher loads it: the "model" always proposes HIGH and cites nothing
let stubAnswer = { rationale: 'stub', controlIds: [], covered: 'none', recommendation: 'fix it', severity: 'HIGH' };
require.cache[require.resolve('../utils/slm')] = {
    exports: { querySLM: async () => ({ success: true, rawText: JSON.stringify(stubAnswer), latencyMs: 1, model: 'stub' }) },
};
const { readTerraform, controlsForService } = require('../utils/terraformControls');
const { ruleJudge, scoreSeverity, sanitizeControls, enrichFindings, buildJudgePrompt, extractControls } = require('../utils/contextEnricher');

const TF = `
resource "google_compute_security_policy" "armor" {
  name = "shop-armor"
  adaptive_protection_config {
    layer_7_ddos_defense_config { enable = true }
  }
  rule {
    action   = "deny(403)"
    preview  = "true"
    priority = "1"
    match { expr { expression = "origin.region_code != 'ID'" } }
  }
  rule {
    action   = "deny(403)"
    preview  = "false"
    priority = "2"
    match { expr { expression = "evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 1})" } }
  }
  rule {
    action   = "deny(403)"
    preview  = false
    priority = "3"
    match { expr { expression = "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 1, 'opt_out_rule_ids': ['owasp-crs-v030301-id942220-sqli']})" } }
  }
  rule {
    action   = "allow"
    priority = "2147483647"
    match { config { src_ip_ranges = ["*"] } }
  }
}
resource "google_compute_backend_service" "be" {
  name                  = "be-shop"
  security_policy       = google_compute_security_policy.armor.id
  load_balancing_scheme = "EXTERNAL_MANAGED"
  iap { enabled = true }
}
resource "google_compute_security_policy" "other" {
  name = "unused-armor"
}
resource "google_compute_security_policy" "edge" {
  name = "edge-armor"
  description = <<EOT
contains "quotes" and { braces } that must not break parsing
EOT
  rule {
    action   = "deny(403)"
    preview  = var.waf_preview
    priority = "1"
    match { expr { expression = "evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 1})" } }
  }
  rule {
    action   = "deny(403)"
    priority = "2"
    match { expr { expression = "!evaluatePreconfiguredWaf('rce-v33-stable')" } }
  }
}
resource "google_compute_security_policy" "maybe" {
  count = var.enabled ? 1 : 0
  name  = "maybe-armor"
  rule {
    action   = "deny(403)"
    priority = "1"
    match { expr { expression = "evaluatePreconfiguredWaf('xss-v33-stable')" } }
  }
}
`;
const BACKENDCONFIG = `
apiVersion: cloud.google.com/v1
kind: BackendConfig
metadata:
  name: shop-bc
spec:
  securityPolicy:
    name: shop-armor
`;
const SERVICE_USING_BC = `
---
apiVersion: v1
kind: Service
metadata:
  name: shop
  annotations:
    cloud.google.com/backend-config: '{"default": "shop-bc"}'
spec: {type: ClusterIP}
`;
const HELM_WITH_BACKENDCONFIG = BACKENDCONFIG + SERVICE_USING_BC;

(async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asva-tf-'));
    fs.writeFileSync(path.join(dir, 'main.tf'), TF);
    const tf = readTerraform(dir);

    // parsing
    const p = tf.policies['shop-armor'];
    assert.ok(p && p.adaptive, 'policy + adaptive protection parsed');
    assert.deepStrictEqual(p.rules.map(r => [r.priority, r.preview, r.waf.map(w => w.family).join()]),
        [['1', true, ''], ['2', false, 'xss'], ['3', false, 'sqli'], ['2147483647', false, '']]);
    assert.strictEqual(p.rules[2].waf[0].optOut, true);
    assert.strictEqual(tf.backends[0].policy, 'shop-armor', 'resource reference resolved to policy name');
    assert.strictEqual(tf.backends[0].iap, true);

    // parser edge cases: heredoc does not hide the rest of the file; variable preview is not blocking;
    // a negated WAF call is not coverage; a count/for_each policy is conditional
    const e = controlsForService(tf, { mapping: ['policy:edge-armor'] }).controls.map(c => c.kind + (c.family ? ':' + c.family : ''));
    assert.deepStrictEqual(e, ['wafPreview:lfi', 'unclassified'], 'heredoc parsed; var preview -> preview; negated expr -> raw');
    assert.deepStrictEqual(controlsForService(tf, { mapping: ['policy:maybe-armor'] }).controls.map(c => c.kind), ['unclassified'], 'count -> conditional');

    // linking: nothing without an explicit link, and a BackendConfig no Service uses is not a link
    assert.strictEqual(controlsForService(tf, {}).controls.length, 0);
    assert.strictEqual(controlsForService(tf, { manifestText: BACKENDCONFIG }).controls.length, 0, 'unused BackendConfig');
    const viaBc = controlsForService(tf, { manifestText: HELM_WITH_BACKENDCONFIG });
    assert.deepStrictEqual(viaBc.linkedPolicies, ['shop-armor']);
    assert.ok(viaBc.unlinkedPolicies.includes('unused-armor'));
    const kinds = viaBc.controls.map(c => c.kind + (c.family ? ':' + c.family : '') + (c.tuned ? '~' : ''));
    assert.deepStrictEqual(kinds, ['wafPreview', 'cloudArmorWaf:xss', 'cloudArmorWaf:sqli~', 'ddosProtection']);
    const viaMap = controlsForService(tf, { mapping: ['be-shop'] });
    assert.ok(viaMap.controls.some(c => c.kind === 'ingressAuth'), 'IAP on the mapped backend');

    // coverage is decided server-side; callers cannot inject it
    const ctl = sanitizeControls([...viaBc.controls, { kind: 'madeUp', covers: { full: ['79'] } }, { kind: 'waf', evidence: 'x', covers: 'evil' }])
        .map((c, i) => ({ id: `T${i + 1}`, ...c }));
    assert.strictEqual(ctl.length, 4, 'unknown kind and Helm-only kind (waf) dropped');
    assert.ok(!ctl.some(c => c.kind === 'waf' || 'covers' in c));
    assert.strictEqual(ruleJudge({ cwe: ['CWE-79'] }, ctl).covered, 'full', 'blocking untuned xss family');
    assert.strictEqual(ruleJudge({ cwe: ['CWE-89'] }, ctl).covered, 'partial', 'tuned sqli family');
    assert.strictEqual(ruleJudge({ cwe: ['CWE-79'] }, ctl.filter(c => c.kind === 'wafPreview')).covered, 'none', 'preview only logs');

    // scoring rules
    const facts = { exposed: true, privileged: true, mutableFs: false };
    const f = (sev, cwe = 'CWE-79') => ({ severity: sev, cwe: [cwe], scanType: 'SAST' });
    assert.deepStrictEqual(scoreSeverity(f('HIGH'), { covered: 'full', controlIds: ['T2'] }, facts).score, 'MEDIUM');
    assert.strictEqual(scoreSeverity(f('CRITICAL'), { covered: 'full', controlIds: ['T2'] }, facts).score, 'HIGH');
    assert.strictEqual(scoreSeverity(f('LOW'), { covered: 'full', controlIds: ['T2'] }, facts).source, 'copied');
    const up = { covered: 'none', controlIds: [], proposedSeverity: 'HIGH' };
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-22'), up, facts).score, 'HIGH', 'path traversal on a root pod is raised');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-79'), up, facts).score, 'MEDIUM', 'v2: XSS is client-side, pod facts do not raise it');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-79'), up, facts, 'v1').score, 'HIGH', 'v1 blanket rule raised it');
    const upC = { ...up, proposedSeverity: 'CRITICAL' };
    assert.strictEqual(scoreSeverity(f('HIGH', 'CWE-918'), upC, facts).score, 'CRITICAL', 'SSRF with open egress');
    assert.strictEqual(scoreSeverity(f('HIGH', 'CWE-918'), upC, { ...facts, egressRestricted: true }).score, 'HIGH', 'SSRF with egress policy');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-22'), { ...up, covered: 'partial', controlIds: ['T3'] }, facts).score, 'MEDIUM', 'no raise when partly covered');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-22'), up, { ...facts, exposed: false }).score, 'MEDIUM', 'no raise when internal');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-22'), { covered: 'none', controlIds: [] }, facts).score, 'MEDIUM', 'no raise without SLM proposal');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-328'), up, facts, 'v1').score, 'MEDIUM', 'no raise for non input-driven CWE');
    assert.strictEqual(scoreSeverity(f('MEDIUM', 'CWE-22'), { covered: 'none', controlIds: [], proposedSeverity: 'LOW' }, facts).score, 'MEDIUM', 'SLM alone cannot lower');

    // enrichment, rules mode, Terraform controls only (no Helm manifest)
    let findings = [{ ...f('HIGH'), language: 'JS' }, { severity: 'HIGH', scanType: 'IAC', language: 'JS' }];
    let s = await enrichFindings(findings, '', { mode: 'rules', extraControls: viaBc.controls });
    assert.strictEqual(findings[0].slmVulnScoring, 'MEDIUM');
    assert.strictEqual(findings[0].contextualSeverity, 'MEDIUM', 'gate rates the scored severity');
    assert.strictEqual(findings[1].slmVulnScoring, 'HIGH', 'not judged = copied');
    assert.strictEqual(findings[0].ingressExposure, 1, 'external LB exposes the service');
    assert.strictEqual(s.downgraded, 1);

    // assist mode with an SLM that proposes HIGH for an uncovered, input-driven MEDIUM finding on a root pod
    const ROOT_POD = `apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: shop}\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        image: x\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: shop}\n`;
    findings = [{ severity: 'MEDIUM', cwe: ['CWE-22'], scanType: 'SAST', language: 'JS' }];
    s = await enrichFindings(findings, ROOT_POD, { mode: 'assist' });
    assert.strictEqual(findings[0].slmVulnScoring, 'HIGH');
    assert.strictEqual(findings[0].context.scoring.source, 'raised');
    assert.strictEqual(s.raised, 1);

    // ModSecurity snippet without enable-modsecurity is not a WAF
    const off = extractControls(`apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: x\n  annotations:\n    nginx.ingress.kubernetes.io/enable-modsecurity: "false"\n    nginx.ingress.kubernetes.io/modsecurity-snippet: "SecRuleEngine On"\n`);
    assert.ok(!off.controls.some(c => c.kind === 'waf'), 'disabled ModSecurity is not a WAF');
    // an unreadable chart says nothing about exposure (never "internal only")
    const broken = extractControls('kind: Deployment\nspec: [unclosed\n');
    assert.strictEqual(broken.exposureKnown, false);
    assert.ok(!broken.controls.some(c => c.kind === 'noExternalIngress'));
    findings = [{ severity: 'HIGH', cwe: ['CWE-79'], scanType: 'SAST', language: 'JS' }];
    await enrichFindings(findings, 'kind: Deployment\nspec: [unclosed\n', { mode: 'rules' });
    assert.strictEqual(findings[0].ingressExposure, null, 'unknown exposure stored as null');
    // pod hardening of another workload in the chart does not count
    const mixed = extractControls(`apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: app}\nspec: {template: {spec: {containers: [{name: app, image: a}]}}}\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: keda}\nspec: {template: {spec: {containers: [{name: k, image: k, securityContext: {runAsNonRoot: true, readOnlyRootFilesystem: true}}]}}}\n`);
    assert.ok(!mixed.controls.some(c => c.kind === 'nonRoot' || c.kind === 'readOnlyRootFs'), 'hardening must hold for every container');

    // a proposed raise that the guard blocks is labelled as such (stub proposes HIGH for a MEDIUM client-side XSS)
    findings = [{ severity: 'MEDIUM', cwe: ['CWE-79'], scanType: 'SAST', language: 'JS' }];
    await enrichFindings(findings, ROOT_POD, { mode: 'assist' });
    assert.strictEqual(findings[0].slmVulnScoring, 'MEDIUM');
    assert.match(findings[0].context.scoring.note, /not applied/);
    assert.match(findings[0].context.rationale, /not applied/);

    // the benchmarked prompt is unchanged when scoring is off
    const plain = buildJudgePrompt(f('HIGH'), [{ id: 'C1', kind: 'waf', resource: 'Ingress/x', evidence: 'e' }]);
    assert.ok(!/"severity"/.test(plain.systemMessage) && /CONTROLS IN THE SERVICE'S RENDERED MANIFEST/.test(plain.userMessage));

    fs.rmSync(dir, { recursive: true, force: true });
    console.log('test-scoring: all checks passed');
})().catch(e => { console.error(e); process.exit(1); });
