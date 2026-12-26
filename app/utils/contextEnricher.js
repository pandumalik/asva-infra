/**
 * Cross-layer contextual triage (RQ3).
 *
 * A code finding may already be compensated by the service's own IaC (e.g. an XSS behind an ingress
 * WAF in blocking mode). This module:
 *   1. extracts compensating controls from the rendered Helm manifest (deterministic facts, incl. WAF
 *      mode; unknown security config is kept as raw "unclassified" text for the SLM to read),
 *   2. judges per SAST finding whether those controls cover its attack path, with
 *        - 'rules'  : a CWE x control-kind table (deterministic baseline),
 *        - 'slm'    : a local SLM that may only cite extracted controls and also writes a recommendation,
 *        - 'hybrid' : the SLM verdict, but a severity-lowering 'full' needs rule-table support (see HYBRID),
 *        - 'assist' : (adopted) the rules decide the label; the SLM explains, recommends and proposes a severity,
 *   3. fills a4-a7 and slmVulnScoring (SLM_VULN_SCORING, see scoreSeverity), mirrored in contextualSeverity,
 *      which the RF/ID3 gate rates. Controls may also come from Terraform (utils/terraformControls.js).
 * Research design and results: thesis/research/2026-11-21-slm-contextual-triage/.
 */
const YAML = require('yaml');
const { querySLM } = require('./slm');

const SEVERITY_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
// CWEs whose payload arrives in the request (RUBRIC.md "input-driven")
const INPUT_CWES = ['79', '80', '89', '78', '77', '22', '23', '36', '113', '93', '918', '601', '1333', '400', '770', '134', '94', '611', '502', '943', '90', '643', '352', '915', '1321', '117', '20'];

// Rule table v1 (20 Nov 2026), the benchmark baseline; v2 differs only in WAF-mode extraction.
// Defined by the researcher, not derived from a standard. Compared on 27 Dec 2026 with OWASP Top 10:2025 (weakness groups only),
// OWASP CRS rule groups (what the WAF detects) and the MITRE CWE mitigations. That moved 307 from full to partial; no benchmark case uses 307.
const RULES = {
    waf: { full: ['79', '89'], partial: ['78', '77', '94', '22', '23', '36', '611', '918', '90', '643'] }, // CRS 941 XSS, 942 SQLi, 932 commands, 930 paths; MITRE rates a firewall "moderate"
    noExternalIngress: { partial: INPUT_CWES },
    ingressAuth: { partial: INPUT_CWES },
    rateLimit: { partial: ['307', '400', '770', '799'] }, // slows password guessing (Top 10 A07), does not stop it
    tlsRedirect: { full: ['319'], partial: ['311', '523'] }, // Top 10 A04; MITRE: encrypted channels
    cspHeader: { partial: ['79', '1021'] },
    corsRestricted: { partial: ['352', '942'] },
    readOnlyRootFs: { partial: ['22', '23', '36', '73', '434', '94'] },
    nonRoot: { partial: ['250', '269', '78'] },
    networkPolicy: { partial: ['918'] },
    ddosProtection: { partial: ['400', '770'] },
};

// Cloud Armor preconfigured WAF families (Terraform) -> CWEs whose attack path they block. A family with
// opted-out rule ids or a canary rule set ("tuned") only counts as partial. Decided here, not by the caller.
const CLOUD_ARMOR_COVERS = {
    xss: ['79', '80'], sqli: ['89', '943'], 'json-sqli': ['89', '943'], lfi: ['22', '23', '36'], rfi: ['98'],
    rce: ['78', '77'], protocolattack: ['113', '93', '444'], sessionfixation: ['384'], java: ['917'],
    nodejs: ['94'], php: ['98', '94'],
};
/** CWEs a control covers at `level` ('full' | 'partial'). */
function covers(c, level, kind = c.kind) {
    if (kind === 'cloudArmorWaf') {
        const cwes = CLOUD_ARMOR_COVERS[c.family] || [];
        return (c.tuned ? level === 'partial' : level === 'full') ? cwes : [];
    }
    return RULES[kind]?.[level] || [];
}

// What each control kind does, given to the SLM in prompt P1 (generic, not per-CWE answers).
const DESCRIBE = {
    waf: 'ModSecurity WAF in BLOCKING mode with the OWASP Core Rule Set: rejects requests matching XSS (941), SQLi (942), command injection (932), path traversal/LFI (930), protocol attacks incl. CRLF/response splitting (921); SSRF only via cloud-metadata URLs (934110).',
    wafDetectionOnly: 'ModSecurity in DetectionOnly mode (the ingress-nginx default when SecRuleEngine On is not set): logs matching requests but does NOT block them.',
    wafNoCrs: 'ModSecurity in blocking mode but without the OWASP Core Rule Set loaded: only custom rules apply.',
    ingressAuth: 'Authentication enforced at the edge: only authenticated callers reach the service.',
    rateLimit: 'Edge rate limit: bounds how many requests a client can send per second/minute.',
    tlsRedirect: 'Edge forces HTTPS: plain-HTTP clients are redirected to TLS.',
    cspHeader: 'Content-Security-Policy response header added at the edge.',
    corsRestricted: 'CORS limited to listed origins.',
    noExternalIngress: 'No Ingress, HTTPRoute, LoadBalancer or NodePort: the service is reachable only from inside the cluster.',
    externalService: 'Service exposed outside the cluster directly.',
    networkPolicy: 'NetworkPolicy restricting which pods/hosts the workload may talk to.',
    nonRoot: 'Container must run as a non-root user.',
    readOnlyRootFs: 'Container root filesystem is read-only.',
    backendConfigRef: 'Reference to a GKE BackendConfig (may attach Cloud Armor).',
    cloudArmorWaf: 'Google Cloud Armor rule in blocking mode (deny) on the external load balancer, from Terraform: the named preconfigured OWASP CRS family (xss, sqli, lfi = path traversal, rce = command injection, protocolattack = CRLF/response splitting, ...) is evaluated before the request reaches the service. "tuned" = some sub-rules opted out or a canary set, so coverage is incomplete.',
    wafPreview: 'Cloud Armor rule in PREVIEW mode: matches are logged but NOT blocked.',
    ddosProtection: 'Cloud Armor adaptive protection (layer-7 DDoS defense) on the external load balancer.',
    unclassified: 'Security-relevant configuration not recognised by the extractor; read the raw text.',
};

const truthy = (v) => v === true || String(v).toLowerCase() === 'true';
const short = (s, n = 300) => { s = String(s).replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n) + '…' : s; };
// All CWE numbers of a finding: Snyk puts them in `cwe` (array); other scanners in cweId/name.
const cweNumbers = (finding) =>
    [...[].concat(finding.cwe || []), finding.cweId, finding.vulnerabilityName].join(' ').match(/CWE[-_ ]?\d+/gi)?.map(c => c.match(/\d+/)[0]) || [];

function containersOf(doc) {
    const spec = doc.spec?.template?.spec || doc.spec?.jobTemplate?.spec?.template?.spec || (doc.kind === 'Pod' ? doc.spec : null);
    if (!spec) return [];
    return [...(spec.containers || []), ...(spec.initContainers || [])].map(c => ({ c, pod: spec.securityContext || {} }));
}

const NGINX = 'nginx.ingress.kubernetes.io/';
// Kinds that are security policy by definition; anything not mapped below is passed raw to the SLM.
const POLICY_KINDS = ['AuthorizationPolicy', 'RequestAuthentication', 'PeerAuthentication', 'SecurityPolicy', 'BackendTrafficPolicy',
    'ClientTrafficPolicy', 'KongPlugin', 'Middleware', 'BackendConfig', 'CiliumNetworkPolicy', 'NetworkPolicy'];

/**
 * @param {string} manifestText rendered multi-document YAML (helm template output)
 * @returns {{ controls: Array<{id,kind,resource,evidence}>, exposed: boolean, privileged: boolean, mutableFs: boolean }}
 */
function extractControls(manifestText) {
    const controls = [];
    let exposed = false, privileged = false, mutableFs = false, sawWorkload = false, egressRestricted = false;
    const hardened = { nonRoot: [], readOnly: [], allNonRoot: true, allReadOnly: true };
    const add = (kind, resource, evidence) => controls.push({ id: `C${controls.length + 1}`, kind, resource, evidence });

    let parsed = 0, broken = 0;
    for (const d of YAML.parseAllDocuments(manifestText || '')) {
        let doc;
        try {
            if (d.errors.length) throw d.errors[0];
            doc = d.toJS({ maxAliasCount: 100 }); // alias bombs throw instead of exhausting memory
        } catch { broken++; continue; } // skip unparseable docs instead of failing the whole scan
        parsed++;
        if (!doc || typeof doc !== 'object' || !doc.kind) continue;
        const res = `${doc.kind}/${doc.metadata?.name || '?'}`;
        const ann = doc.metadata?.annotations || {};
        const a = (key) => ann[NGINX + key];

        if (doc.kind === 'Ingress' || doc.kind === 'HTTPRoute' || doc.kind === 'Route' || doc.kind === 'VirtualService') exposed = true;
        if (doc.kind === 'Service' && ['LoadBalancer', 'NodePort'].includes(doc.spec?.type)) {
            exposed = true;
            add('externalService', res, `spec.type: ${doc.spec.type}`);
        }

        // ModSecurity: blocking only with SecRuleEngine On (ingress-nginx default is DetectionOnly)
        const modsecSnippet = String(a('modsecurity-snippet') || '');
        if (!truthy(a('enable-modsecurity')) && modsecSnippet) add('unclassified', res, `modsecurity-snippet present but enable-modsecurity is not "true": ${short(modsecSnippet, 160)}`);
        if (truthy(a('enable-modsecurity'))) {
            const blocking = /SecRuleEngine\s+On\b/i.test(modsecSnippet);
            const crs = truthy(a('enable-owasp-core-rules')) || /owasp|crs|coreruleset/i.test(modsecSnippet);
            const kind = !blocking ? 'wafDetectionOnly' : crs ? 'waf' : 'wafNoCrs';
            const parts = [`enable-modsecurity: "${a('enable-modsecurity') ?? ''}"`, `enable-owasp-core-rules: "${a('enable-owasp-core-rules') ?? ''}"`];
            if (modsecSnippet) parts.push(`modsecurity-snippet: ${short(modsecSnippet, 160)}`);
            add(kind, res, parts.join('; '));
        }
        for (const [k, v] of Object.entries(ann)) {
            const key = k.startsWith(NGINX) ? k.slice(NGINX.length) : null;
            if (key === 'auth-type' || key === 'auth-url') add('ingressAuth', res, `${k}: "${v}"`);
            else if (key && /^limit-(rps|rpm|connections)$/.test(key)) add('rateLimit', res, `${k}: "${v}"`);
            else if ((key === 'force-ssl-redirect' || key === 'ssl-redirect') && truthy(v)) add('tlsRedirect', res, `${k}: "${v}"`);
            else if (key === 'enable-cors' && truthy(v) && a('cors-allow-origin') && a('cors-allow-origin') !== '*')
                add('corsRestricted', res, `cors-allow-origin: "${a('cors-allow-origin')}"`);
            else if ((key === 'configuration-snippet' || key === 'server-snippet') && /Content-Security-Policy/i.test(v)) add('cspHeader', res, `${k}: ${short(v, 160)}`);
            else if (key === 'configuration-snippet' || key === 'server-snippet') add('unclassified', res, `${k}: ${short(v)}`);
            else if (k === 'cloud.google.com/backend-config' || k === 'beta.cloud.google.com/backend-config') add('backendConfigRef', res, `${k}: ${v}`);
        }

        if (doc.kind === 'BackendConfig' && doc.spec?.securityPolicy?.name) add('unclassified', res, `spec.securityPolicy.name: ${doc.spec.securityPolicy.name} (Cloud Armor policy; rules not in manifest)`);
        else if (doc.kind === 'SecurityPolicy' && (doc.spec?.jwt || doc.spec?.basicAuth || doc.spec?.extAuth || doc.spec?.oidc)) add('ingressAuth', res, 'spec: jwt/basicAuth/extAuth/oidc');
        else if (doc.kind === 'SecurityPolicy' && (doc.spec?.cors?.allowOrigins || []).length && !doc.spec.cors.allowOrigins.includes('*'))
            add('corsRestricted', res, `spec.cors.allowOrigins: ${doc.spec.cors.allowOrigins.join(', ')}`);
        else if (doc.kind === 'NetworkPolicy' || doc.kind === 'CiliumNetworkPolicy') {
            add('networkPolicy', res, `kind: ${doc.kind}; ${short(JSON.stringify(doc.spec || {}), 200)}`);
            if ((doc.spec?.policyTypes || []).includes('Egress') || doc.spec?.egress) egressRestricted = true;
        }
        else if (POLICY_KINDS.includes(doc.kind)) add('unclassified', res, `kind: ${doc.kind}; spec: ${short(JSON.stringify(doc.spec || {}))}`);

        for (const { c, pod } of containersOf(doc)) {
            sawWorkload = true;
            const sc = c.securityContext || {};
            const where = `${res} container ${c.name}`;
            if (sc.privileged === true || sc.allowPrivilegeEscalation === true) privileged = true;
            if (sc.runAsNonRoot === true || pod.runAsNonRoot === true) hardened.nonRoot.push(where);
            else { privileged = true; hardened.allNonRoot = false; } // root is not ruled out
            if (sc.readOnlyRootFilesystem === true) hardened.readOnly.push(where);
            else { mutableFs = true; hardened.allReadOnly = false; }
        }
    }
    // A chart can bundle other workloads (e.g. a KEDA subchart). Without knowing which container runs the
    // flagged code, pod hardening counts only when EVERY container has it (conservative; never over-credits).
    if (hardened.allNonRoot && hardened.nonRoot.length) add('nonRoot', `all ${hardened.nonRoot.length} containers`, 'securityContext.runAsNonRoot: true');
    if (hardened.allReadOnly && hardened.readOnly.length) add('readOnlyRootFs', `all ${hardened.readOnly.length} containers`, 'securityContext.readOnlyRootFilesystem: true');
    // "internal only" is a claim about the whole chart: make it only when every document parsed and a workload was seen
    const exposureKnown = exposed || (parsed > 0 && broken === 0 && sawWorkload);
    if (!exposed && exposureKnown) add('noExternalIngress', 'manifest', 'no Ingress, HTTPRoute, LoadBalancer or NodePort found');
    if (!sawWorkload) { privileged = false; mutableFs = false; } // nothing to judge, leave neutral
    return { controls, exposed, exposureKnown, privileged, mutableFs, egressRestricted, sawWorkload, broken };
}

const RANK = { none: 0, partial: 1, full: 2 };

/** Deterministic baseline. version 'v1' = 20 Nov behaviour (any ModSecurity flag counts as a WAF). */
function ruleJudge(finding, controls, version = 'v2') {
    const cwes = cweNumbers(finding);
    const kindOf = (c) => (version === 'v1' && c.kind === 'wafDetectionOnly') ? 'waf' : c.kind;
    if (!cwes.length) return { covered: 'none', controlIds: [], rationale: 'no CWE on finding', judge: `rules-${version}` };
    const cwe = cwes.join('/');
    const hits = (level) => controls.filter(c => cwes.some(n => covers(c, level, kindOf(c)).includes(n)));
    const full = hits('full');
    const partial = hits('partial');
    const kinds = (cs) => [...new Set(cs.map(kindOf))].join(', ');
    if (full.length) return { covered: 'full', controlIds: full.map(c => c.id), rationale: `CWE-${cwe} covered by ${kinds(full)}`, judge: `rules-${version}` };
    if (partial.length) return { covered: 'partial', controlIds: partial.map(c => c.id), rationale: `CWE-${cwe} reduced by ${kinds(partial)}`, judge: `rules-${version}` };
    return { covered: 'none', controlIds: [], rationale: `no control maps to CWE-${cwe}`, judge: `rules-${version}` };
}

/** Template recommendation, used when no SLM recommendation is available. */
function templateRecommendation(finding, verdict, controls) {
    const names = controls.filter(c => verdict.controlIds.includes(c.id)).map(c => c.kind);
    const uniq = [...new Set(names)].join(', ');
    if (verdict.covered === 'full') return `Exploitation is blocked at the edge by ${uniq}; keep that control enforced in production and fix the code in the next sprint.`;
    if (verdict.covered === 'partial') return `${uniq} only reduces the risk; fix the code before promotion or accept the risk explicitly.`;
    return 'No deployed control covers this attack path; fix the code before promotion.';
}

// A judge answer is ~100-200 tokens; the cap stops the rare runaway generation (one hit the 600 s timeout).
const JUDGE_MAX_TOKENS = 400;

const JUDGE_SCHEMA = {
    type: 'object',
    properties: {
        rationale: { type: 'string' },
        controlIds: { type: 'array', items: { type: 'string' } },
        covered: { type: 'string', enum: ['full', 'partial', 'none'] },
        recommendation: { type: 'string' },
    },
    required: ['rationale', 'controlIds', 'covered', 'recommendation'],
};

// Product schema: the benchmark schema plus the SLM's proposed severity for SLM_VULN_SCORING.
const SCORING_SCHEMA = {
    ...JUDGE_SCHEMA,
    properties: { ...JUDGE_SCHEMA.properties, severity: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] } },
    required: [...JUDGE_SCHEMA.required, 'severity'],
};

/**
 * @param {'P0'|'P1'} variant P1 adds what each control kind does (DESCRIBE); P0 gives raw evidence only.
 * @param {{scoring?: boolean, facts?: {exposed,privileged,mutableFs}}} opts scoring adds the severity question.
 *        With default opts the prompt is byte-identical to the one benchmarked on 21 Nov 2026.
 */
function buildJudgePrompt(finding, controls, variant = 'P1', opts = {}) {
    // Reasoning before the label and strict label criteria: small models otherwise hedge to "partial".
    const systemMessage = `You are a security reviewer doing contextual triage. A static analyser found a vulnerability in the code. You are NOT asked whether the code is fixed (it is not). You are asked whether the DEPLOYED system, as configured in the listed infrastructure controls, stops an attacker from exploiting this vulnerability through its attack path.
Answer ONLY with JSON, keys in this order: {"rationale":"one sentence","controlIds":["C1"],"covered":"full"|"partial"|"none","recommendation":"one sentence for the developer"}.
- "full": a listed control, in blocking mode, stops this attack class before the request reaches the code.
- "partial": a listed control makes this specific attack clearly harder or limits its damage, but it can still succeed.
- "none": no listed control acts on this attack path. Generic hardening that does not touch the attack path does not count. Controls that only log or detect do not block.
Cite ONLY control IDs from the list, and only those acting on the attack path ("none" means an empty list). The recommendation must say what to do next (fix in code before promotion, or keep a named control enforced and schedule the fix).`;
    const tag = (c) => `${c.kind}${c.family ? `:${c.family}` : ''}${c.tuned ? ' tuned' : ''}`;
    const list = controls.map(c => `${c.id} [${tag(c)}] ${c.resource}: ${c.evidence}${variant === 'P1' && DESCRIBE[c.kind] ? `\n    meaning: ${DESCRIBE[c.kind]}` : ''}`).join('\n') || '(no controls found)';
    const header = controls.some(c => c.source === 'terraform')
        ? "CONTROLS DEPLOYED FOR THIS SERVICE (rendered Helm manifest and linked Terraform)" : "CONTROLS IN THE SERVICE'S RENDERED MANIFEST";
    let userMessage = `=== FINDING ===
Name: ${finding.vulnerabilityName || 'unknown'}
CWE: ${[].concat(finding.cwe || []).join(', ') || finding.cweId || 'unknown'}
Severity: ${finding.severity}
Language: ${finding.language}
File: ${finding.filePath || 'unknown'}
${finding.codeSnippet ? `Code:\n${finding.codeSnippet}\n` : ''}
=== ${header} ===
${list}`;
    if (!opts.scoring) return { systemMessage, userMessage };
    const f = opts.facts || {};
    userMessage += `\n=== DEPLOYMENT FACTS ===\nreachable from outside the cluster: ${f.exposed ? 'yes' : 'no'}; may run as root or privileged: ${f.privileged ? 'yes' : 'no'}; writable root filesystem: ${f.mutableFs ? 'yes' : 'no'}; outbound traffic restricted by a NetworkPolicy: ${f.egressRestricted ? 'yes' : 'no'}`;
    return {
        systemMessage: `${systemMessage.replace('{"rationale":"one sentence","controlIds":["C1"],"covered":"full"|"partial"|"none","recommendation":"one sentence for the developer"}', '{"rationale":"one sentence","controlIds":["C1"],"covered":"full"|"partial"|"none","recommendation":"one sentence for the developer","severity":"LOW"|"MEDIUM"|"HIGH"|"CRITICAL"}')}
"severity" is the severity this finding should have IN THIS DEPLOYMENT: lower than the scanner's if a control covers the attack path, higher if the deployment makes exploitation easier or more damaging (reachable from outside, root or privileged, writable filesystem) and nothing covers it, otherwise the scanner's severity.`,
        userMessage,
    };
}

/** Parses and validates SLM output; anything unverifiable degrades to "none" (never to a downgrade). */
function parseJudgement(rawText, controls) {
    const m = String(rawText || '').match(/\{[\s\S]*\}/);
    if (!m) return null;
    let j;
    try { j = JSON.parse(m[0]); } catch { return null; }
    if (!['full', 'partial', 'none'].includes(j.covered)) return null;
    const known = new Set(controls.map(c => c.id));
    const cited = Array.isArray(j.controlIds) ? j.controlIds.map(String) : [];
    const controlIds = cited.filter(id => known.has(id));
    const covered = controlIds.length ? j.covered : 'none'; // a coverage claim without a real control is discarded
    return {
        covered, controlIds,
        invalidCitations: cited.length - controlIds.length,
        rationale: String(j.rationale || '').slice(0, 400),
        recommendation: String(j.recommendation || '').slice(0, 400),
        proposedSeverity: SEVERITY_ORDER.includes(j.severity) ? j.severity : null,
    };
}

async function slmJudge(finding, controls, model, variant = 'P1', opts = {}) {
    const res = await querySLM(buildJudgePrompt(finding, controls, variant, opts), model, { format: opts.scoring ? SCORING_SCHEMA : JUDGE_SCHEMA, numPredict: JUDGE_MAX_TOKENS });
    const parsed = res.success ? parseJudgement(res.rawText, controls) : null;
    if (!parsed) {
        const r = ruleJudge(finding, controls);
        return { ...r, judge: 'rules-fallback', recommendation: templateRecommendation(finding, r, controls), latencyMs: res.latencyMs, slmError: res.error || 'unparseable' };
    }
    return { ...parsed, judge: res.model, latencyMs: res.latencyMs };
}

/**
 * Hybrid policy: the SLM's verdict and recommendation are used, but a severity-lowering 'full'
 * is kept only when the deterministic rule table also rates the finding 'full'; otherwise it is
 * capped at 'partial'. Severity never goes down on SLM say-so alone.
 */
function hybridJudge(slm, rules) {
    if (slm.covered !== 'full' || rules.covered === 'full') return { ...slm, judge: `hybrid(${slm.judge})` };
    return { ...slm, covered: 'partial', capped: true, judge: `hybrid(${slm.judge})` };
}

/**
 * Assist policy (adopted after the 21 Nov benchmark): the rule table decides the label (most accurate,
 * zero unsafe reductions); the SLM contributes its rationale and recommendation, and when it sees MORE
 * coverage than the rules, a review suggestion for an engineer. The suggestion is never applied.
 */
function assistJudge(slm, rules, controls = []) {
    const higher = RANK[slm.covered] > RANK[rules.covered];
    // The SLM's advice is shown only when its own verdict matches the final label; otherwise it could say
    // "no action required" next to a label that still requires a fix (seen in the 21 Nov review).
    const agrees = slm.covered === rules.covered;
    return {
        ...rules,
        rationale: agrees ? (slm.rationale || rules.rationale) : rules.rationale,
        recommendation: agrees && slm.recommendation ? slm.recommendation : templateRecommendation(null, rules, controls),
        slmCovered: slm.covered,
        proposedSeverity: slm.proposedSeverity || null,
        reviewSuggestion: higher ? `SLM rates this ${slm.covered} coverage (${slm.controlIds.join(', ')}): ${slm.rationale || ''} Not applied; engineer review needed.` : null,
        latencyMs: slm.latencyMs,
        judge: `assist(${slm.judge})`,
    };
}

function lowerOneLevel(severity) {
    const i = SEVERITY_ORDER.indexOf(severity);
    if (i <= 0) return severity;
    return severity === 'CRITICAL' ? 'HIGH' : SEVERITY_ORDER[i - 1];
}
const raiseOneLevel = (s) => SEVERITY_ORDER[Math.min(SEVERITY_ORDER.indexOf(s) + 1, SEVERITY_ORDER.length - 1)];

/**
 * SLM_VULN_SCORING: the severity the finding has in this deployment. The SLM proposes; deterministic
 * evidence must agree before the score moves (the 21 Nov benchmark showed SLM coverage labels alone are unsafe):
 *   - lower one level only when the final coverage label is 'full' (a cited, blocking control);
 *   - raise one level only when the SLM proposes a higher severity AND nothing covers the attack path AND the
 *     manifests show the service reachable from outside AND running as root/privileged or with a writable root
 *     filesystem AND the CWE is input-driven;
 *   - otherwise the normalized severity is copied.
 */
// Which deployment fact aggravates which attack class (RUBRIC-RAISE.md). v2 raises only through this table;
// client-side (XSS, open redirect, CSRF, response splitting), SQLi and DoS findings are never raised by pod facts.
const AGGRAVATED_BY = {
    privileged: ['78', '77', '94', '95', '502', '917', '22', '23', '36', '73', '611'],
    mutableFs: ['78', '77', '94', '95', '502', '917', '22', '23', '36', '73', '434'],
    egressOpen: ['918'],
};
/** Deployment facts that aggravate this finding's CWEs (v2) or the v1 blanket condition. */
function aggravations(finding, facts, version) {
    const cwes = cweNumbers(finding);
    if (version === 'v1') {
        const inputDriven = cwes.some(n => INPUT_CWES.includes(n));
        return inputDriven ? [facts.privileged && 'may run as root/privileged', facts.mutableFs && 'writable root filesystem'].filter(Boolean) : [];
    }
    const hit = (k) => cwes.some(n => AGGRAVATED_BY[k].includes(n));
    return [
        facts.privileged && hit('privileged') && 'may run as root/privileged',
        facts.mutableFs && hit('mutableFs') && 'writable root filesystem',
        !facts.egressRestricted && hit('egressOpen') && 'egress not restricted by a NetworkPolicy',
    ].filter(Boolean);
}

/**
 * @param {'v1'|'v2'} version v1 = 21 Nov blanket raise condition (any input-driven CWE on a root/writable pod),
 *        v2 (default) = per-CWE aggravation table of RUBRIC-RAISE.md.
 */
function scoreSeverity(finding, verdict, facts, version = 'v2') {
    const base = finding.severity;
    if (!SEVERITY_ORDER.includes(base)) return { score: base, source: 'copied' };
    if (verdict.covered === 'full') {
        const score = lowerOneLevel(base);
        return { score, source: score === base ? 'copied' : 'lowered', reason: `attack path covered by ${verdict.controlIds.join(', ')}` };
    }
    const p = verdict.proposedSeverity;
    const why = verdict.covered === 'none' && facts.exposed ? aggravations(finding, facts, version) : [];
    if (p && SEVERITY_ORDER.indexOf(p) > SEVERITY_ORDER.indexOf(base) && why.length) {
        const score = raiseOneLevel(base);
        return { score, source: score === base ? 'copied' : 'raised', reason: `no control covers it; reachable from outside, ${why.join(', ')}` };
    }
    return { score: base, source: 'copied' };
}

// Only the kinds utils/terraformControls.js emits; Helm-only kinds (waf, noExternalIngress, ...) cannot be injected.
const CONTROL_KINDS = new Set(['cloudArmorWaf', 'wafPreview', 'ddosProtection', 'rateLimit', 'ingressAuth', 'unclassified']);
/** Trust boundary for controls supplied with the request (e.g. from scripts/terraform-context.js). */
function sanitizeControls(list) {
    if (!Array.isArray(list)) return [];
    return list.slice(0, 100).filter(c => c && CONTROL_KINDS.has(c.kind)).map(c => ({
        kind: c.kind,
        family: typeof c.family === 'string' && /^[a-z0-9-]{1,30}$/.test(c.family) ? c.family : undefined,
        tuned: c.tuned === true,
        resource: String(c.resource || '?').slice(0, 200),
        evidence: String(c.evidence || '').slice(0, 400),
        source: 'terraform',
        via: c.via ? String(c.via).slice(0, 200) : undefined,
        external: c.external === true,
    }));
}

/**
 * Mutates findings in place: sets a4-a7, contextualSeverity and a `context` record.
 * @param {Array} findings normalized findings
 * @param {string} manifestText rendered Helm manifest of the service
 * @param {{ mode?: 'rules'|'slm'|'hybrid'|'assist', model?: string, variant?: 'P0'|'P1', onJudged?: Function }} opts
 */
async function enrichFindings(findings, manifestText, { mode = 'rules', model, variant = 'P1', onJudged, extraControls = [] } = {}) {
    const ctx = extractControls(manifestText);
    const tf = sanitizeControls(extraControls);
    if (tf.some(c => c.external)) { // an external load balancer in Terraform exposes the service
        ctx.exposed = true;
        ctx.exposureKnown = true;
        ctx.controls = ctx.controls.filter(c => c.kind !== 'noExternalIngress');
    }
    tf.forEach((c, i) => ctx.controls.push({ id: `T${i + 1}`, ...c }));
    const facts = { exposed: ctx.exposed, privileged: ctx.privileged, mutableFs: ctx.mutableFs, egressRestricted: ctx.egressRestricted };
    const summary = { mode, controls: ctx.controls, judged: 0, full: 0, partial: 0, none: 0, downgraded: 0, raised: 0, latencyMs: 0, slmCalls: 0, cacheHits: 0 };
    if (onJudged) onJudged(null, ctx); // controls known, before any judgement
    // Coverage depends on the scanner rule/CWE and the service's controls, not on the file or line:
    // judge each rule once per manifest (the replay has 41 unique rules among 252 SAST findings).
    const cache = new Map();

    for (const f of findings) {
        // null = unknown (unreadable chart, or Terraform only); a tree treats it as an unseen value -> fallback
        f.ingressExposure = ctx.exposureKnown ? (ctx.exposed ? 1 : 0) : null;
        f.privilegedContext = ctx.sawWorkload ? (ctx.privileged ? 1 : 0) : null;
        f.filesystemMutability = ctx.sawWorkload ? (ctx.mutableFs ? 1 : 0) : null;
        f.slmVulnScoring = f.severity;
        if (f.scanType !== 'SAST') continue; // IaC findings are the configuration itself; SCA left as scanned

        let j;
        if (mode === 'rules') {
            j = ruleJudge(f, ctx.controls);
            j.recommendation = templateRecommendation(f, j, ctx.controls);
        } else {
            const cwes = cweNumbers(f).sort().join(',');
            const key = `${f.cweId || ''}|${cwes}|${cwes || f.cweId ? '' : f.vulnerabilityName || ''}`; // no CWE/rule: key by name
            if (cache.has(key)) {
                const c = cache.get(key);
                // the SLM's severity proposal is reused as a direction (raise / keep / lower) relative to this finding
                const proposedSeverity = c.proposedDelta == null ? null
                    : c.proposedDelta > 0 ? raiseOneLevel(f.severity) : c.proposedDelta < 0 ? lowerOneLevel(f.severity) : f.severity;
                j = { ...c, proposedSeverity, latencyMs: 0, cached: true };
                summary.cacheHits++;
                if (j.reviewSuggestion) summary.reviewSuggestions = (summary.reviewSuggestions || 0) + 1;
            } else {
                j = await slmJudge(f, ctx.controls, model, variant, { scoring: true, facts });
                if (mode === 'hybrid') j = hybridJudge(j, ruleJudge(f, ctx.controls));
                else if (mode === 'assist') {
                    const r = ruleJudge(f, ctx.controls);
                    j = j.judge === 'rules-fallback' ? { ...r, recommendation: j.recommendation, judge: 'rules-fallback' } : assistJudge(j, r, ctx.controls);
                    if (j.reviewSuggestion) summary.reviewSuggestions = (summary.reviewSuggestions || 0) + 1;
                }
                j.proposedDelta = j.proposedSeverity && SEVERITY_ORDER.includes(f.severity)
                    ? Math.sign(SEVERITY_ORDER.indexOf(j.proposedSeverity) - SEVERITY_ORDER.indexOf(f.severity)) : null;
                cache.set(key, j);
                summary.slmCalls++;
            }
        }
        summary.judged++;
        summary[j.covered]++;
        summary.latencyMs += j.latencyMs || 0;

        f.exploitability = j.covered === 'full' ? 0 : 1;
        const s = scoreSeverity(f, j, facts);
        f.slmVulnScoring = s.score;
        delete f.contextualSeverity; // the gate rates contextualSeverity || severity (utils/ml.js)
        if (s.score !== f.severity) f.contextualSeverity = s.score;
        if (s.source === 'lowered') summary.downgraded++;
        if (s.source === 'raised') summary.raised++;
        // the SLM's text may argue for a raise that the guard did not apply; say so next to its rationale
        const blocked = j.proposedSeverity && SEVERITY_ORDER.indexOf(j.proposedSeverity) > SEVERITY_ORDER.indexOf(f.severity) && s.source !== 'raised';
        if (blocked) s.note = `SLM proposed ${j.proposedSeverity}; not applied (${j.covered !== 'none' ? 'a control partly covers the attack path' : 'no deployment fact aggravates this weakness class'}).`;
        f.context = {
            ...j,
            rationale: blocked && j.rationale ? `${j.rationale} [${s.note}]` : j.rationale,
            scoring: s,
            evidence: ctx.controls.filter(c => j.controlIds.includes(c.id)).map(c => `${c.resource}: ${c.evidence}`),
        };
        if (onJudged) onJudged(f);
    }
    return summary;
}

module.exports = {
    extractControls, ruleJudge, hybridJudge, assistJudge, parseJudgement, buildJudgePrompt, enrichFindings,
    lowerOneLevel, templateRecommendation, cweNumbers, INPUT_CWES, RULES, DESCRIBE, JUDGE_SCHEMA, JUDGE_MAX_TOKENS,
    SCORING_SCHEMA, CLOUD_ARMOR_COVERS, scoreSeverity, sanitizeControls, aggravations, AGGRAVATED_BY,
};
