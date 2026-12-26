/**
 * Compensating controls from Terraform (GCP), for cross-layer contextual triage.
 *
 * Reads google_compute_security_policy (Cloud Armor), google_compute_backend_service and the GKE
 * BackendConfig in the service's rendered Helm manifest, and returns controls in the same shape as
 * extractControls() so the judge sees Helm and Terraform evidence together.
 *
 * A Terraform control is attached to a service ONLY through an explicit link:
 *   1. a BackendConfig in the service's Helm manifest names the Cloud Armor policy
 *      (spec.securityPolicy.name), or
 *   2. a mapping file lists the service's backend services or policies.
 * Policies that exist but cannot be linked are reported as `unlinked`, never as coverage.
 *
 * Only facts are emitted (kind, WAF family, tuned, preview); which CWEs a family covers is decided
 * server-side in contextEnricher (CLOUD_ARMOR_COVERS), so a caller cannot inject coverage.
 */
const fs = require('fs');
const path = require('path');
const YAML = require('yaml');

/** Splits HCL text into blocks `type "l1" "l2" { body }` at depth 0, respecting strings and comments. */
function blocks(text, baseLine = 1) {
    const out = [];
    let i = 0, depth = 0, start = -1, header = null, inStr = false;
    const n = text.length;
    while (i < n) {
        const ch = text[i];
        if (inStr) {
            if (ch === '\\') { i += 2; continue; }
            if (ch === '"') inStr = false;
            i++; continue;
        }
        if (ch === '"') { inStr = true; i++; continue; }
        if (ch === '<' && text[i + 1] === '<') { i = skipHeredoc(text, i); continue; }
        if (ch === '#' || (ch === '/' && text[i + 1] === '/')) { while (i < n && text[i] !== '\n') i++; continue; }
        if (ch === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue; }
        if (ch === '{') {
            if (depth === 0) {
                const lineStart = text.lastIndexOf('\n', i - 1) + 1;
                const m = text.slice(lineStart, i).match(/^\s*([A-Za-z_][\w-]*)((?:\s+"[^"]*")*)\s*$/);
                if (m) { start = i + 1; header = { type: m[1], labels: [...m[2].matchAll(/"([^"]*)"/g)].map(x => x[1]), lineStart }; }
                else { start = -1; header = null; }
            }
            depth++;
        } else if (ch === '}') {
            depth--;
            if (depth === 0 && header) {
                const body = text.slice(start, i);
                out.push({ ...header, body, line: baseLine + (text.slice(0, header.lineStart).match(/\n/g) || []).length });
                header = null;
            }
        }
        i++;
    }
    return out;
}

/** Index after a heredoc (<<TAG / <<-TAG ... TAG) starting at i, or i + 2 if it is not one. */
function skipHeredoc(text, i) {
    const m = text.slice(i, i + 80).match(/^<<-?([A-Za-z_]\w*)[ \t]*\r?\n/);
    if (!m) return i + 2;
    const end = new RegExp(`\\n[ \\t]*${m[1]}[ \\t]*(\\r?\\n|$)`, 'g');
    end.lastIndex = i + m[0].length - 1;
    const e = end.exec(text);
    return e ? e.index + e[0].length : text.length;
}

/** Attribute of a block body at its own top level (nested blocks removed). */
function attr(body, key) {
    let flat = '', depth = 0, inStr = false;
    for (let i = 0; i < body.length; i++) {
        const ch = body[i];
        if (inStr) { if (ch === '\\') { if (depth === 0) flat += ch + body[i + 1]; i++; continue; } if (ch === '"') inStr = false; if (depth === 0) flat += ch; continue; }
        if (ch === '"') { inStr = true; if (depth === 0) flat += ch; continue; }
        if (ch === '<' && body[i + 1] === '<') { const j = skipHeredoc(body, i); if (j > i + 2) { if (depth === 0) flat += '<<HEREDOC'; i = j - 1; continue; } }
        if (ch === '{') { depth++; continue; }
        if (ch === '}') { depth--; continue; }
        if (depth === 0) flat += ch;
    }
    const m = flat.match(new RegExp(`^\\s*${key}\\s*=\\s*(.+?)\\s*$`, 'm'));
    if (!m) return undefined;
    const v = m[1].trim();
    const q = v.match(/^"((?:[^"\\]|\\.)*)"/);
    return q ? q[1].replace(/\\"/g, '"') : v;
}

const truthy = (v) => v === true || String(v).toLowerCase() === 'true';
const lastSegment = (v) => String(v || '').split('/').pop();

/** WAF family name from a Cloud Armor expression, e.g. 'xss-v33-stable' -> 'xss', 'json-sqli-canary' -> 'json-sqli'. */
function wafRules(expression) {
    return [...String(expression).matchAll(/evaluatePreconfigured(?:Waf|Expr)\(\s*'([a-z0-9-]+)'\s*(?:,\s*(\{[^)]*\}))?/g)].map(m => {
        const raw = m[1];
        const family = raw.replace(/-v\d+-(stable|canary)$/, '').replace(/-(stable|canary)$/, '');
        const opts = m[2] || '';
        const sens = opts.match(/'sensitivity'\s*:\s*(\d)/);
        return {
            raw, family,
            canary: /canary/.test(raw),
            optOut: /opt_out_rule_ids/.test(opts),
            sensitivity: sens ? Number(sens[1]) : null,
        };
    });
}

/**
 * Parses every *.tf file under `root`.
 * @returns {{ policies: Object<string, {name,file,line,rules:Array,adaptive:boolean}>, backends: Array }}
 */
function readTerraform(root) {
    const files = [];
    (function walk(dir) {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
            if (e.name.startsWith('.terraform')) continue;
            const p = path.join(dir, e.name);
            if (e.isDirectory()) walk(p);
            else if (e.name.endsWith('.tf')) files.push(p);
        }
    })(root);

    const policies = {}, policyByLabel = {}, backends = [];
    for (const file of files) {
        const text = fs.readFileSync(file, 'utf8');
        const rel = path.relative(root, file).split(path.sep).join('/');
        for (const b of blocks(text)) {
            if (b.type !== 'resource') continue;
            const [rtype, label] = b.labels;
            if (rtype === 'google_compute_security_policy') {
                const name = attr(b.body, 'name') || label;
                const rules = [];
                for (const r of blocks(b.body, b.line)) {
                    if (r.type !== 'rule') continue;
                    const action = attr(r.body, 'action') || '';
                    const pv = attr(r.body, 'preview');
                    const preview = pv !== undefined && String(pv).replace(/"/g, '').trim().toLowerCase() !== 'false'; // var.x -> unknown -> treat as preview
                    const priority = attr(r.body, 'priority');
                    const expr = (r.body.match(/expression\s*=\s*"((?:[^"\\]|\\.)*)"/) || [])[1] || '';
                    const throttle = /^(throttle|rate_based_ban)$/.test(action);
                    rules.push({ action, preview, priority, expression: expr, waf: wafRules(expr), throttle, line: r.line, file: rel });
                }
                const adaptive = /layer_7_ddos_defense_config\s*\{[^}]*enable\s*=\s*true/.test(b.body);
                const conditional = attr(b.body, 'count') !== undefined || attr(b.body, 'for_each') !== undefined;
                policies[name] = { name, file: rel, line: b.line, rules, adaptive, conditional };
                policyByLabel[label] = name;
            } else if (rtype === 'google_compute_backend_service') {
                const sp = attr(b.body, 'security_policy') || '';
                backends.push({
                    name: attr(b.body, 'name') || label, label, file: rel, line: b.line,
                    policyRef: sp, scheme: attr(b.body, 'load_balancing_scheme') || '',
                    iap: /iap\s*\{[^}]*enabled\s*=\s*true/.test(b.body),
                });
            }
        }
    }
    // resolve `google_compute_security_policy.<label>.<attr>` references to policy names
    for (const be of backends) {
        const ref = be.policyRef.match(/google_compute_security_policy\.([\w-]+)\./);
        be.policy = ref ? policyByLabel[ref[1]] : (be.policyRef ? lastSegment(be.policyRef) : null);
    }
    return { policies, backends, files: files.length };
}

/** Cloud Armor policy names referenced by GKE BackendConfig objects in a rendered Helm manifest. */
function backendConfigPolicies(manifestText) {
    const configs = [], used = new Set();
    for (const d of YAML.parseAllDocuments(manifestText || '')) {
        let doc;
        try { if (d.errors.length) continue; doc = d.toJS({ maxAliasCount: 100 }); } catch { continue; }
        if (doc?.kind === 'BackendConfig' && doc.spec?.securityPolicy?.name) configs.push({ name: doc.metadata?.name, policy: doc.spec.securityPolicy.name });
        if (doc?.kind === 'Service') {
            const ann = doc.metadata?.annotations || {};
            for (const k of ['cloud.google.com/backend-config', 'beta.cloud.google.com/backend-config']) {
                // value is JSON: {"default": "name"} or {"ports": {"80": "name"}}
                try { JSON.stringify(JSON.parse(ann[k] || 'null')).replace(/"([^"]+)"/g, (_, n) => used.add(n)); } catch { /* not JSON */ }
            }
        }
    }
    // a BackendConfig protects a service only when a Service names it
    return configs.filter(c => used.has(c.name)).map(c => ({ policy: c.policy, resource: `BackendConfig/${c.name || '?'}` }));
}

function policyControls(p, via, external) {
    const out = [];
    if (p.conditional) { // count / for_each: whether it is deployed depends on variables
        out.push({ kind: 'unclassified', resource: `google_compute_security_policy/${p.name}`, evidence: `${p.file}:${p.line} policy has count/for_each; deployment depends on variables`, source: 'terraform', via, external });
        return out;
    }
    const where = (r) => `${r.file}:${r.line}`;
    for (const r of p.rules) {
        if (/^allow/.test(r.action) && !r.throttle) continue;
        const res = `google_compute_security_policy/${p.name} (priority ${r.priority})`;
        if (r.throttle) { out.push({ kind: 'rateLimit', resource: res, evidence: `${where(r)} action = "${r.action}"`, source: 'terraform', via, external }); continue; }
        if (!/^deny/.test(r.action) && !/redirect/.test(r.action)) continue;
        // a WAF rule counts only when the whole expression is one preconfigured rule-set call (not negated, not path-scoped)
        const plainWaf = r.waf.length === 1 && /^\s*evaluatePreconfigured(?:Waf|Expr)\(\s*'[a-z0-9-]+'\s*(?:,\s*\{[^)]*\})?\s*\)\s*$/.test(r.expression);
        if (r.waf.length && !plainWaf) {
            out.push({ kind: r.preview ? 'wafPreview' : 'unclassified', resource: res, evidence: `${where(r)} action = "${r.action}", preview = ${r.preview}; expression: ${r.expression.slice(0, 200)}`, source: 'terraform', via, external });
            continue;
        }
        if (!r.waf.length) {
            // custom expressions (geo blocks, IP lists, paths) are passed raw for the SLM; preview rules only log
            out.push({ kind: r.preview ? 'wafPreview' : 'unclassified', resource: res, evidence: `${where(r)} action = "${r.action}", preview = ${r.preview}; expression: ${r.expression.slice(0, 200)}`, source: 'terraform', via, external });
            continue;
        }
        for (const w of r.waf) {
            out.push({
                kind: r.preview ? 'wafPreview' : 'cloudArmorWaf', family: w.family, tuned: w.optOut || w.canary,
                resource: res,
                evidence: `${where(r)} action = "${r.action}", preview = ${r.preview}; evaluatePreconfiguredWaf('${w.raw}'${w.sensitivity != null ? `, sensitivity ${w.sensitivity}` : ''}${w.optOut ? ', with opt-out rule ids' : ''})`,
                source: 'terraform', via, external,
            });
        }
    }
    if (p.adaptive) out.push({ kind: 'ddosProtection', resource: `google_compute_security_policy/${p.name}`, evidence: `${p.file}:${p.line} adaptive_protection_config.layer_7_ddos_defense_config.enable = true`, source: 'terraform', via, external });
    return out;
}

/**
 * Controls that apply to one service.
 * @param {{policies,backends}} tf readTerraform() result
 * @param {{ manifestText?: string, mapping?: string[] }} link mapping = backend-service names or "policy:<name>"
 */
function controlsForService(tf, { manifestText = '', mapping = [] } = {}) {
    const controls = [], linked = new Set();
    for (const { policy, resource } of backendConfigPolicies(manifestText)) {
        const p = tf.policies[policy];
        if (!p) { controls.push({ kind: 'unclassified', resource, evidence: `spec.securityPolicy.name: ${policy} (policy not found in Terraform)`, source: 'terraform', via: resource }); continue; }
        linked.add(policy);
        controls.push(...policyControls(p, `${resource} -> ${policy}`, true));
    }
    for (const m of mapping) {
        if (m.startsWith('policy:')) {
            const p = tf.policies[m.slice(7)];
            if (p && !linked.has(p.name)) { linked.add(p.name); controls.push(...policyControls(p, `mapping -> ${p.name}`, true)); }
            continue;
        }
        const be = tf.backends.find(b => b.name === m || b.label === m);
        if (!be) continue;
        const external = /^EXTERNAL/.test(be.scheme);
        if (be.iap) controls.push({ kind: 'ingressAuth', resource: `google_compute_backend_service/${be.name}`, evidence: `${be.file}:${be.line} iap { enabled = true }`, source: 'terraform', via: `mapping -> ${be.name}`, external });
        const p = be.policy && tf.policies[be.policy];
        if (p && !linked.has(p.name)) { linked.add(p.name); controls.push(...policyControls(p, `mapping -> ${be.name} -> ${p.name}`, external)); }
    }
    const unlinked = Object.keys(tf.policies).filter(n => !linked.has(n));
    return { controls, linkedPolicies: [...linked], unlinkedPolicies: unlinked };
}

module.exports = { blocks, attr, wafRules, readTerraform, backendConfigPolicies, controlsForService };
