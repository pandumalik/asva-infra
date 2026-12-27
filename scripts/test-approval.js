// Runs approval.js against a fake GitHub: who may approve, what counts as an answer, and what happens without one.
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { spawn } = require('child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asva-')), summary = path.join(dir, 's.md');
fs.writeFileSync(summary, '2 held');
const finding = (cveId, slmVulnScoring, decision, cweId) => ({ decision, vulnerability: { cveId, cweId, slmVulnScoring } });
const decisions = [finding('CVE-1', 'CRITICAL', 'Hold'), finding('CVE-2', 'HIGH', 'Hold'), finding(null, 'HIGH', 'Hold', 'javascript:S1'), finding('CVE-3', 'HIGH', 'Ignore'), finding('CVE-4', 'LOW', 'Ignore')];
fs.writeFileSync(path.join(dir, 'response.json'), JSON.stringify({ detailedDecisions: decisions }));

async function attempt(comments) {
    const seen = { events: [], closed: false }, replies = [];
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', c => { body += c; }).on('end', () => {
            res.setHeader('Content-Type', 'application/json');
            if (req.url === '/events') { seen.events.push(JSON.parse(body).status); res.statusCode = 204; return res.end(); }
            if (req.method === 'POST' && req.url.endsWith('/comments')) replies.push(JSON.parse(body).body);
            if (req.method === 'PATCH') seen.closed = JSON.parse(body).state === 'closed';
            res.end(JSON.stringify(req.method === 'GET' ? comments.map(([login, text], id) => ({ id, user: { login }, body: text })) : { number: 1, html_url: 'https://github.com/o/r/issues/1' }));
        });
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const output = path.join(dir, String(server.address().port));
    const url = `http://127.0.0.1:${server.address().port}`;
    const child = spawn('node', [path.join(__dirname, 'approval.js'), '--scan-id', 'x', '--summary', summary], { env: { ...process.env, GITHUB_STEP_SUMMARY: '', GITHUB_OUTPUT: output, GITHUB_API_URL: url, ASVA_URL: url,
        GITHUB_TOKEN: 't', GITHUB_REPOSITORY: 'o/r', APPROVERS: 'Owner', APPROVAL_MINUTES: '0.03', APPROVAL_POLL_SECONDS: '0.2' } });
    const code = await new Promise(r => child.on('close', r));
    server.close();
    const [answer, refused] = fs.readFileSync(output, 'utf8').trim().split('\n').map(l => l.split('=')[1]);
    return { result: { code, answer, ...seen }, refused, replies };
}

// gate.js label, run from a copy because it reads out/ next to itself
async function stored(decision, refused = '') {
    ['gate.js', 'transform.js', 'answers.js'].forEach(f => fs.cpSync(path.join(__dirname, f), path.join(dir, 'scripts', f)));
    ['out', 'demo-shop'].forEach(d => fs.mkdirSync(path.join(dir, d), { recursive: true }));
    fs.copyFileSync(path.join(dir, 'response.json'), path.join(dir, 'out/response.json'));
    let labels;
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', c => { body += c; }).on('end', () => {
            if (req.url === '/vulnerability') labels = JSON.parse(body).detailedDecisions.map(d => `${d.vulnerability.cveId || d.vulnerability.cweId} ${d.userDecision}`);
            res.end();
        });
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const child = spawn('node', [path.join(dir, 'scripts/gate.js'), 'label', '--scan-id', 'x', '--decision', decision, '--refused', refused], { env: { ...process.env, SERVICE_PATH: '', ASVA_URL: `http://127.0.0.1:${server.address().port}` } });
    const code = await new Promise(r => child.on('close', r));
    server.close();
    return code === 0 ? labels : `exit ${code}`;
}

(async () => {
    const [yes, no, stranger, quoted, first, named, typo, longer] = await Promise.all([
        attempt([['owner', ' /approve\n']]), attempt([['owner', '/reject']]), attempt([['stranger', '/approve']]),
        attempt([['owner', 'do not /approve yet']]), attempt([['stranger', '/approve'], ['owner', '/reject'], ['owner', '/approve']]),
        attempt([['owner', '/reject cve-2,\njavascript:S1']]), attempt([['owner', '/reject CVE-2 CVE-22']]), attempt([['owner', '/approve CVE-2'], ['owner', '/rejected']]),
    ]);
    assert.deepStrictEqual(yes.result, { code: 0, answer: 'approved', events: ['waiting', 'approved'], closed: true });
    assert.deepStrictEqual(no.result, { code: 1, answer: 'rejected', events: ['waiting', 'rejected'], closed: true });
    assert.strictEqual(no.refused, '');
    const expired = { code: 1, answer: 'expired', events: ['waiting', 'expired'], closed: true };
    assert.deepStrictEqual(stranger.result, expired);
    assert.deepStrictEqual(quoted.result, expired);
    assert.strictEqual(first.result.answer, 'rejected', 'the first valid answer counts');
    assert.deepStrictEqual([named.result, named.refused], [no.result, 'CVE-2 javascript:S1'], 'only the named findings are refused');
    assert.deepStrictEqual(typo.result, expired, 'an unknown ID is no answer');
    assert.strictEqual(typo.replies.filter(r => r.includes('`CVE-22`') && !r.includes('`CVE-2`')).length, 1, 'the wrong ID is reported once');
    assert.deepStrictEqual(longer.result, expired, '/approve takes no IDs');
    assert.strictEqual(longer.replies.filter(r => r.startsWith('Not counted')).length, 2, 'every near miss gets one reply');
    assert.ok(![...stranger.replies, ...quoted.replies].some(r => r.startsWith('Not counted')), 'no reply to a stranger or to normal text');
    assert.deepStrictEqual(await stored('approved'), ['CVE-1 Ignore', 'CVE-2 Ignore', 'javascript:S1 Ignore'], 'an approval covers what was held');
    assert.deepStrictEqual(await stored('rejected'), ['CVE-1 Hold', 'CVE-2 Hold', 'javascript:S1 Hold', 'CVE-3 Hold'], 'a refusal also covers the released High finding');
    assert.deepStrictEqual(await stored('rejected', 'CVE-2'), ['CVE-1 Ignore', 'CVE-2 Hold', 'javascript:S1 Ignore'], 'the findings that were not named are accepted');
    assert.deepStrictEqual(await stored('rejected', 'CVE-3'), ['CVE-1 Ignore', 'CVE-2 Ignore', 'javascript:S1 Ignore', 'CVE-3 Hold'], 'an earlier approval can be taken back by name');
    assert.strictEqual(await stored('rejected', 'CVE-9'), 'exit 1', 'an unknown ID stores nothing');
    console.log('approval: all checks passed');
})().catch(e => { console.error(e); process.exit(1); });
