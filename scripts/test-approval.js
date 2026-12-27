// Runs approval.js against a fake GitHub: who may approve, what counts as an answer, and what happens without one.
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { spawn } = require('child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asva-')), summary = path.join(dir, 's.md');
fs.writeFileSync(summary, '2 held');

async function attempt(comments) {
    const seen = { events: [], closed: false };
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', c => { body += c; }).on('end', () => {
            res.setHeader('Content-Type', 'application/json');
            if (req.url === '/events') { seen.events.push(JSON.parse(body).status); res.statusCode = 204; return res.end(); }
            if (req.method === 'PATCH') seen.closed = JSON.parse(body).state === 'closed';
            res.end(JSON.stringify(req.method === 'GET' ? comments.map(([login, text]) => ({ user: { login }, body: text })) : { number: 1, html_url: 'https://github.com/o/r/issues/1' }));
        });
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const output = path.join(dir, String(server.address().port));
    const url = `http://127.0.0.1:${server.address().port}`;
    const child = spawn('node', [path.join(__dirname, 'approval.js'), '--scan-id', 'x', '--summary', summary], { env: { ...process.env, GITHUB_STEP_SUMMARY: '', GITHUB_OUTPUT: output, GITHUB_API_URL: url, ASVA_URL: url,
        GITHUB_TOKEN: 't', GITHUB_REPOSITORY: 'o/r', APPROVERS: 'Owner', APPROVAL_MINUTES: '0.03', APPROVAL_POLL_SECONDS: '0.2' } });
    const code = await new Promise(r => child.on('close', r));
    server.close();
    return { code, answer: fs.readFileSync(output, 'utf8').trim(), ...seen };
}

// gate.js label, run from a copy because it reads out/ next to itself
async function stored(decision) {
    ['gate.js', 'transform.js'].forEach(f => fs.cpSync(path.join(__dirname, f), path.join(dir, 'scripts', f)));
    ['out', 'demo-shop'].forEach(d => fs.mkdirSync(path.join(dir, d), { recursive: true }));
    const finding = (slmVulnScoring, decision) => ({ decision, vulnerability: { slmVulnScoring } });
    fs.writeFileSync(path.join(dir, 'out/response.json'), JSON.stringify({ detailedDecisions: [finding('CRITICAL', 'Hold'), finding('HIGH', 'Hold'), finding('HIGH', 'Ignore'), finding('LOW', 'Ignore')] }));
    let labels;
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', c => { body += c; }).on('end', () => {
            if (req.url === '/vulnerability') labels = JSON.parse(body).detailedDecisions.map(d => `${d.vulnerability.slmVulnScoring} ${d.userDecision}`);
            res.end();
        });
    });
    await new Promise(r => server.listen(0, '127.0.0.1', r));
    const child = spawn('node', [path.join(dir, 'scripts/gate.js'), 'label', '--scan-id', 'x', '--decision', decision], { env: { ...process.env, SERVICE_PATH: '', ASVA_URL: `http://127.0.0.1:${server.address().port}` } });
    assert.strictEqual(await new Promise(r => child.on('close', r)), 0);
    server.close();
    return labels;
}

(async () => {
    const [yes, no, stranger, quoted, first] = await Promise.all([
        attempt([['owner', ' /approve\n']]), attempt([['owner', '/reject']]), attempt([['stranger', '/approve']]),
        attempt([['owner', 'do not /approve yet']]), attempt([['stranger', '/approve'], ['owner', '/reject'], ['owner', '/approve']]),
    ]);
    assert.deepStrictEqual(yes, { code: 0, answer: 'answer=approved', events: ['waiting', 'approved'], closed: true });
    assert.deepStrictEqual(no, { code: 1, answer: 'answer=rejected', events: ['waiting', 'rejected'], closed: true });
    assert.deepStrictEqual(stranger, { code: 1, answer: 'answer=expired', events: ['waiting', 'expired'], closed: true });
    assert.deepStrictEqual(quoted, { code: 1, answer: 'answer=expired', events: ['waiting', 'expired'], closed: true });
    assert.strictEqual(first.code, 1, 'the first valid answer counts');
    assert.deepStrictEqual(await stored('approved'), ['CRITICAL Ignore', 'HIGH Ignore'], 'an approval covers what was held');
    assert.deepStrictEqual(await stored('rejected'), ['CRITICAL Hold', 'HIGH Hold', 'HIGH Hold'], 'a refusal also covers the released High finding');
    console.log('approval: 7 checks passed');
})();
