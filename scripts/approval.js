#!/usr/bin/env node
// Asks a person to accept or refuse a held promotion, in a GitHub Issue.
//   node scripts/approval.js --scan-id ID --summary FILE      (response.json of the run lies next to FILE)
// Env: GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID, APPROVERS (GitHub logins, comma separated), ASVA_URL,
//      APPROVAL_MINUTES (default 30), APPROVAL_POLL_SECONDS (default 15)
// Exits 0 only when a listed person comments /approve. A refusal (/reject, or /reject ID ID for some findings only), a timeout or an error exits 1.
const fs = require('fs');
const { execFileSync } = require('child_process');
const path = require('path');
const { parseIds } = require('./answers');

const arg = (k) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : undefined; };
const { GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_RUN_ID } = process.env;
const API = process.env.GITHUB_API_URL || 'https://api.github.com';
const scanId = arg('scan-id');
const approvers = (process.env.APPROVERS || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const minutes = Number(process.env.APPROVAL_MINUTES || 30), pollSeconds = Number(process.env.APPROVAL_POLL_SECONDS || 15);

async function github(method, route, body) {
    const res = await fetch(`${API}/repos/${GITHUB_REPOSITORY}/${route}`, {
        method, body: body && JSON.stringify(body),
        headers: { Authorization: `Bearer ${GITHUB_TOKEN}`, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' },
    });
    if (!res.ok) throw new Error(`GitHub ${method} ${route} answered ${res.status}: ${(await res.text()).slice(0, 300)}`);
    return res.json();
}
const emit = (data) => execFileSync('node', [path.join(__dirname, 'gate.js'), 'event', '--scan-id', scanId, '--stage', 'approval', '--data', JSON.stringify(data)], { stdio: 'inherit' });

async function main() {
    if (!scanId || !GITHUB_TOKEN || !approvers.length) throw new Error('--scan-id, GITHUB_TOKEN and APPROVERS are required');
    const run = `https://github.com/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}`;
    // an issue body holds at most 65,536 characters
    const decisions = JSON.parse(fs.readFileSync(path.join(path.dirname(arg('summary')), 'response.json'), 'utf8')).detailedDecisions;
    const summary = fs.readFileSync(arg('summary'), 'utf8').slice(0, 50000);
    const issue = await github('POST', 'issues', {
        title: `Risk acceptance needed: ${scanId}`,
        body: `The gate held this promotion. Comment \`/approve\` to accept the risk and go on, or \`/reject\` to stop. `
            + `\`/reject\` refuses every held finding and takes back earlier approvals of High findings in this service. \`/reject ID ID\` also stops, but refuses only the findings with these IDs and accepts the others, so the gate learns the difference. `
            + `Only these accounts are heard: ${approvers.map(a => `\`${a}\``).join(', ')}. No answer in ${minutes} minutes stops the promotion.\n\n[Workflow run and PDF report](${run})\n\n${summary}`,
    });
    console.log(`waiting for a decision in ${issue.html_url}`);
    emit({ status: 'waiting', url: issue.html_url });

    let decision, by, refused = [];
    const warned = new Set();
    const deadline = Date.now() + minutes * 60000;
    while (!decision && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, pollSeconds * 1000));
        // anyone can comment on a public repository, so the author counts, and the comment must be the command alone
        const comments = await github('GET', `issues/${issue.number}/comments?per_page=100`).catch(e => { console.error(e.message); return []; }); // one failed poll is not an answer
        for (const c of comments.filter(c => approvers.includes(c.user.login.toLowerCase()))) {
            if (!/^\/(approve|reject)/i.test(c.body.trim())) continue;
            const [, command, rest = ''] = /^\/(approve$|reject(?=\s|$))([^]*)$/.exec(c.body.trim()) || [];
            const { ids, unknown } = parseIds(rest, decisions);
            if (!command || unknown.length) { // not an answer: say so once and keep waiting
                const why = command ? `these IDs are not in this run: ${unknown.slice(0, 20).map(w => `\`${w.replace(/`/g, '').slice(0, 80)}\``).join(', ')}` : 'an answer is exactly `/approve`, `/reject` or `/reject ID ID`';
                if (!warned.has(c.id)) await github('POST', `issues/${issue.number}/comments`, { body: `Not counted, because ${why}. Please answer again.` }).then(() => warned.add(c.id), e => console.error(e.message));
                continue;
            }
            decision = command === 'approve' ? 'approved' : 'rejected'; by = c.user.login; refused = ids;
            break;
        }
    }
    decision = decision || 'expired';
    if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `answer=${decision}\nrefused=${refused.join(' ')}\n`);
    emit({ status: decision, by, url: issue.html_url });
    const text = decision === 'expired' ? `No decision within ${minutes} minutes: the promotion is stopped.` : `Risk ${decision === 'approved' ? 'accepted' : 'refused'} by \`${by}\`.${refused.length ? ` Refused: ${refused.join(', ')}; the other held findings are accepted.` : ''}`;
    await github('POST', `issues/${issue.number}/comments`, { body: text });
    await github('PATCH', `issues/${issue.number}`, { state: 'closed' });
    console.log(text);
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text} ${issue.html_url}\n`);
    if (decision !== 'approved') process.exitCode = 1;
}
main().catch(e => { console.error(`APPROVAL FAILED: ${e.message}`); process.exitCode = 1; });
