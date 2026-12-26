/**
 * Live progress events for the demo dashboard (/dashboard).
 * Every event goes to connected browsers over Server-Sent Events (GET /events)
 * and is appended to data/events/<scanId>.jsonl, so a run can be replayed later.
 */
const fs = require('fs');
const path = require('path');

const DIR = path.join(__dirname, '../data/events');
const clients = new Set();
const SAFE_ID = /^[\w.-]{1,100}$/; // scanId becomes a file name

function broadcast(ev) {
    const line = `data: ${JSON.stringify(ev)}\n\n`;
    clients.forEach(res => res.write(line));
}

function emit(scanId, stage, data = {}) {
    const ev = { ...data, t: Date.now(), scanId, stage };
    broadcast(ev);
    if (!SAFE_ID.test(String(scanId))) return;
    try {
        fs.mkdirSync(DIR, { recursive: true });
        const file = path.join(DIR, `${scanId}.jsonl`);
        // a run log is a few hundred KB; the cap stops unauthenticated POST /events from filling the disk
        if (fs.existsSync(file) && fs.statSync(file).size > 10 * 1024 * 1024) return;
        fs.appendFileSync(file, JSON.stringify(ev) + '\n');
    } catch (e) {
        console.error('[events] could not log event:', e.message);
    }
}

function handleStream(req, res) {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(': connected\n\n');
    // a browser that opens or reconnects during a run first gets what it missed
    const [latest] = listRuns();
    if (latest) readRun(latest.scanId).forEach(ev => res.write(`data: ${JSON.stringify(ev)}\n\n`));
    clients.add(res);
    const ping = setInterval(() => res.write(': ping\n\n'), 15000);
    req.on('close', () => { clearInterval(ping); clients.delete(res); });
}

// POST /events from the local runner: { scanId, stage, ...data }
function handleEmit(req, res) {
    let body = '';
    req.on('data', c => { body += c; if (body.length > 1e6) req.destroy(); });
    req.on('end', () => {
        try {
            const { scanId, stage, ...data } = JSON.parse(body);
            if (!scanId || !stage) throw new Error('scanId and stage are required');
            emit(scanId, stage, data);
            res.writeHead(204);
            res.end();
        } catch (e) {
            res.writeHead(400);
            res.end(JSON.stringify({ error: e.message }));
        }
    });
}

function listRuns() {
    try {
        return fs.readdirSync(DIR).filter(f => f.endsWith('.jsonl'))
            .map(f => ({ scanId: f.slice(0, -6), mtime: fs.statSync(path.join(DIR, f)).mtimeMs }))
            .sort((a, b) => b.mtime - a.mtime);
    } catch { return []; } // no runs yet
}

// a truncated last line (run killed mid-write) must not crash the server
const readRun = (scanId) => fs.readFileSync(path.join(DIR, `${scanId}.jsonl`), 'utf8').split('\n').filter(Boolean)
    .flatMap(l => { try { return [JSON.parse(l)]; } catch { return []; } });

function handleRuns(req, res) {
    res.writeHead(200);
    res.end(JSON.stringify(listRuns()));
}

// POST /events/replay?scanId=..&speed=..  re-broadcasts a logged run
function handleReplay(req, res, params) {
    const scanId = params.get('scanId');
    const speed = Math.min(Math.max(Number(params.get('speed')) || 1, 0.25), 50);
    const file = path.join(DIR, `${scanId}.jsonl`);
    if (!SAFE_ID.test(String(scanId)) || !fs.existsSync(file)) {
        res.writeHead(404);
        res.end(JSON.stringify({ error: 'run not found' }));
        return;
    }
    const events = readRun(scanId);
    // a wait, such as a person deciding, is cut to 10 seconds; origT keeps the real durations on screen
    let at = 0;
    events.forEach((ev, i) => {
        if (i) at += Math.min(Math.max(ev.t - events[i - 1].t, 0), 10000) / speed;
        setTimeout(() => broadcast({ ...ev, replay: true, origT: ev.t }), at);
    });
    res.writeHead(202);
    res.end(JSON.stringify({ scanId, events: events.length, durationMs: Math.round(at) }));
}

module.exports = { emit, handleStream, handleEmit, handleRuns, handleReplay };
