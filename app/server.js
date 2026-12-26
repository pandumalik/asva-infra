const http = require('http');
const cron = require('node-cron');
const { PORT } = require('./config');
const { trainAndLoadModels } = require('./utils/ml');

const handlePredict = require('./routes/predict');
const handleHealth = require('./routes/health');
const handleRetrain = require('./routes/retrain');
const handleVulnerability = require('./routes/vulnerability');
const handleReport = require('./routes/report');
const handleCompare = require('./routes/compare');
const handleBenchmark = require('./routes/benchmark');
const handleEnvironments = require('./routes/environments');
const events = require('./utils/events');
const fs = require('fs');
const path = require('path');

const server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const { pathname, searchParams } = new URL(req.url, 'http://localhost');

    // Demo dashboard + live progress stream
    if (pathname === '/dashboard' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        fs.createReadStream(path.join(__dirname, 'public/dashboard.html')).pipe(res);
    } else if (pathname === '/events' && req.method === 'GET') {
        events.handleStream(req, res);
    } else if (pathname === '/events' && req.method === 'POST') {
        events.handleEmit(req, res);
    } else if (pathname === '/events/runs' && req.method === 'GET') {
        events.handleRuns(req, res);
    } else if (pathname === '/events/replay' && req.method === 'POST') {
        events.handleReplay(req, res, searchParams);
    } else if (pathname === '/environments' && req.method === 'GET') {
        handleEnvironments(req, res);
    } else if (req.url === '/predict' && req.method === 'POST') {
        handlePredict(req, res);
    } else if (req.url === '/health' && req.method === 'GET') {
        handleHealth(req, res);
    } else if (req.url === '/retrain' && req.method === 'GET') {
        handleRetrain(req, res);
    } else if (req.url === '/vulnerability' && req.method === 'POST') {
        handleVulnerability(req, res);
    } else if (req.url === '/report' && req.method === 'POST') {
        handleReport(req, res);
    } else if (req.url === '/compare' && req.method === 'POST') {
        handleCompare(req, res);
    } else if (req.url === '/benchmark' && req.method === 'POST') {
        handleBenchmark(req, res);
    } else {
        res.writeHead(404);
        res.end(JSON.stringify({ error: "Not Found" }));
    }
});

cron.schedule('0 1 * * *', () => {
    console.log("--- KICKING OFF NIGHTLY RETRAINING (CRON) ---");
    trainAndLoadModels();
}, {
    scheduled: true,
    timezone: "Asia/Jakarta"
});

console.log("Starting prediction service...");
server.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
    trainAndLoadModels();
});