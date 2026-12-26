// ASVA DEMO SERVICE: synthetic and intentionally vulnerable. Never expose it.
// Each weakness is planted to show one kind of cross-layer judgement during the thesis defense:
//   XSS (CWE-79), SQL injection (CWE-89)     -> fully covered by the ingress WAF (ModSecurity + OWASP CRS)
//   cleartext HTTP (CWE-319)                 -> fully covered by force-ssl-redirect at the ingress
//   path traversal, command injection, SSRF  -> only partially covered (WAF, read-only FS, non-root, NetworkPolicy)
//   hardcoded secret (CWE-798)               -> no IaC control helps; the gate must hold it
const http = require('http');
const express = require('express');
const mysql = require('mysql');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const axios = require('axios');

const app = express();
const db = mysql.createConnection({ host: 'db', user: 'shop', password: 'Sup3rS3cret!2026', database: 'shop' });

// Reflected XSS
app.get('/greet', (req, res) => {
    res.send('<h1>Hello ' + req.query.name + '</h1>');
});

// SQL injection
app.get('/product', (req, res) => {
    db.query('SELECT * FROM products WHERE id = ' + req.query.id, (err, rows) => {
        if (err) return res.status(500).send('error');
        res.json(rows);
    });
});

// Path traversal
app.get('/invoice', (req, res) => {
    fs.readFile(path.join(__dirname, 'invoices', req.query.file), (err, data) => {
        if (err) return res.status(404).send('not found');
        res.send(data);
    });
});

// Command injection
app.get('/ping', (req, res) => {
    exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out));
});

// Server-side request forgery
app.get('/preview', async (req, res) => {
    const r = await axios.get(req.query.url);
    res.send(r.data);
});

// Cleartext transport
http.createServer(app).listen(8080);
