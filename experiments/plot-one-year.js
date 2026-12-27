#!/usr/bin/env node
// Draws DIR/weeks.csv (written by one-year.js) as one SVG figure: three measures for every setup, weeks 13 to 52, rule "weakness".
//   node experiments/plot-one-year.js DIR
const fs = require('fs');
const path = require('path');
const dir = process.argv[2];
const [head, ...lines] = fs.readFileSync(path.join(dir, 'weeks.csv'), 'utf8').trim().split('\n').map(l => l.split(','));
const rows = lines.map(l => Object.fromEntries(l.map((v, i) => [head[i], isNaN(v) ? v : Number(v)]))).filter(r => r.policy === 'weakness' && r.week > 12);
const SETUPS = [['today', 'Gate of today'], ['memory', 'Memory only, no forest'], ['expire90', 'Approvals expire: 90 days'], ['expire30', 'Approvals expire: 30 days'], ['critical30', 'Critical accepted: 30 days'], ['critical90', 'Critical accepted: 90 days'],
    ['wrong15', '15% wrong answers'], ['wrong30', '30% wrong answers'], ['medium', 'Medium held too'], ['quiet', 'Few new findings'], ['quietCritical90', 'Few new, Critical 90 days']];
const MEASURES = [['Gate says DEPLOY by itself', 'deploy', 'runs', 100, '%', 1], ['Questions per promotion', 'asked', 'runs', 1, '', 1], ['High and Critical findings wrongly released', 'wrongRelease', 'findings', 100, '%', 1]];
let s = '';
SETUPS.forEach(([, label], i) => { s += `<text x="185" y="${122 + i * 30}" text-anchor="end" class="v">${label}</text>`; });
MEASURES.forEach(([title, k, of, factor, unit, digits], m) => {
    const x0 = 200 + m * 265, val = SETUPS.map(([arm]) => { const r = rows.filter(q => q.arm === arm), t = (c) => r.reduce((a, q) => a + q[c], 0); return factor * t(k) / t(of); }), max = Math.max(...val);
    s += `<text x="${x0}" y="86" class="b">${title}</text><path d="M${x0} 100V${100 + SETUPS.length * 30}" stroke="#bbb"/>`;
    val.forEach((v, i) => {
        const w = 190 * v / max, y = 108 + i * 30, r = Math.min(4, w);
        s += `<path d="M${x0} ${y}h${w - r}q${r} 0 ${r} ${r}v${18 - 2 * r}q0 ${r} ${-r} ${r}h${-(w - r)}Z" fill="${i ? '#257de0' : '#666'}"/><text x="${x0 + w + 6}" y="${y + 14}" class="v">${v.toFixed(digits)}${unit}</text>`;
    });
});
const H = 120 + SETUPS.length * 30;
fs.writeFileSync(path.join(dir, 'figure-6-one-year.svg'), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 ${H}" width="1000" height="${H}"><style>text{font:12px "Segoe UI",Arial,sans-serif;fill:#666}.t{font-size:18px;font-weight:600;fill:#191919}.b{font-size:12.5px;font-weight:600;fill:#191919}.v{fill:#191919}</style><rect width="100%" height="100%" fill="#fff"/><text x="20" y="30" class="t">One simulated year of weekly promotions</text><text x="20" y="50">Starts from 16 real scans; engineer, fixes and public attacks are simulated. Weeks 13 to 52, mean of ${new Set(rows.map(r => r.seed)).size} repeats.</text>${s}</svg>`);
