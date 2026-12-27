#!/usr/bin/env node
// Draws DIR/curve.csv (written by learning-curve.js) as SVG figures, one for each comparison the file has data for. Lines are means over the repeats, bands are one standard deviation.
//   node experiments/plot-learning-curve.js DIR
const fs = require('fs');
const path = require('path');
const dir = process.argv[2];
const [head, ...lines] = fs.readFileSync(path.join(dir, 'curve.csv'), 'utf8').trim().split('\n').map(l => l.split(','));
const rows = lines.map(l => Object.fromEntries(l.map((v, i) => [head[i], isNaN(v) ? v : Number(v)])));
const seeds = new Set(rows.map(r => r.seed)).size, rounds = Math.max(...rows.map(r => r.round));

const PANELS = Object.fromEntries(Object.entries({ context: 'Rule uses deployment facts', weakness: 'Rule uses weakness type + facts', team: 'Each service has its own rule', change: 'Exposure of half the services changes after round 50', random: 'Control: random answers' }).filter(([p]) => rows.some(r => r.policy === p)));
const HOLD = ['hold', 'Always hold (no learning)', '#666666'];
const FIGURES = {
    'figure-1-features': ['What the model needs: accuracy on High findings it has never seen', [['ml9', 'Forest, 9 features', '#257de0'], ['ml7', 'Forest, 7 features', '#f47230'], HOLD]],
    'figure-4-memory': ['Inside the gate: Random Forest or simple memory? All open High findings', [['gateNamed', 'Gate with Random Forest', '#257de0'], ['memory', 'Gate with memory only, no ML', '#f47230'], HOLD], 'openAccuracy'],
    'figure-5-unseen': ['Without the gate rules: accuracy on High findings never seen before', [['ml9', 'Random Forest', '#257de0'], ['lookup', 'Majority per service and weakness type, no ML', '#f47230'], HOLD]],
    'figure-3-named': ['Naming the bad findings: accuracy on all open High findings, old and new', [['gateNamed', '/reject with IDs', '#257de0'], ['gateFinding', 'One answer per finding', '#f47230'], ['gateRun', '/reject without IDs', '#00b894'], HOLD], 'openAccuracy'],
    'figure-2-answers': ['How answers are given: accuracy on High findings it has never seen', [['ml9', 'Forest alone, one answer per finding', '#257de0'], ['gateFinding', 'Gate, one answer per finding', '#f47230'], ['gateRun', 'Gate as deployed, one answer per run', '#00b894'], HOLD]],
};
const W = 1000, PW = 370, PH = 210, LO = 30, H = 110 + 290 * Math.ceil(Object.keys(PANELS).length / 2);
const y = (v) => PH * (1 - (100 * v - LO) / (100 - LO)), x = (r) => PW * r / rounds;

for (const [name, [title, series, metric = 'accuracy']] of Object.entries(FIGURES)) {
    if (!head.includes(metric) || series.some(([arm]) => !rows.some(r => r.arm === arm))) continue;
    let s = '';
    Object.entries(PANELS).forEach(([policy, label], i) => {
        const ends = [];
        s += `<g transform="translate(${50 + (i % 2) * 485},${130 + Math.floor(i / 2) * 290})"><text y="-14" class="b">${label}</text>`;
        for (let v = 40; v <= 100; v += 20) s += `<path d="M0 ${y(v / 100)}H${PW}" stroke="#e5e5e5"/><text x="-8" y="${y(v / 100) + 4}" text-anchor="end">${v}%</text>`;
        for (let r = 0; r <= rounds; r += rounds / 4) s += `<text x="${x(r)}" y="${PH + 18}" text-anchor="middle">${r}</text>`;
        s += `<text x="${PW / 2}" y="${PH + 36}" text-anchor="middle">Round (scan, answer, retrain)</text>`;
        [...series].reverse().forEach(([arm, , color]) => {
            const by = {};
            rows.filter(r => r.policy === policy && r.arm === arm).forEach(r => (by[r.round] = by[r.round] || []).push(r[metric]));
            const pts = Object.entries(by).map(([r, a]) => { const m = a.reduce((p, q) => p + q) / a.length; return [x(r), m, Math.sqrt(a.reduce((p, q) => p + (q - m) ** 2, 0) / a.length)]; });
            const line = (f, list = pts) => list.map(p => `${p[0].toFixed(1)} ${y(f(p)).toFixed(1)}`).join('L');
            if (arm !== 'hold') s += `<path d="M${line(p => Math.min(1, p[1] + p[2]))}L${line(p => p[1] - p[2], [...pts].reverse())}Z" fill="${color}" opacity=".1"/>`;
            s += `<path d="M${line(p => p[1])}" fill="none" stroke="${color}" stroke-linejoin="round" ${arm === 'hold' ? 'stroke-width="1.5" stroke-dasharray="6 4"' : 'stroke-width="2"'}/>`;
            const last = pts[pts.length - 1];
            ends.push({ at: y(last[1]), dot: y(last[1]), color, text: `${(100 * last[1]).toFixed(0)}%` });
        });
        // values that lie too close are moved apart and joined to their line end
        ends.sort((a, b) => a.at - b.at).forEach((e, k) => { if (k) e.at = Math.max(e.at, ends[k - 1].at + 14); });
        ends.forEach(e => { s += `<path d="M${PW + 4} ${e.dot}L${PW + 16} ${e.at}" stroke="${e.color}"/><circle cx="${PW}" cy="${e.dot}" r="4" fill="${e.color}" stroke="#fff" stroke-width="2"/><text x="${PW + 19}" y="${e.at + 4}" class="v">${e.text}</text>`; });
        s += '</g>';
    });
    let at = 50;
    const legend = series.map(([arm, label, color]) => { const g = `<path d="M${at} 72h22" stroke="${color}" stroke-width="2.5" ${arm === 'hold' ? 'stroke-dasharray="6 4"' : ''}/><text x="${at + 28}" y="76">${label}</text>`; at += 50 + label.length * 5.9; return g; }).join('');
    fs.writeFileSync(path.join(dir, `${name}.svg`), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}"><style>text{font:12px "Segoe UI",Arial,sans-serif;fill:#666}.t{font-size:18px;font-weight:600;fill:#191919}.b{font-size:14px;font-weight:600;fill:#191919}.v{fill:#191919}</style><rect width="100%" height="100%" fill="#fff"/><text x="50" y="30" class="t">${title}</text><text x="50" y="50">Simulated findings and engineer, 5% wrong answers. Mean of ${seeds} repeats, band = 1 standard deviation.</text>${legend}${s}</svg>`);
}
