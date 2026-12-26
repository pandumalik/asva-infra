// REMOVED jspdf and jspdf-autotable from here
const fs = require("fs");

function drawPieSlice(doc, x, y, radius, startAngle, endAngle, color) {
    doc.setFillColor(color[0], color[1], color[2]);

    const startRad = startAngle * (Math.PI / 180);
    const endRad = endAngle * (Math.PI / 180);

    const steps = 50;
    const angleStep = (endRad - startRad) / steps;

    doc.moveTo(x, y);
    doc.lineTo(x + radius * Math.cos(startRad), y + radius * Math.sin(startRad));

    for (let i = 1; i <= steps; i++) {
        const currentRad = startRad + i * angleStep;
        doc.lineTo(x + radius * Math.cos(currentRad), y + radius * Math.sin(currentRad));
    }

    doc.lineTo(x, y);
    doc.fill();
}

function drawPieChart(doc, x, y, radius, title, data) {
    doc.setFontSize(18);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(40, 40, 40);
    doc.text(title, x - radius, y - radius - 10);

    const total = data.reduce((acc, item) => acc + item.value, 0);
    if (total === 0) {
        doc.setFillColor(200, 200, 200);
        doc.circle(x, y, radius, 'F');
        return;
    }

    let currentAngle = 0;
    data.forEach(item => {
        if (item.value > 0) {
            const sliceAngle = (item.value / total) * 360;
            const startAngle = currentAngle;
            const endAngle = currentAngle + sliceAngle;

            drawPieSlice(doc, x, y, radius, startAngle, endAngle, item.color);

            currentAngle = endAngle;
        }
    });

    doc.setFontSize(11);
    doc.setFont('helvetica', 'normal');
    let legendY = y - radius;

    data.forEach(item => {
        if (item.value > 0) {
            const percent = ((item.value / total) * 100).toFixed(1);
            const legendText = `${item.label}: ${item.value} (${percent}%)`;

            doc.setFillColor(item.color[0], item.color[1], item.color[2]);
            doc.rect(x + radius + 5, legendY - 3.5, 4, 4, 'F');

            doc.setTextColor(0, 0, 0);
            doc.text(legendText, x + radius + 15, legendY);

            legendY += 7;
        }
    });
}

// Severity rank on the reported score (SLM_VULN_SCORING), CRITICAL first.
const SEVERITY_RANK = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4 };
const scoreOf = (v) => String(v.slmVulnScoring || v.severity || '').toUpperCase();
const bySeverity = (a, b) => (SEVERITY_RANK[scoreOf(a.vulnerability)] || 99) - (SEVERITY_RANK[scoreOf(b.vulnerability)] || 99);
/** Honest label for the verifier outcome: only an FQS re-scan proves that the finding is gone. */
function verificationLabel(rem) {
    const stage = rem.verificationDetails?.stage || '';
    if (stage === 'ALL_PASSED_RESCAN') return '[RE-SCAN A]';
    if (stage === 'FQS_GRADE_U') return '[CODE: REVIEW]'; // code patches are not re-scanned inside the service
    if (/^FQS_GRADE_[BC]$/.test(stage)) return `[GRADE ${stage.slice(-1)}: REVIEW]`;
    if (rem.status === 'VERIFIED') return '[FORM ONLY]';
    return '[ESCALATE]';
}
/** Groups items by key, keeping the first item of each group and the group size. */
function groupBy(items, keyFn) {
    const m = new Map();
    for (const item of items) {
        const k = keyFn(item);
        if (m.has(k)) m.get(k).count++;
        else m.set(k, { item, count: 1 });
    }
    return [...m.values()];
}

async function generatePDFService(reportData, companyName, repoName) {
    // 1. DYNAMICALLY IMPORT NEW VERSIONS
    const { jsPDF } = await import('jspdf');
    const { default: autoTable } = await import('jspdf-autotable');

    const scanId = reportData.scanId;
    const generationDate = new Date().toLocaleDateString('en-US', {
        year: 'numeric', month: 'long', day: 'numeric'
    });

    const doc = new jsPDF({
        orientation: 'landscape',
        unit: 'mm',
        format: 'a4'
    });

    doc.setFillColor(248, 249, 250);
    doc.rect(0, 0, 297, 210, 'F');
    doc.setFillColor(33, 100, 170);
    doc.rect(0, 0, 80, 210, 'F');

    // A neutral report name (demos, papers) also drops the company logo unless REPORT_LOGO names one explicitly.
    const logoPath = process.env.REPORT_LOGO ?? (process.env.REPORT_COMPANY_NAME ? '' : 'logo.png');
    if (logoPath) {
        try {
            doc.addImage(fs.readFileSync(logoPath), 'PNG', 15, 25, 50, 50);
        } catch (err) {
            console.log(`${logoPath} not found, skipping logo.`);
        }
    }

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(36);
    doc.setTextColor(40, 40, 40);
    doc.text(companyName, 100, 60);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(26);
    doc.setTextColor(80, 80, 80);
    doc.text('Vulnerability Scan Report', 100, 80);

    doc.setDrawColor(33, 100, 170);
    doc.setLineWidth(1);
    doc.line(100, 85, 280, 85);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(22);
    doc.setTextColor(40, 40, 40);
    doc.text(repoName, 100, 105);

    doc.setFontSize(14);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(120, 120, 120);
    doc.text(`Scan ID: ${scanId}`, 100, 130);
    doc.text(`Report Generated: ${generationDate}`, 100, 140);

    doc.addPage('a4', 'landscape');
    doc.setFontSize(24);
    doc.setFont('helvetica', 'bold');
    doc.setTextColor(40, 40, 40);
    doc.text('Report Summary', 20, 30);

    const stats = {
        critical: 0, high: 0, medium: 0, low: 0,
        hold: 0, ignore: 0
    };

    // The report rates every finding by SLM_VULN_SCORING (severity in its deployment); see utils/contextEnricher.js
    const scored = (v) => String(v.slmVulnScoring || v.severity || '').toUpperCase();

    reportData.detailedDecisions.forEach(item => {
        const severity = scored(item.vulnerability).toLowerCase();
        const decision = item.decision.toLowerCase();

        if (stats.hasOwnProperty(severity)) stats[severity]++;
        if (stats.hasOwnProperty(decision)) stats[decision]++;
    });

    const totalVulnerabilities = stats.critical + stats.high + stats.medium + stats.low;

    doc.setFontSize(14);
    doc.setFont('helvetica', 'bold');
    doc.text('Overall Recommendation:', 20, 50);
    doc.setFont('helvetica', 'normal');
    doc.text(reportData.overallRecommendation, 95, 50);

    doc.setFont('helvetica', 'bold');
    doc.text('Algorithm Used:', 20, 60);
    doc.setFont('helvetica', 'normal');
    doc.text(reportData.algorithmUsed, 95, 60);

    doc.setFont('helvetica', 'bold');
    doc.text('Total Vulnerabilities Found:', 20, 70);
    doc.setFont('helvetica', 'normal');
    doc.text(totalVulnerabilities.toString(), 95, 70);

    const severityColors = {
        'CRITICAL': [211, 47, 47],
        'HIGH': [245, 124, 0],
        'MEDIUM': [251, 192, 45],
        'LOW': [25, 118, 210]
    };

    const decisionColors = {
        'On Hold': [230, 126, 34],
        'Ignored': [149, 165, 166]
    };

    const vulnerabilityData = [
        { label: 'CRITICAL', value: stats.critical, color: severityColors.CRITICAL },
        { label: 'HIGH', value: stats.high, color: severityColors.HIGH },
        { label: 'MEDIUM', value: stats.medium, color: severityColors.MEDIUM },
        { label: 'LOW', value: stats.low, color: severityColors.LOW },
    ];

    const decisionData = [
        { label: 'On Hold', value: stats.hold, color: decisionColors['On Hold'] },
        { label: 'Ignored', value: stats.ignore, color: decisionColors['Ignored'] },
    ];

    drawPieChart(doc, 50, 140, 30, 'Vulnerability Breakdown', vulnerabilityData);
    drawPieChart(doc, 180, 140, 30, 'Decision Breakdown', decisionData);

    doc.addPage('a4', 'landscape');

    const tableHead = [['SLM Vuln Scoring', 'Vulnerability Name', 'Count', 'Scan Type', 'Language', 'Decision']];

    // Report only: identical findings (same name, layer, language, scores and decision) are shown once with a count.
    // The summary page and pie charts above still count every finding.
    const groups = groupBy(reportData.detailedDecisions, item => [item.vulnerability.vulnerabilityName, item.vulnerability.scanType,
        item.vulnerability.language, scored(item.vulnerability), String(item.vulnerability.severity).toUpperCase(), item.decision].join('|'));
    const sortedGroups = groups.sort((a, b) => bySeverity(a.item, b.item) || b.count - a.count);

    const tableBody = sortedGroups.map(({ item, count }) => [
        scored(item.vulnerability) + (scored(item.vulnerability) !== String(item.vulnerability.severity).toUpperCase() ? `\n(scanner: ${String(item.vulnerability.severity).toUpperCase()})` : ''),
        item.vulnerability.vulnerabilityName,
        String(count),
        item.vulnerability.scanType,
        item.vulnerability.language,
        item.decision
    ]);

    autoTable(doc, {
        head: tableHead,
        body: tableBody,
        startY: 30,
        margin: { top: 30, left: 15, right: 15 },
        headStyles: {
            fillColor: [41, 128, 185],
            textColor: [255, 255, 255],
            fontStyle: 'bold'
        },
        alternateRowStyles: {
            fillColor: [245, 245, 245]
        },
        columnStyles: {
            0: { cellWidth: 25 },
            1: { cellWidth: 'auto' }, // rest of the 267 mm between margins
            2: { cellWidth: 15, halign: 'center' },
            3: { cellWidth: 25 },
            4: { cellWidth: 25 },
            5: { cellWidth: 25 }
        },
        didParseCell: function (data) {
            if (data.column.index === 0 && data.cell.section === 'body') {
                const severity = String(data.cell.raw).split('\n')[0];
                if (severityColors[severity]) {
                    data.cell.styles.textColor = severityColors[severity];
                    data.cell.styles.fontStyle = 'bold';
                }
            }
        },
        didDrawPage: function (data) {
            doc.setFontSize(24);
            doc.setFont('helvetica', 'bold');
            doc.setTextColor(40, 40, 40);
            doc.text('Detailed Vulnerability List', 15, 20);
            doc.setFontSize(9);
            doc.setFont('helvetica', 'italic');
            doc.setTextColor(100, 100, 100);
            doc.text(`${reportData.detailedDecisions.length} findings shown as ${sortedGroups.length} distinct rows; Count = identical findings (same name, layer, language, score and decision).`, 15, 26);
        }
    });

    // Contextual triage: code findings judged against the service's own IaC controls
    const contextItems = reportData.detailedDecisions.filter(item => item.vulnerability.context);
    if (contextItems.length > 0) {
        doc.addPage('a4', 'landscape');
        doc.setFontSize(22);
        doc.setFont('helvetica', 'bold');
        doc.setTextColor(40, 40, 40);
        doc.text('Contextual Triage: IaC Coverage & Recommendations', 15, 20);
        doc.setFontSize(10);
        doc.setFont('helvetica', 'italic');
        doc.setTextColor(100, 100, 100);
        const cs = reportData.contextSummary || {};
        // wrap to the 267 mm between margins; the table starts below the last line
        const note = doc.splitTextToSize(`Judge: ${cs.mode || 'n/a'}. SLM Vuln Scoring: one level lower when a cited blocking control covers the attack path (CRITICAL never below HIGH); one level higher when nothing covers it and the deployment aggravates it.`, 267);
        doc.text(note, 15, 27);
        const contextTableY = 27 + note.length * 4.5;

        autoTable(doc, {
            head: [['Vulnerability / CWE', 'Scanner -> SLM scoring', 'Coverage', 'Evidence (Helm / Terraform)', 'Recommendation', 'Judge']],
            body: groupBy(contextItems, item => {
                const v = item.vulnerability, c = v.context;
                return [v.vulnerabilityName, [].concat(v.cwe || []).join(','), v.cweId, v.severity, v.slmVulnScoring, c.covered, (c.evidence || []).join(';'), c.recommendation].join('|');
            }).sort((a, b) => bySeverity(a.item, b.item) || b.count - a.count).map(({ item, count }) => {
                const v = item.vulnerability, c = v.context;
                const sc = v.slmVulnScoring || v.severity;
                const sev = sc !== v.severity ? `${v.severity} -> ${sc}\n(${c.scoring?.source || 'changed'})` : v.severity;
                return [
                    `${String(v.vulnerabilityName)}\n(${[].concat(v.cwe || []).join(', ') || v.cweId || ''})${count > 1 ? `\nx${count} occurrences` : ''}`,
                    sev, c.covered, (c.evidence || []).join('\n').slice(0, 300) || '-',
                    [c.recommendation, c.reviewSuggestion && `[review] ${c.reviewSuggestion}`].filter(Boolean).join('\n') || '-', c.judge || '-',
                ];
            }),
            startY: contextTableY,
            margin: { top: 32, left: 15, right: 15 },
            headStyles: { fillColor: [52, 73, 94], textColor: [255, 255, 255], fontStyle: 'bold' },
            alternateRowStyles: { fillColor: [248, 249, 250] },
            columnStyles: {
                0: { cellWidth: 62 }, 1: { cellWidth: 26 }, 2: { cellWidth: 20 },
                3: { cellWidth: 62, font: 'courier', fontSize: 7 }, 4: { cellWidth: 'auto' }, 5: { cellWidth: 25, fontSize: 7 }, // auto = rest of the 267 mm
            },
        });
    }

    // Check if there are SLM remediations to display
    const remediatedItems = reportData.detailedDecisions.filter(item => item.remediation && (item.remediation.patchDiff || item.remediation.status))
        .sort(bySeverity);
    if (remediatedItems.length > 0) {
        doc.addPage('a4', 'landscape');

        doc.setFontSize(22);
        doc.setFont('helvetica', 'bold');
        doc.setTextColor(40, 40, 40);
        doc.text('Tier 2 SLM Remediations & PR Patches', 15, 20);

        doc.setFontSize(10);
        doc.setFont('helvetica', 'italic');
        doc.setTextColor(100, 100, 100);
        doc.text(doc.splitTextToSize('Verification: "re-scan A" = patch applied and the scanner no longer reports the finding (Fix Quality Score grade A); "form only" = only form checks passed (re-scan off), review before merging; "escalate" = rejected, needs an engineer. Fix guidance = the scanner\'s resolution (IaC) or the contextual recommendation (code).', 267), 15, 27);

        const remediationHead = [['Vulnerability / CWE', 'Target File', 'SLM Model', 'Latency', 'Verification', 'Remediation Diff / Action']];
        const remediationBody = remediatedItems.map(item => {
            const vuln = item.vulnerability;
            const rem = item.remediation;
            const fileInfo = vuln.filePath ? `${vuln.filePath}${vuln.lineRange?.start ? `:${vuln.lineRange.start}` : ''}` : 'N/A';
            // whole patch up to 40 lines (long patches are summarised; the runner also saves each patch as a .diff file)
            const lines = rem.patchDiff ? String(rem.patchDiff).split('\n') : [];
            const patchSnippet = lines.length ? lines.slice(0, 40).join('\n') + (lines.length > 40 ? `\n... (+${lines.length - 40} more lines)` : '') : (rem.error || 'No patch generated');
            const guidance = vuln.scanType === 'SAST' ? vuln.context?.recommendation : vuln.iacContext?.resolution;

            return [
                `${vuln.vulnerabilityName}\n(${vuln.cweId || vuln.scanType})${guidance ? `\n\nFix guidance: ${guidance}` : ''}`,
                fileInfo,
                rem.modelUsed || 'default',
                rem.latencyMs ? `${rem.latencyMs}ms` : 'N/A',
                verificationLabel(rem),
                patchSnippet
            ];
        });

        autoTable(doc, {
            head: remediationHead,
            body: remediationBody,
            startY: 42,
            margin: { top: 32, left: 15, right: 15 },
            headStyles: {
                fillColor: [39, 174, 96],
                textColor: [255, 255, 255],
                fontStyle: 'bold'
            },
            alternateRowStyles: {
                fillColor: [248, 249, 250]
            },
            columnStyles: {
                0: { cellWidth: 55 },
                1: { cellWidth: 45 },
                2: { cellWidth: 35 },
                3: { cellWidth: 20 },
                4: { cellWidth: 28 },
                5: { cellWidth: 'auto', font: 'courier', fontSize: 8 } // rest of the 267 mm between margins
            },
            didParseCell: function (data) {
                if (data.column.index === 4 && data.cell.section === 'body') {
                    if (data.cell.raw === '[RE-SCAN A]') { // green only when the re-scan proved the fix
                        data.cell.styles.textColor = [39, 174, 96];
                        data.cell.styles.fontStyle = 'bold';
                    } else {
                        data.cell.styles.textColor = [230, 126, 34];
                        data.cell.styles.fontStyle = 'bold';
                    }
                }
            }
        });
    }

    return doc.output('arraybuffer');
}

module.exports = { generatePDFService };