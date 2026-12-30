'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const UI = require('../public/assets/js/dashboard-ui.js');
const MediaWikiDashboard = require('../public/assets/js/scan-dashboard.js');
const RiskEngine = require('../public/assets/js/risk-engine.js');

function mockDocument() {
    const elements = new Map();
    function make(tag = 'div') {
        const classes = new Set();
        return {
            tag, children: [], events: {}, textContent: '', value: '', hidden: false, disabled: false,
            classList: {
                add(...names) { names.forEach(n => classes.add(n)); },
                remove(...names) { names.forEach(n => classes.delete(n)); },
                contains(n) { return classes.has(n); }
            },
            appendChild(node) {
                this.children.push(node);
                if (node.id) elements.set(node.id, node);
                return node;
            },
            replaceChildren() { this.children = []; },
            removeAttribute(attr) { delete this[attr]; },
            remove() {
                elements.delete(this.id);
                for (const child of this.children) if (child.id) elements.delete(child.id);
            },
            addEventListener(name, fn) { this.events[name] = fn; },
            set innerHTML(_) { throw new Error('Untrusted markup insertion'); }
        };
    }
    return {
        getElementById(key) {
            if (!elements.has(key) && !key.startsWith('scan-performance-')) elements.set(key, make());
            return elements.get(key) ?? null;
        },
        createElement(tag) { return make(tag); }
    };
}

const progress = {
    scan_id: 'HKL-regression', status: 'completed', phase: 'completed',
    processed_records: 30, total_records: 30, percentage: 100,
    failed_records: 0, critical: 1, high: 1, medium: 3, low: 21, findings: 26
};
const findings = Array.from({length: 26}, (_, i) => ({
    path: 'example/file-' + i + '.php',
    severity: i === 0 ? 'critical' : i === 1 ? 'high' : i < 5 ? 'medium' : 'low',
    score: 25, confidence: 40, reason: 'Voorbeeld', indicators: ['Voorbeeldindicator']
}));
function dashboard() {
    const doc = mockDocument();
    return {doc, view: new MediaWikiDashboard('scan-dashboard', doc)};
}
function texts(node) { return [node.textContent, ...node.children.flatMap(texts)]; }

test('Missing measurements are not reported as zero', () => {
    assert.equal(UI.number(null), '—');
    assert.equal(UI.seconds(undefined), 'Niet gemeten');
    assert.equal(UI.checkpointSeconds({}), null);
    assert.equal(UI.checkpointSeconds({started_at: '2026-12-30T06:00:00Z', completed_at: '2026-12-30T06:00:12Z'}), 12);
    assert.equal(UI.checkpointSeconds({started_at: '2026-12-30T06:00:12Z', completed_at: '2026-12-30T06:00:00Z'}), null);
    assert.equal(UI.percent(100), '100,00%');
    assert.equal(UI.status('constructor'), '—');
});
test('Shared finding row preserves score, coverage, reductions and nested evidence as literal text', () => {
    const doc = mockDocument();
    const literal = '<img src=x onerror=alert(1)>';
    const row = UI.renderFindingRow(doc, {
        severity: 'high', score: 85, confidence: 75, score_basis: 'php-patterns',
        path: literal, category: 'php-patterns', reason: literal, indicators: [literal],
        reductions: ['Contextvoorbeeld'], analysis_status: 'incomplete', probe_status: 'sampled',
        marker_context: 'unexpected', evidence: [{severity: 'high', reason: literal}, {severity: 'low', reason: 'extra'}]
    });
    assert.equal(row.className, 'severity-high');
    assert.equal(row.children.length, 4);
    assert.equal(row.children[1].children[0].textContent, literal);
    const all = texts(row).join(' ');
    for (const part of ['Hoog / 85', '75%', 'PHP-analyse', 'onvolledig', 'Steekproefsgewijze', 'Contextvoorbeeld', '2 onderliggende', literal]) assert.ok(all.includes(part), part);
});
test('MediaWiki report shows 25 rows then remaining row; severity totals do not change', () => {
    const {doc, view} = dashboard();
    view.completedRisk(progress, findings);
    assert.equal(doc.getElementById('findings-body').children.length, 25);
    assert.equal(doc.getElementById('risk-total').textContent, '26');
    doc.getElementById('next-page').events.click();
    assert.equal(doc.getElementById('findings-body').children.length, 1);
    assert.match(doc.getElementById('page-status').textContent, /26–26 van 26/);
    doc.getElementById('previous-page').events.click();
    assert.equal(doc.getElementById('findings-body').children.length, 25);
    assert.equal(doc.getElementById('previous-page').disabled, true);
    doc.getElementById('severity-filter').value = 'high';
    doc.getElementById('severity-filter').events.change();
    assert.equal(doc.getElementById('findings-body').children.length, 1);
    assert.equal(doc.getElementById('risk-total').textContent, '26');
    assert.equal(doc.getElementById('next-page').disabled, true);
});
test('A mismatching or missing report never becomes an empty successful result', () => {
    const {doc, view} = dashboard();
    view.completedRisk(progress, findings);
    view.completedRisk(progress, []);
    assert.equal(doc.getElementById('findings-body').children.length, 0);
    assert.match(doc.getElementById('page-status').textContent, /Geen eindrapport geladen/);
    assert.equal(doc.getElementById('severity-filter').disabled, true);
    assert.equal(doc.getElementById('mw-operation-error').hidden, false);
    assert.equal(doc.getElementById('risk-total').textContent, '26');
});
test('An actual empty report still shows scope limitation', () => {
    const {doc, view} = dashboard();
    view.completedRisk({...progress, findings: 0, critical: 0, high: 0, medium: 0, low: 0}, []);
    assert.match(doc.getElementById('page-status').textContent, /geen schoonverklaring/);
    assert.equal(doc.getElementById('severity-filter').disabled, false);
});
test('New scan resets stale findings, completion and controls', () => {
    const {doc, view} = dashboard();
    view.completedRisk(progress, findings);
    view.beginScan();
    assert.equal(doc.getElementById('findings-section').hidden, true);
    assert.equal(doc.getElementById('risk-dashboard').hidden, true);
    assert.equal(doc.getElementById('findings-body').children.length, 0);
    assert.equal(doc.getElementById('report-location').textContent, '—');
    assert.equal(doc.getElementById('mw-start-button').disabled, true);
    assert.equal(doc.getElementById('risk-dashboard').classList.contains('scan-completed'), false);
});
test('MediaWiki completion preserves measured performance and native progress', () => {
    const {doc, view} = dashboard();
    view.beginScan();
    view.completed({scan_id: 'HKL-regression', status: 'completed', phase: 'completed', percentage: 100,
        processed_files: 30, total_files: 30, failed_files: 0,
        performance: {observed_records: 30, observed_from_processed_files: 0, sha256_ms: 5000, peak_memory_bytes: 25165824},
        browser_performance: {elapsed_ms: 50650}});
    assert.equal(doc.getElementById('scan-progress-bar').value, 100);
    const all = texts(doc.getElementById('scan-performance-table')).join(' ');
    assert.match(all, /volledige SHA-256 5,00 s/);
    assert.match(all, /50,65 s/);
    assert.match(all, /24.0 MiB/);
    assert.equal(doc.getElementById('mw-version').textContent, 'Niet gerapporteerd');
    view.updateRisk({...progress, failed_records: undefined});
    assert.equal(doc.getElementById('mw-risk-failed').textContent, '—');
    assert.equal(doc.getElementById('mw-incomplete-findings').textContent, 'Rapport nog niet geladen');
});
test('MediaWiki risk report failure calls the error handler, not completion', async () => {
    const calls = [];
    let completed = false, error = null;
    const engine = new RiskEngine({onCompleted: () => { completed = true; }, onError: message => { error = message; }});
    engine.call = async (endpoint, payload) => {
        calls.push([endpoint, payload]);
        if (endpoint === '/api/risk/start' || endpoint === '/api/risk/batch') return {success: true, progress};
        return {success: false, message: 'Rapport niet gevonden'};
    };
    await engine.start('HKL-regression');
    assert.deepEqual(calls.map(c => c[0]), ['/api/risk/start', '/api/risk/batch', '/api/risk/findings']);
    assert.equal(calls[1][1].batch_size, 250);
    assert.equal(error, 'Rapport niet gevonden');
    assert.equal(completed, false);
    assert.equal(engine.running, false);
});
test('MediaWiki successful report callback preserves all rows and severity order', async () => {
    let report;
    const engine = new RiskEngine({onCompleted: (p, rows) => { report = rows; }});
    engine.call = async endpoint => endpoint === '/api/risk/findings'
        ? {success: true, findings: findings.slice().reverse()} : {success: true, progress};
    await engine.start('HKL-regression');
    assert.deepEqual(report.map(r => r.severity), findings.map(r => r.severity));
    assert.equal(report.length, 26);
});
