'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {newTngScanId, HKLTngApi, HKLTngRunner, HKLTngDashboard} = require('../public/assets/js/tng-dashboard.js');

const id = 'HKL-TNG-20261230-053120-60dc2266af';
const progress = (processed_records, status = 'running') => ({
    scan_id: id, platform: 'TNG', processed_records, total_records: 3,
    percentage: processed_records / 3 * 100, status
});
const inventory = {scan_id: id, platform: 'TNG', status: 'completed', total_files: 3};
function fakeApi(responses) {
    const calls = [];
    return {
        calls,
        async call(action, payload) {
            calls.push([action, payload]);
            assert.ok(responses.length, 'Unexpected API call: ' + action);
            const next = responses.shift();
            if (next instanceof Error) throw next;
            return next;
        }
    };
}

test('Browser scan-ID is UTC and matches CLI format', () => {
    assert.equal(newTngScanId(new Date('2026-12-30T05:31:20Z'), {
        getRandomValues: () => Uint8Array.from([0x60, 0xdc, 0x22, 0x66, 0xaf])
    }), id);
});
test('Start inventories once, opens the checkpoint and processes batches', async () => {
    const api = fakeApi([{inventory}, {inventory, progress: progress(0, 'pending')},
        {progress: progress(1)}, {progress: progress(3, 'completed')}]);
    const runner = new HKLTngRunner(api);
    const result = await runner.run(id, {scan_path: 'fixture', use_hkl_profile: true, include_hkl_iocs: false});
    assert.equal(result.paused, false);
    assert.deepEqual(api.calls.map(x => x[0]), ['start', 'open', 'batch', 'batch']);
    assert.equal(api.calls[0][1].include_hkl_iocs, false);
    assert.equal(runner.running, false);
});
test('Pause stops after committed batch, resume keeps the same scan ID', async () => {
    const api = fakeApi([{inventory, progress: progress(0, 'pending')}, {progress: progress(1)},
        {inventory, progress: progress(1)}, {progress: progress(3, 'completed')}]);
    let pausedOnce = false;
    const runner = new HKLTngRunner(api, {onProgress(p) {
        if (p.processed_records === 1 && !pausedOnce) { pausedOnce = true; runner.pause(); }
    }});
    assert.equal((await runner.run(id)).paused, true);
    assert.equal((await runner.run(id)).paused, false);
    assert.deepEqual(api.calls.map(x => x[0]), ['open', 'batch', 'open', 'batch']);
    assert.ok(api.calls.every(x => x[1].scan_id === id));
});
test('Completed CLI scan opens without sending batch actions', async () => {
    const api = fakeApi([{inventory, progress: progress(3, 'completed')}]);
    const result = await new HKLTngRunner(api).run(id);
    assert.equal(result.paused, false);
    assert.equal(api.calls.length, 1);
});
test('Network interruption resets runner, does not create a replacement ID', async () => {
    const api = fakeApi([{inventory, progress: progress(1)}, new Error('offline'),
        {inventory, progress: progress(1)}, {progress: progress(3, 'completed')}]);
    const runner = new HKLTngRunner(api);
    await assert.rejects(runner.run(id), /offline/);
    assert.equal(runner.running, false);
    assert.equal((await runner.run(id)).paused, false);
    assert.ok(api.calls.every(x => x[0] !== 'start'));
});
test('Unexpected no-progress batch stops rather than looping forever', async () => {
    const api = fakeApi([{inventory, progress: progress(1)}, {progress: progress(1)}]);
    await assert.rejects(new HKLTngRunner(api).run(id), /geen voortgang/);
});
test('A cross-platform or inconsistent completion is rejected', async () => {
    for (const p of [{...progress(3, 'completed'), platform: 'MediaWiki'}, progress(2, 'completed')]) {
        await assert.rejects(new HKLTngRunner(fakeApi([{inventory, progress: p}])).run(id), /Ongeldige TNG-voortgang/);
    }
});
test('Concurrent run in one tab is rejected', async () => {
    const runner = new HKLTngRunner(fakeApi([{inventory, progress: progress(3, 'completed')}]));
    const one = runner.run(id);
    await assert.rejects(runner.run(id), /loopt al/);
    await one;
});
test('API uses local POST with JSON and the custom header', async () => {
    const api = new HKLTngApi(async (url, opts) => {
        assert.equal(url, '/tng-api.php?action=open');
        assert.equal(opts.method, 'POST');
        assert.equal(opts.headers['X-HKL-Local'], '1');
        assert.equal(JSON.parse(opts.body).scan_id, id);
        return {ok: true, json: async () => ({success: true, scan_id: id})};
    });
    await api.call('open', {scan_id: id});
});
test('API error or wrong ID does not become an empty successful result', async () => {
    for (const response of [
        {ok: false, status: 500, json: async () => ({success: false, message: 'fout'})},
        {ok: true, json: async () => ({success: true, scan_id: 'wrong'})},
        {ok: false, status: 504, json: async () => { throw new Error('invalid JSON'); }}
    ]) {
        await assert.rejects(new HKLTngApi(async () => response).call('open', {scan_id: id}));
    }
});

function mockDocument() {
    const elements = new Map();
    function make(tag = 'div') {
        return {
            tag, children: [], events: {}, textContent: '', value: '', hidden: false, disabled: false,
            appendChild(node) { this.children.push(node); return node; },
            replaceChildren() { this.children = []; },
            removeAttribute(attr) { delete this[attr]; },
            addEventListener(name, fn) { this.events[name] = fn; },
            set innerHTML(_) { throw new Error('HTML injection sink used'); }
        };
    }
    return {
        getElementById(key) {
            if (!elements.has(key)) elements.set(key, make());
            return elements.get(key);
        },
        createElement(tag) { return make(tag); }
    };
}
test('Untrusted report values are rendered as literal text, not markup', () => {
    const doc = mockDocument();
    const dashboard = new HKLTngDashboard(doc, fakeApi([]));
    const dangerous = '<img src=x onerror=alert(1)>';
    dashboard.addFinding({severity: 'high', score: 80, confidence: 75, path: dangerous, categories: ['php-patterns'],
        reason: dangerous, indicators: [dangerous], analysis_status: 'incomplete'});
    const row = doc.getElementById('findings-body').children[0];
    assert.equal(row.children[1].children[0].textContent, dangerous);
    assert.equal(row.children[2].children[1].textContent, dangerous);
});
test('Report paging and error keep real totals and clear stale rows', async () => {
    const doc = mockDocument();
    const row = {severity: 'low', path: 'example.php', score: 25};
    const api = fakeApi([{severity: null, page: {offset: 0, items: [row], total: 2, has_more: true}},
        {severity: null, page: {offset: 1, items: [row], total: 2, has_more: false}},
        new Error('offline')]);
    const dashboard = new HKLTngDashboard(doc, api);
    dashboard.finished = true;
    dashboard.scanId = id;
    await dashboard.firstPage();
    assert.equal(doc.getElementById('next-page').disabled, false);
    assert.match(doc.getElementById('page-status').textContent, /1–1 van 2/);
    await dashboard.loadPage(1, [0]);
    assert.equal(doc.getElementById('previous-page').disabled, false);
    await dashboard.firstPage();
    assert.equal(doc.getElementById('findings-body').children.length, 0);
    assert.match(doc.getElementById('page-status').textContent, /niet geladen/);
});
