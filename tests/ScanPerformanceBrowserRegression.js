'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const HKLScanEngine = require('../public/assets/js/scan-engine.js');

const id = 'HKL-perf-test';
function progress(processed_files, total_files, status = 'running') {
    return {scan_id: id, processed_files, total_files, status};
}
function engine(total, options = {}, serverLimit = 500) {
    const requests = [];
    let processed = 0;
    const instance = new HKLScanEngine(options);
    instance.sleep = async () => {};
    instance.request = async (endpoint, payload) => {
        requests.push([endpoint, payload]);
        if (endpoint === '/api/scan/start') {
            return {success: true, scan_id: id, progress: progress(0, total, total === 0 ? 'completed' : 'pending')};
        }
        const count = Math.min(payload.batch_size, serverLimit, total - processed);
        processed += count;
        return {success: true, progress: progress(processed, total, processed === total ? 'completed' : 'running')};
    };
    return {instance, requests};
}

test('Default wait is smaller than the previous fixed 150 ms', () => {
    assert.equal(new HKLScanEngine().delayMs, 25);
});
test('Fast batches grow within bounded limits', () => {
    assert.equal(HKLScanEngine.adaptBatch(100, 100, 200), 150);
    assert.equal(HKLScanEngine.adaptBatch(200, 200, 200), 250);
    assert.equal(HKLScanEngine.adaptBatch(250, 250, 50), 250);
});
test('Slow or time-limited batches back off', () => {
    assert.equal(HKLScanEngine.adaptBatch(250, 80, 4000), 80);
    assert.ok(HKLScanEngine.adaptBatch(250, 250, 6000) < 250);
    assert.equal(HKLScanEngine.adaptBatch(25, 1, 20000), 25);
});
test('Fast adaptive scan sends all records and fewer than fixed 100 batches', async () => {
    const {instance, requests} = engine(1000);
    const p = await instance.start('fixture');
    assert.equal(p.processed_files, 1000);
    const batches = requests.filter(r => r[0] === '/api/scan/batch');
    assert.ok(batches.length < 10);
    assert.ok(batches.every(r => r[1].scan_id === id && r[1].batch_size <= 250));
    assert.equal(p.browser_performance.batch_count, batches.length);
    assert.ok(p.browser_performance.elapsed_ms >= 0);
    assert.ok(p.browser_performance.batch_requests_ms >= 0);
});
test('Server is allowed to stop earlier than requested without skipping records', async () => {
    const {instance} = engine(250, {}, 17);
    const p = await instance.start('fixture');
    assert.equal(p.processed_files, 250);
    assert.equal(p.status, 'completed');
});
test('Adaptive mode can be turned off and explicit batch size remains honored', async () => {
    const {instance, requests} = engine(123, {batchSize: 20, adaptive: false, delayMs: 0});
    await instance.start('fixture');
    assert.ok(requests.filter(r => r[0] === '/api/scan/batch').every(r => r[1].batch_size === 20));
    assert.equal(instance.delayMs, 0);
});
test('Empty inventory makes no batch requests', async () => {
    const {instance, requests} = engine(0);
    assert.equal((await instance.start('fixture')).status, 'completed');
    assert.equal(requests.length, 1);
});
test('No-progress batch does not loop indefinitely', async () => {
    const {instance} = engine(100, {}, 0);
    await assert.rejects(instance.start('fixture'), /Ongeldige inventarisvoortgang/);
    assert.equal(instance.running, false);
});
test('An invalid initial response is rejected', async () => {
    const app = new HKLScanEngine();
    app.request = async () => ({success: true, scan_id: id});
    await assert.rejects(app.start('fixture'), /Ongeldige initiële/);
});
test('A new scan resets batch size and measurements', async () => {
    const {instance} = engine(100);
    const first = await instance.start('fixture');
    assert.equal(first.browser_performance.batch_count, 1);
    const other = engine(300);
    instance.request = other.instance.request;
    const second = await instance.start('fixture');
    assert.equal(other.requests[1][1].batch_size, 100);
    assert.equal(second.processed_files, 300);
    assert.equal(second.browser_performance.batch_count, other.requests.length - 1);
});
test('Failure is propagated instead of declaring completion', async () => {
    const app = new HKLScanEngine();
    app.request = async () => { throw new Error('offline'); };
    await assert.rejects(app.start('fixture'), /offline/);
    assert.equal(app.running, false);
});
