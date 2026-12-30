'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const builder = require('../bin/tng-release-builder.js');
const root = path.resolve(__dirname, '..');
const lockName = 'distribution/tng/release-sources.json';
const lock = builder.loadLock(root);

function fixture(t) {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'hkl-distribution-hygiene-'));
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    const project = path.join(base, 'project');
    const output = path.join(base, 'output');
    fs.mkdirSync(project);
    fs.mkdirSync(output);
    for (const relative of [lockName, ...lock.sources.map(x => x.source),
        ...lock.dependency_evidence.map(x => x.source)]) {
        const to = path.join(project, relative);
        fs.mkdirSync(path.dirname(to), { recursive: true });
        fs.copyFileSync(path.join(root, relative), to);
    }
    function put(relative, value) {
        const target = path.join(project, relative);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, value);
    }
    return { project, put, build: () => builder.buildCandidate(project, output) };
}

function developmentPath(relative) {
    return /(?:^|\/)(?:tests?|fixtures?)(?:\/|$)/i.test(relative)
        || /Regression\.(?:php|js)$/i.test(relative);
}

test('Bronlock en geplande release bevatten geen ontwikkeltests of fixtures', () => {
    assert.equal(lock.version, '0.1.0-dev.4e.1');
    assert.equal(lock.public_release, false);
    assert.equal(lock.license_status, 'unconfirmed');
    for (const row of [...lock.sources, ...lock.dependency_evidence]) {
        assert.equal(developmentPath(row.source), false, row.source);
        if (row.destination) assert.equal(developmentPath(row.destination), false, row.destination);
    }
    const names = [...builder.expectedFiles(lock).files.keys()];
    assert.equal(names.length, 46);
    assert.equal(names.some(developmentPath), false);
});

test('Werkelijke kandidaat sluit testbestanden en synthetische fixtures uit', t => {
    const f = fixture(t);
    const sentinel = 'HKL_DEV_ONLY_HYGIENE_FIXTURE_4B1';
    const localFixtures = [
        ['tests/TNGBinaryMarkerContextRegression.php', '<?php // ' + sentinel + '\n'],
        ['tests/TNGDistributionHygieneRegression.js', '// ' + sentinel + '\n'],
        ['tests/fixtures/example.txt', sentinel],
        ['fixtures/example.txt', sentinel],
        ['public/tests/example.txt', sentinel],
        ['app/Core/Detection/ExampleRegression.php', '<?php // ' + sentinel + '\n']
    ];
    const pristine = f.build();
    for (const [name, value] of localFixtures) f.put(name, value);
    const candidate = f.build();
    assert.equal(builder.verifyCandidate(candidate, lock).files, 46);
    const manifest = JSON.parse(fs.readFileSync(path.join(candidate, 'manifest.json'), 'utf8'));
    assert.equal(manifest.payload_count, 44);
    assert.equal(manifest.files.some(row => developmentPath(row.path)), false);
    for (const name of builder.expectedFiles(lock).files.keys()) {
        const actual = fs.readFileSync(path.join(candidate, name));
        assert.deepEqual(actual, fs.readFileSync(path.join(pristine, name)), name);
        assert.equal(actual.includes(sentinel), false, name);
    }
    for (const [name, value] of localFixtures) {
        assert.equal(fs.existsSync(path.join(candidate, name)), false, name);
        assert.equal(fs.readFileSync(path.join(f.project, name), 'utf8'), value);
    }
});

test('Een naderhand toegevoegd testbestand maakt de release ongeldig', t => {
    const candidate = fixture(t).build();
    const directory = path.join(candidate, 'tests');
    fs.mkdirSync(directory);
    fs.writeFileSync(path.join(directory, 'example.txt'), 'Harmless development-only data.');
    assert.throws(() => builder.verifyCandidate(candidate, lock), /Onverwacht onderdeel/);
});
