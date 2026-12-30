'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const builder = require('../bin/tng-release-builder.js');
const root = path.resolve(__dirname, '..');
const lockName = 'distribution/tng/release-sources.json';
const sha = value => createHash('sha256').update(value).digest('hex');
const lock = builder.loadLock(root);

function fixture(t) {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'hkl-builder-test-'));
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    const project = path.join(base, 'project');
    const output = path.join(base, 'output');
    fs.mkdirSync(project);
    fs.mkdirSync(output);
    for (const relative of [lockName, ...lock.sources.map(x => x.source), ...lock.dependency_evidence.map(x => x.source)]) {
        const target = path.join(project, relative);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.copyFileSync(path.join(root, relative), target);
    }
    return {
        project, output,
        build: () => builder.buildCandidate(project, output),
        check: () => builder.checkSources(project),
        verify: candidate => builder.verifyCandidate(candidate, lock),
        put(relative, value) {
            const target = path.join(project, relative);
            fs.mkdirSync(path.dirname(target), { recursive: true });
            fs.writeFileSync(target, value);
        }
    };
}

test('Exacte bronlock, variant en Composer-bewijs zijn geldig', () => {
    const result = builder.checkSources(root);
    assert.equal(result.entries.size, 40);
    assert.equal(result.lock.public_release, false);
    assert.equal(builder.classes(lock).length, 21);
});

test('Windows CRLF en LF leveren dezelfde bronhash', t => {
    const f = fixture(t);
    const file = lock.sources[0].source;
    const text = fs.readFileSync(path.join(f.project, file), 'utf8').replace(/\r\n/g, '\n');
    f.put(file, text.replace(/\n/g, '\r\n'));
    const lockText = fs.readFileSync(path.join(f.project, lockName), 'utf8').replace(/\r\n/g, '\n');
    f.put(lockName, lockText.replace(/\n/g, '\r\n'));
    assert.equal(f.check().entries.size, 40);
});

test('Ongeldige UTF-8, BOM, NUL en losse CR worden geweigerd', () => {
    for (const value of [Buffer.from([0xff]), Buffer.from('\uFEFFtest'), Buffer.from('a\0b'), Buffer.from('a\rb')]) {
        assert.throws(() => builder.normalize(value, 'fixture'));
    }
});

test('Aangepaste bronlock is niet zelf goed te keuren', t => {
    const f = fixture(t);
    f.put(lockName, JSON.stringify({ ...lock, public_release: true }));
    assert.throws(() => f.build(), /Bronlock wijkt af/);
    assert.deepEqual(fs.readdirSync(f.output), []);
});

test('Gewijzigde toegestane bron blokkeert vóór uitvoer', t => {
    const f = fixture(t);
    f.put(lock.sources[0].source, 'changed source');
    assert.throws(() => f.build(), /Hash of grootte wijkt af/);
    assert.deepEqual(fs.readdirSync(f.output), []);
});

test('Ontbrekende bron blokkeert vóór uitvoer', t => {
    const f = fixture(t);
    fs.unlinkSync(path.join(f.project, lock.sources[0].source));
    assert.throws(() => f.build());
    assert.deepEqual(fs.readdirSync(f.output), []);
});

test('Nieuw Composer-pakket of gewijzigd afhankelijkheidsbewijs blokkeert', t => {
    const f = fixture(t);
    f.put('composer.lock', '{"packages":[{"name":"example/example"}]}');
    assert.throws(() => f.build(), /Hash of grootte wijkt af/);
});

test('Interne policy kan niet de standaardvariant vervangen', t => {
    const f = fixture(t);
    const variant = lock.sources.find(x => x.destination.endsWith('TNGDistributionPolicy.php'));
    const p = path.join(f.project, variant.source);
    fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace('STANDARD_ONLY = true', 'STANDARD_ONLY = false'));
    assert.throws(() => f.build(), /Hash of grootte wijkt af/);
});

test('Kandidaat bevat alleen 46 exacte bestanden, geen projectdata of vendor uit checkout', t => {
    const f = fixture(t);
    for (const privatePath of ['storage/scans/example/findings.jsonl', 'storage/logs/private.log',
        '.git/config', 'app/Internal/HklInternalProfile.php', 'vendor/autoload.php',
        'config.php', '.env', 'LocalSettings.php', 'database.sql', 'backup.tar.gz',
        'public/private.php', 'docs/notes.md']) {
        f.put(privatePath, 'UNIQUE_PRIVATE_FIXTURE_MARKER');
    }
    const candidate = f.build();
    assert.equal(f.verify(candidate).files, 46);
    assert.deepEqual(fs.readdirSync(path.join(candidate, 'storage', 'scans')), ['.gitkeep']);
    assert.equal(fs.existsSync(path.join(candidate, 'app/Internal')), false);
    assert.equal(fs.existsSync(path.join(candidate, 'composer.json')), false);
    const autoload = fs.readFileSync(path.join(candidate, 'vendor/autoload.php'), 'utf8');
    assert.match(autoload, /TNGDistributionPolicy/);
    assert.doesNotMatch(autoload, /HklInternalProfile|PhpAnalysisWorker|UNIQUE_PRIVATE_FIXTURE_MARKER/);
    for (const name of builder.expectedFiles(lock).files.keys()) {
        assert.equal(fs.readFileSync(path.join(candidate, name)).includes('UNIQUE_PRIVATE_FIXTURE_MARKER'), false);
    }
    assert.equal(fs.readFileSync(path.join(f.project, 'config.php'), 'utf8'), 'UNIQUE_PRIVATE_FIXTURE_MARKER');
});

test('Nieuwe unieke kandidaatmappen hebben identieke bytes en hashes', t => {
    const f = fixture(t);
    const a = f.build(), b = f.build();
    assert.notEqual(a, b);
    for (const name of builder.expectedFiles(lock).files.keys()) {
        assert.deepEqual(fs.readFileSync(path.join(a, name)), fs.readFileSync(path.join(b, name)));
    }
});

test('Manifest en SHA256SUMS kloppen, inclusief manifest zelf', t => {
    const f = fixture(t);
    const c = f.build();
    const manifest = JSON.parse(fs.readFileSync(path.join(c, 'manifest.json'), 'utf8'));
    assert.equal(manifest.payload_count, 44);
    assert.equal(manifest.license_status, 'unconfirmed');
    for (const file of manifest.files) {
        const data = fs.readFileSync(path.join(c, file.path));
        assert.equal(data.length, file.bytes);
        assert.equal(sha(data), file.sha256);
    }
    const sums = fs.readFileSync(path.join(c, 'SHA256SUMS.txt'), 'utf8').trimEnd().split('\n');
    assert.equal(sums.length, 45);
    for (const entry of sums) {
        const [digest, name] = entry.split('  ');
        assert.equal(digest, sha(fs.readFileSync(path.join(c, name))));
    }
});

test('Verificatie gebruikt vaste bronlock, niet gewijzigde checkoutbronnen', t => {
    const f = fixture(t);
    const c = f.build();
    f.put(lock.sources[0].source, 'later gewijzigd');
    assert.equal(f.verify(c).files, 46);
    assert.throws(() => f.check());
});

test('Aangepaste payload, zelfs met herschreven eigen checksums, faalt', t => {
    const f = fixture(t);
    const c = f.build();
    const name = 'README.md';
    fs.writeFileSync(path.join(c, name), 'changed');
    const mPath = path.join(c, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(mPath, 'utf8'));
    const row = manifest.files.find(x => x.path === name);
    row.bytes = 7; row.sha256 = sha('changed');
    fs.writeFileSync(mPath, JSON.stringify(manifest, null, 2) + '\n');
    const sums = [...manifest.files.map(x => x.path), 'manifest.json'].sort().map(file =>
        sha(fs.readFileSync(path.join(c, file))) + '  ' + file);
    fs.writeFileSync(path.join(c, 'SHA256SUMS.txt'), sums.join('\n') + '\n');
    assert.throws(() => f.verify(c), /Hash of grootte wijkt af/);
});

test('Ontbrekend bestand en extra leeg mapje worden gedetecteerd', t => {
    const f = fixture(t);
    const c = f.build();
    fs.unlinkSync(path.join(c, 'README.md'));
    assert.throws(() => f.verify(c), /Kandidaat mist/);
    const b = f.build();
    fs.mkdirSync(path.join(b, 'extra'));
    assert.throws(() => f.verify(b), /Onverwacht onderdeel/);
});

test('Zelfs een legitiem lokaal scanrapport maakt de kandidaat niet meer pristine', t => {
    const f = fixture(t);
    const c = f.build();
    fs.mkdirSync(path.join(c, 'storage/scans/example'));
    fs.writeFileSync(path.join(c, 'storage/scans/example/findings.jsonl'), '');
    assert.throws(() => f.verify(c), /Onverwacht onderdeel/);
});

test('Reguliere hardlink wordt niet als bron geaccepteerd', t => {
    const f = fixture(t);
    const source = path.join(f.project, lock.sources[0].source);
    try { fs.linkSync(source, path.join(f.project, 'alias')); }
    catch (error) {
        if (['EPERM','EACCES','ENOTSUP','ENOSYS','EXDEV'].includes(error.code)) return t.skip('Hardlinks niet beschikbaar.');
        throw error;
    }
    assert.throws(() => f.check(), /Niet-regulier/);
});

test('Symbolische bronlink en symbolische kandidaatlink worden geweigerd', t => {
    const f = fixture(t);
    const c = f.build();
    const source = path.join(f.project, lock.sources[0].source);
    const alternate = source + '.outside';
    fs.renameSync(source, alternate);
    try { fs.symlinkSync(alternate, source, 'file'); }
    catch (error) {
        if (['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(error.code)) return t.skip('Symbolische links niet beschikbaar.');
        throw error;
    }
    assert.throws(() => f.check(), /Niet-regulier/);
    const target = path.join(c, 'README.md');
    fs.unlinkSync(target);
    fs.symlinkSync(alternate, target, 'file');
    assert.throws(() => f.verify(c), /Niet-regulier/);
});

test('CLI kan geen release publiceren of ongeldige opties accepteren', () => {
    for (const args of [['release'], ['publish'], ['build','--force'], ['verify']]) {
        const result = spawnSync(process.execPath, [path.join(root, 'bin/tng-release-builder.js'), ...args], { encoding: 'utf8' });
        assert.equal(result.status, 1, result.stdout + result.stderr);
        assert.match(result.stderr, /\[FOUT\]/);
    }
});

test('Tijdelijke uitvoer binnen het ontwikkelproject wordt geblokkeerd', t => {
    const f = fixture(t);
    const temp = path.join(f.project, 'temp');
    fs.mkdirSync(temp);
    assert.throws(() => builder.buildCandidate(f.project, temp), /niet in het project/);
    assert.deepEqual(fs.readdirSync(temp), []);
});
