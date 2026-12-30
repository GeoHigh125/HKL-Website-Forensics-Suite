'use strict';

/**
 * Commit 0003e-4e.1 – private candidate builder.
 * No publishing, archives, network access, Git writes or PHP execution.
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createHash } = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');
const LOCK = 'distribution/tng/release-sources.json';
const LOCK_SHA256 = '3ba58487946642b8ea1624a22fca34c13f04289ed522410b93bc408e9a10407e';
const MAX_FILE = 1024 * 1024;
const MAX_TOTAL = 8 * MAX_FILE;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = value => Buffer.from(value, 'utf8');
const ordered = items => [...items].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);

function fail(message) { throw new Error(message); }

function parts(relative) {
    if (typeof relative !== 'string' || !/^[A-Za-z0-9._/-]+$/.test(relative)) {
        fail('Ongeldig relatief pad.');
    }
    const result = relative.split('/');
    if (result.some(part => !part || part === '.' || part === '..' || part.endsWith('.')
        || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part))) {
        fail('Ongeldig padsegment.');
    }
    return result;
}

function equalPath(a, b) {
    const normal = p => process.platform === 'win32' ? path.normalize(p).toLowerCase() : path.normalize(p);
    return normal(a) === normal(b);
}

function canonicalRoot(root) {
    const absolute = path.resolve(root);
    const st = fs.lstatSync(absolute);
    if (!st.isDirectory() || st.isSymbolicLink()) fail('Root is geen reguliere map.');
    // Resolve the OS temp parent (which may itself be an OS-managed alias).
    return fs.realpathSync(absolute);
}

function inspect(root, relative, directory = false) {
    const segments = parts(relative);
    let absolute = root;
    let stat;
    for (let i = 0; i < segments.length; i++) {
        absolute = path.join(absolute, segments[i]);
        stat = fs.lstatSync(absolute);
        const dir = i < segments.length - 1 || directory;
        if (stat.isSymbolicLink() || !equalPath(fs.realpathSync(absolute), absolute)
            || (dir ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)) {
            fail('Niet-regulier bestand, alias of link: ' + relative);
        }
    }
    return { absolute, stat };
}

function readBounded(root, relative) {
    const { absolute, stat } = inspect(root, relative);
    if (stat.size > MAX_FILE) fail('Bestand te groot: ' + relative);
    const fd = fs.openSync(absolute, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try {
        const opened = fs.fstatSync(fd);
        if (!opened.isFile() || opened.nlink !== 1 || opened.size !== stat.size
            || opened.ino !== stat.ino || opened.dev !== stat.dev) {
            fail('Bestand gewijzigd tijdens openen: ' + relative);
        }
        // Fixed-size read, including one extra byte to detect growth.
        const data = Buffer.alloc(opened.size + 1);
        let offset = 0;
        while (offset < data.length) {
            const count = fs.readSync(fd, data, offset, data.length - offset, null);
            if (!count) break;
            offset += count;
        }
        if (offset !== opened.size) fail('Bestandsgrootte gewijzigd tijdens lezen: ' + relative);
        return data.subarray(0, offset);
    } finally { fs.closeSync(fd); }
}

function normalize(data, name) {
    let source;
    try { source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data); }
    catch { fail('Ongeldige UTF-8: ' + name); }
    source = source.replace(/\r\n/g, '\n');
    if (source.startsWith('\uFEFF') || source.includes('\r') || source.includes('\0')) {
        fail('Onverwachte tekstcodering: ' + name);
    }
    return bytes(source);
}

function assertRecord(data, record, name) {
    if (data.length !== record.bytes || sha(data) !== record.sha256) {
        fail('Hash of grootte wijkt af: ' + name + '. Herstel de gecontroleerde bronversie; geen automatische goedkeuring.');
    }
}

function loadLock(root) {
    const lockBytes = normalize(readBounded(root, LOCK), LOCK);
    if (sha(lockBytes) !== LOCK_SHA256) fail('Bronlock wijkt af; gecontroleerde revisie vereist.');
    const lock = JSON.parse(lockBytes.toString('utf8'));
    if (lock.schema !== 'hkl-tng-candidate-sources-v1' || lock.public_release !== false
        || lock.license_status !== 'unconfirmed' || lock.normalization !== 'utf8-lf'
        || lock.sources.length !== 40 || lock.dependency_evidence.length !== 2) {
        fail('Onverwacht of publiek releaseprofiel.');
    }
    const destinations = new Set();
    for (const record of [...lock.sources, ...lock.dependency_evidence]) {
        parts(record.source);
        if (!/^[a-f0-9]{64}$/.test(record.sha256) || !Number.isSafeInteger(record.bytes)
            || record.bytes < 0 || record.bytes > MAX_FILE) fail('Ongeldige bronlockregel.');
        if (record.destination !== undefined) {
            parts(record.destination);
            const key = record.destination.toLowerCase();
            if (destinations.has(key)) fail('Dubbele bestemming.');
            destinations.add(key);
        }
    }
    return lock;
}

function checkedSources(root, lock) {
    const entries = new Map(), evidence = new Map();
    let total = 0;
    for (const record of [...lock.sources, ...lock.dependency_evidence]) {
        const data = normalize(readBounded(root, record.source), record.source);
        assertRecord(data, record, record.source);
        total += data.length;
        if (total > MAX_TOTAL) fail('Bronbudget overschreden.');
        (record.destination ? entries : evidence).set(record.destination || record.source, data);
    }
    const composer = JSON.parse(evidence.get('composer.json').toString('utf8'));
    const composerLock = JSON.parse(evidence.get('composer.lock').toString('utf8'));
    if (Object.keys(composer.require || {}).join(',') !== 'php' || composer.require.php !== '^8.1'
        || Object.keys(composer['require-dev'] || {}).length
        || !Array.isArray(composerLock.packages) || composerLock.packages.length
        || !Array.isArray(composerLock['packages-dev']) || composerLock['packages-dev'].length) {
        fail('Externe Composer-afhankelijkheden vereisen een nieuwe review.');
    }
    const policy = entries.get('app/Core/Distribution/TNGDistributionPolicy.php').toString('utf8');
    if (!policy.includes('public const STANDARD_ONLY = true;')) fail('Standaardpolicy ontbreekt.');
    const reviewPolicy = entries.get('bin/tng-review-policy.js').toString('utf8');
    if (!reviewPolicy.includes('module.exports=Object.freeze({standardOnly:true});'))
        fail('Standaardpolicy voor aanvullende controle ontbreekt.');

    // Validate the autoload derivation against the pinned source declarations.
    for (const [file, name] of classes(lock)) {
        const php = entries.get(file).toString('utf8');
        const index = name.lastIndexOf('\\');
        if (!php.includes('namespace ' + name.slice(0, index) + ';')
            || !new RegExp('^final class ' + name.slice(index + 1) + '\\b', 'm').test(php)) {
            fail('Onverwachte classdeclaratie: ' + file);
        }
    }
    return entries;
}

function classes(lock) {
    return lock.sources
        .map(record => record.destination)
        .filter(file => file.startsWith('app/') && file.endsWith('.php')
            && file !== 'app/Core/Detection/PhpAnalysisWorker.php')
        .map(file => [file, 'HKL\\Forensics\\' + file.slice(4, -4).replace(/\//g, '\\')]);
}

function phpQuote(value) { return "'" + value.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'"; }

function generated(lock) {
    const map = classes(lock).map(([file, name]) =>
        '        ' + phpQuote(name) + ' => ' + phpQuote(file) + ',').join('\n');
    return new Map([
        ['vendor/autoload.php', bytes(
            '<?php\ndeclare(strict_types=1);\n\n' +
            '// Generated explicit class map; no external dependencies.\n' +
            'spl_autoload_register(static function (string $class): void {\n' +
            '    static $map = [\n' + map + '\n    ];\n' +
            '    if (isset($map[$class])) {\n' +
            "        require dirname(__DIR__) . '/' . $map[$class];\n" +
            '    }\n});\n')],
        ['README.md', bytes(
            '# HKL TNG Scanner — private test candidate\n\n' +
            'Version: ' + lock.version + '\n\n' +
            'NIET VOOR VERSPREIDING / NOT FOR DISTRIBUTION.\n' +
            'Distributietoestemming en licentie zijn nog niet bevestigd.\n\n' +
            'Open QUICKSTART.txt voor de Nederlandse en Engelse instructies.\n' +
            'PHP 8.1+ is nodig; Composer en Node.js zijn niet nodig voor de basisscan. Node.js 20+ is optioneel voor de aanvullende binaire controle.\n' +
            'Gebruik alleen een stabiele lokale TNG-kopie; geen actieve website.\n' +
            'De rapporten blijven lokaal. Een scan is geen schoonverklaring.\n\n' +
            'See QUICKSTART.txt for Dutch and English instructions.\n' +
            'Use a stable local TNG copy only. Reports remain local.\n' +
            'A scan is not a guarantee of absence of malware.\n')],
        ['NOT_FOR_DISTRIBUTION.txt', bytes(
            'PRIVATE TEST CANDIDATE / UITSLUITEND INTERN TESTEN\n' +
            'Public release: blocked. License: unconfirmed.\n' +
            'Do not publish, upload or send this candidate to other users.\n')],
        ['storage/scans/.gitkeep', Buffer.alloc(0)]
    ]);
}

function description(data) { return { bytes: data.length, sha256: sha(data) }; }

function expectedFiles(lock) {
    const files = new Map(lock.sources.map(({ destination, bytes, sha256 }) =>
        [destination, { bytes, sha256 }]));
    for (const [file, data] of generated(lock)) {
        if (files.has(file)) fail('Dubbele gegenereerde bestemming.');
        files.set(file, description(data));
    }
    const manifest = {
        schema: 'hkl-tng-private-candidate-v1',
        version: lock.version,
        edition: 'standard-tng',
        public_release: false,
        license_status: 'unconfirmed',
        source_lock_sha256: LOCK_SHA256,
        baseline_commit: lock.baseline_commit,
        payload_count: files.size,
        files: ordered(files.keys()).map(file => ({ path: file, ...files.get(file) }))
    };
    const generatedManifest = bytes(JSON.stringify(manifest, null, 2) + '\n');
    files.set('manifest.json', description(generatedManifest));
    const sums = bytes(ordered(files.keys()).map(name =>
        files.get(name).sha256 + '  ' + name).join('\n') + '\n');
    files.set('SHA256SUMS.txt', description(sums));
    return { files, manifest: generatedManifest, sums };
}

function verifyCandidate(candidate, lock) {
    const root = canonicalRoot(candidate);
    if (!path.basename(root).startsWith('hkl-tng-candidate-')) fail('Geen kandidaatmap.');
    const expected = expectedFiles(lock).files;
    const directories = new Set();
    for (const name of expected.keys()) {
        const segments = parts(name);
        while (segments.length > 1) {
            segments.pop();
            directories.add(segments.join('/'));
        }
    }
    const seen = new Set();
    function visit(relative = '') {
        const parent = relative ? inspect(root, relative, true).absolute : root;
        for (const entry of fs.readdirSync(parent)) {
            const name = relative ? relative + '/' + entry : entry;
            if (directories.has(name)) visit(name);
            else if (expected.has(name)) {
                assertRecord(readBounded(root, name), expected.get(name), name);
                seen.add(name);
            } else fail('Onverwacht onderdeel in kandidaat: ' + name);
        }
    }
    visit();
    if (seen.size !== expected.size) {
        fail('Kandidaat mist: ' + [...expected.keys()].filter(name => !seen.has(name)).join(', '));
    }
    return { files: seen.size, payload: seen.size - 2, version: lock.version };
}

function checkSources(projectRoot = ROOT) {
    const root = canonicalRoot(projectRoot);
    const lock = loadLock(root);
    const entries = checkedSources(root, lock);
    return { lock, entries };
}

function buildCandidate(projectRoot = ROOT, tempParent = os.tmpdir()) {
    // All sources verified before creating any output.
    const { lock, entries } = checkSources(projectRoot);
    const expected = expectedFiles(lock);
    for (const [file, data] of generated(lock)) entries.set(file, data);
    entries.set('manifest.json', expected.manifest);
    entries.set('SHA256SUMS.txt', expected.sums);
    const parent = canonicalRoot(tempParent);
    const project = canonicalRoot(projectRoot);
    const relative = path.relative(project, parent);
    if (!relative || (!path.isAbsolute(relative) && relative !== '..'
        && !relative.startsWith('..' + path.sep))) {
        fail('Tijdelijke uitvoermap mag niet in het project liggen.');
    }
    const root = fs.mkdtempSync(path.join(parent, 'hkl-tng-candidate-'));
    try {
        for (const [name, data] of entries) {
            const target = path.join(root, ...parts(name));
            fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
            fs.writeFileSync(target, data, { flag: 'wx', mode: 0o600 });
        }
        verifyCandidate(root, lock);
        return root;
    } catch (error) {
        // Only our freshly allocated directory is cleaned on failure.
        fs.rmSync(root, { recursive: true, force: true });
        throw error;
    }
}

function main(args) {
    const command = args[0] || 'check';
    if (command === 'check' && args.length <= 1) {
        const { lock, entries } = checkSources();
        console.log('BRONCONTROLE GESLAAGD — ' + entries.size + ' vastgelegde bronbestanden.');
        console.log('Geen externe Composer-pakketten; ' + classes(lock).length + ' lokale classes.');
        console.log('Licentie onbevestigd; openbare release geblokkeerd.');
    } else if (command === 'build' && (args.length === 1 || (args.length === 2 && args[1] === '--path-only'))) {
        const candidate = buildCandidate();
        if (args[1] === '--path-only') console.log(candidate);
        else {
            console.log('SCHONE INTERNE TESTKANDIDAAT — geen openbare release.');
            console.log(candidate);
        }
    } else if (command === 'verify' && args.length === 2) {
        const lock = loadLock(canonicalRoot(ROOT));
        const result = verifyCandidate(args[1], lock);
        console.log('VERIFICATIE GESLAAGD — ' + result.files + ' exacte bestanden (' + result.payload + ' payload).');
        console.log('Versie ' + result.version + '; openbare verspreiding geblokkeerd.');
    } else if (command === 'release' || command === 'publish') {
        fail('Openbare release geblokkeerd: licentie en distributietoestemming niet bevestigd.');
    } else {
        fail('Gebruik: check | build [--path-only] | verify <kandidaatmap>');
    }
}

module.exports = { checkSources, buildCandidate, verifyCandidate, loadLock, normalize, expectedFiles, classes };
if (require.main === module) {
    try { main(process.argv.slice(2)); }
    catch (error) { console.error('[FOUT] ' + error.message); process.exitCode = 1; }
}
