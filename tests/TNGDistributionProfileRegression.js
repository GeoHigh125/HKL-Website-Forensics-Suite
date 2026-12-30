'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const {
    validateProfile, inspectSources, parseTree, checkRegularPath,
    SOURCE_CATALOG, BASELINE
} = require('../bin/tng-distribution-check.js');

const profile = JSON.parse(fs.readFileSync(
    path.join(__dirname, '../distribution/tng/profile.json'), 'utf8'
));
const paths = Object.keys(SOURCE_CATALOG);
const first = paths[0];
const hash = 'a'.repeat(40);
const commitHash = 'b'.repeat(40);
const records = (files = paths, mode = '100644', id = hash) =>
    files.map(file => mode + ' blob ' + id + '\t' + file + '\0').join('');

function change(mutator) {
    const candidate = structuredClone(profile);
    mutator(candidate);
    return candidate;
}

function mockedInspection(opts = {}) {
    return inspectSources('.', profile, {
        regular: opts.regular ?? (() => true),
        runGit(args) {
            if (args[0] === 'rev-parse') return commitHash + '\n';
            if (args[0] === 'ls-tree') {
                assert.equal(args[1], '-r');
                assert.equal(args[2], '-z');
                assert.deepEqual(args.slice(5), paths);
                return args[3] === BASELINE
                    ? opts.baseline ?? records()
                    : opts.tracked ?? records();
            }
            if (args[0] === 'diff') return opts.dirty ?? '';
            throw new Error('Onverwacht Git-commando');
        }
    });
}

test('Exact planningprofiel is geldig en export is uitgeschakeld', () => {
    assert.equal(validateProfile(profile), profile);
    assert.equal(profile.export_enabled, false);
    assert.equal(paths.length, 33);
    assert.equal(profile.sources.filter(s => s.action === 'review-required').length, 16);
});

test('Geen activering van export of vervangende baseline', () => {
    for (const [key, value] of [['export_enabled', true], ['stage', 'release'], ['baseline_commit', hash]]) {
        assert.throws(() => validateProfile(change(p => p[key] = value)));
    }
});

test('Standaardpolicy staat geen HKL-profiel of incidentoptie toe', () => {
    assert.throws(() => validateProfile(change(p => p.policy.map_profile = 'HKL')));
    assert.throws(() => validateProfile(change(p => p.policy.include_hkl_iocs = true)));
    assert.throws(() => validateProfile(change(p => p.policy.platform = 'MediaWiki')));
});

test('Geen externe service, schrijvende scan of inclusie van privédata', () => {
    for (const key of ['local_only', 'read_only_target', 'include_website_files',
        'include_scan_results', 'include_existing_vendor', 'include_git_history']) {
        assert.throws(() => validateProfile(change(p => p.policy[key] = !p.policy[key])));
    }
    assert.throws(() => validateProfile(change(p => p.policy.extra = true)));
});

test('Geen wildcards, absolute paden, traversal of scanresultaten', () => {
    for (const invalid of ['app/**', '/etc/passwd', 'C:/website/config.php',
        '../config.php', 'storage/scans/scan/findings.jsonl', 'app\\Core\\PathGuard.php']) {
        assert.throws(() => validateProfile(change(p => p.sources[0].path = invalid)));
    }
});

test('Bronlijst kan niet worden verkort, gedupliceerd of uitgebreid', () => {
    assert.throws(() => validateProfile(change(p => p.sources.pop())));
    assert.throws(() => validateProfile(change(p => p.sources[1] = p.sources[0])));
    assert.throws(() => validateProfile(change(p => p.sources.push(p.sources[0]))));
});

test('Reviewstatus en reden zijn verplicht', () => {
    assert.throws(() => validateProfile(change(p => {
        const s = p.sources.find(s => s.action === 'review-required');
        s.action = 'reuse-candidate'; delete s.reason;
    })));
    assert.throws(() => validateProfile(change(p => {
        p.sources.find(s => s.action === 'review-required').reason = '';
    })));
});

test('Geplande output is exact begrensd en releasevoorwaarden zijn verplicht', () => {
    assert.throws(() => validateProfile(change(p => p.generated[0].path = 'config.php')));
    assert.throws(() => validateProfile(change(p => p.generated[1] = p.generated[0])));
    assert.throws(() => validateProfile(change(p => p.blockers.pop())));
    assert.throws(() => validateProfile(change(p => p.blockers[0].id = 'approved')));
});

test('Alle reguliere, ongewijzigde bronkandidaten worden herkend', () => {
    const result = mockedInspection();
    assert.equal(result.valid, true);
    assert.equal(result.rows.length, paths.length);
    assert.ok(result.rows.every(row => row.ok));
});

test('Ontbrekend bestand in baseline of HEAD geeft geen gereedmelding', () => {
    for (const opts of [{baseline: records(paths.slice(1))}, {tracked: records(paths.slice(1))}]) {
        const result = mockedInspection(opts);
        assert.equal(result.valid, false);
        assert.equal(result.rows[0].ok, false);
    }
});

test('Symbolische Git-entry is geen regulier bronbestand', () => {
    const result = mockedInspection({tracked: records([first], '120000') + records(paths.slice(1))});
    assert.equal(result.valid, false);
    assert.match(result.rows[0].issue, /regulier/);
});

test('Een lokaal gewijzigd of ontbrekend bestand blokkeert de controle', () => {
    assert.equal(mockedInspection({dirty: first + '\0'}).valid, false);
    assert.equal(mockedInspection({regular: p => p !== first}).valid, false);
});

test('Een reeds gecommitteerde bronwijziging blijft reviewplichtig', () => {
    const result = mockedInspection({tracked: records([first], '100644', 'c'.repeat(40)) + records(paths.slice(1))});
    assert.equal(result.valid, false);
    assert.match(result.rows[0].issue, /referentiecommit/);
});

test('Onverwachte en dubbele Git-boomrecords worden geweigerd', () => {
    const allowed = new Set(paths);
    assert.throws(() => parseTree(records(['storage/private/data']), allowed));
    assert.throws(() => parseTree(records([first, first]), allowed));
    assert.throws(() => parseTree('onjuist record\0', allowed));
});

test('Werkelijke Git-plumbing en bestandscontrole in een tijdelijke fixture', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hkl-dist-profile-'));
    const git = (...args) => execFileSync('git', ['--no-optional-locks', ...args], {
        cwd: root, encoding: 'utf8', windowsHide: true,
        env: {...process.env, GIT_OPTIONAL_LOCKS: '0'}
    });
    try {
        git('init', '-q');
        for (const relative of paths) {
            const file = path.join(root, relative);
            fs.mkdirSync(path.dirname(file), {recursive: true});
            fs.writeFileSync(file, 'fixture\n');
        }
        git('add', '--', ...paths);
        git('-c', 'user.name=HKL testfixture', '-c', 'user.email=hkl-test@example.invalid',
            '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=' + path.join(root, 'no-hooks'),
            'commit', '-qm', 'Fixture');
        const fixtureCommit = git('rev-parse', 'HEAD').trim();
        const runGit = args => git(...args.map(arg => arg === BASELINE ? fixtureCommit : arg));
        assert.equal(inspectSources(root, profile, {runGit}).valid, true);
        assert.equal(checkRegularPath(root, first), true);
        assert.equal(checkRegularPath(root, '../arbitrary'), false);
        fs.appendFileSync(path.join(root, first), 'local change\n');
        assert.equal(inspectSources(root, profile, {runGit}).valid, false);
    } finally { fs.rmSync(root, {recursive: true, force: true}); }
});

test('Een symbolische bestandslink wordt niet als gewone bron geaccepteerd', t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hkl-dist-link-'));
    try {
        const target = path.join(root, 'target');
        fs.writeFileSync(target, 'fixture');
        const link = path.join(root, first);
        fs.mkdirSync(path.dirname(link), {recursive: true});
        try { fs.symlinkSync(target, link, 'file'); }
        catch (error) {
            if (['EPERM', 'EACCES', 'ENOSYS', 'ENOTSUP'].includes(error.code)) {
                t.skip('Symbolische links niet beschikbaar.');
                return;
            }
            throw error;
        }
        assert.equal(checkRegularPath(root, first), false);
    } finally { fs.rmSync(root, {recursive: true, force: true}); }
});
