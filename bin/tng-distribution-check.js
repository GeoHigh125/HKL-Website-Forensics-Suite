'use strict';

/**
 * Commit 0003e-1: read-only TNG distribution planning gate.
 * Does not build, copy/export website data, change Git or publish a release.
 */
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const BASELINE = '9bb509b8ee0325cd67cd957052d7913d477836a4';
const SOURCE_CATALOG = Object.freeze({
    'app/Core/Detection/DetectionScore.php': 'reuse-candidate',
    'app/Core/Detection/FindingConsolidator.php': 'reuse-candidate',
    'app/Core/Detection/PhpAnalysisLimits.php': 'reuse-candidate',
    'app/Core/Detection/PhpBinaryMarker.php': 'reuse-candidate',
    'app/Core/Detection/PhpSourceTokenizer.php': 'reuse-candidate',
    'app/Core/Detection/PhpUploadEvidence.php': 'reuse-candidate',
    'app/Core/PathGuard.php': 'reuse-candidate',
    'app/Core/Performance/ScanPerformanceReport.php': 'reuse-candidate',
    'app/Modules/TNG/TNGContentProbe.php': 'reuse-candidate',
    'app/Modules/TNG/TNGDetector.php': 'reuse-candidate',
    'app/Modules/TNG/TNGScanStorage.php': 'reuse-candidate',
    'bin/scan-performance.php': 'reuse-candidate',
    'composer.json': 'reuse-candidate',
    'composer.lock': 'reuse-candidate',
    'public/assets/css/dashboard.css': 'reuse-candidate',
    'public/assets/js/dashboard-ui.js': 'reuse-candidate',
    'resources/views/dashboard_findings.php': 'reuse-candidate',
    'app/Core/Detection/PhpAnalysisContext.php': 'review-required',
    'app/Core/Detection/PhpAnalysisWorker.php': 'review-required',
    'app/Core/Detection/PhpFileAnalyzer.php': 'review-required',
    'app/Core/Detection/PhpPatternAnalyzer.php': 'review-required',
    'app/Core/Detection/SafeContext.php': 'review-required',
    'app/Http/Controllers/TNGDashboardController.php': 'review-required',
    'app/Modules/TNG/BatchTNGRiskScanner.php': 'review-required',
    'app/Modules/TNG/TNGDirectoryClassifier.php': 'review-required',
    'app/Modules/TNG/TNGRiskScanner.php': 'review-required',
    'app/Modules/TNG/TNGScanInventory.php': 'review-required',
    'app/Modules/TNG/TNGSpecificRiskDetector.php': 'review-required',
    'bin/tng-risk-scan.php': 'review-required',
    'public/assets/js/tng-dashboard.js': 'review-required',
    'public/tng-api.php': 'review-required',
    'public/tng.php': 'review-required',
    'resources/views/dashboard_header.php': 'review-required',
});
const GENERATED = Object.freeze([
    'README.md', 'LICENSE', 'config/app.php', 'public/index.php',
    'start-tng.cmd', 'storage/scans/.gitkeep', 'vendor/autoload.php'
]);
const BLOCKERS = Object.freeze([
    'standard-policy', 'standalone-ui', 'license', 'clean-build', 'release-validation'
]);
const POLICY = Object.freeze({
    platform: 'TNG', map_profile: 'standard', include_hkl_iocs: false,
    local_only: true, read_only_target: true, include_website_files: false,
    include_scan_results: false, include_existing_vendor: false, include_git_history: false
});

function requireExactKeys(value, expected, label) {
    if (!value || typeof value !== 'object' || Array.isArray(value)
        || Object.keys(value).length !== expected.length
        || !expected.every(key => Object.hasOwn(value, key))) {
        throw new Error('Ongeldige velden: ' + label);
    }
}

function nonEmptyText(value, label) {
    if (typeof value !== 'string' || value.trim() === '' || value.length > 500) {
        throw new Error('Ongeldige tekst: ' + label);
    }
}

function validateProfile(profile) {
    requireExactKeys(profile, [
        'schema', 'id', 'baseline_commit', 'stage', 'export_enabled',
        'policy', 'sources', 'generated', 'blockers'
    ], 'profiel');
    if (profile.schema !== 'hkl-tng-distribution-v1' || profile.id !== 'tng-standard'
        || profile.baseline_commit !== BASELINE || profile.stage !== 'planning'
        || profile.export_enabled !== false) {
        throw new Error('Alleen het planningprofiel 0003e-1 is toegestaan; export blijft geblokkeerd.');
    }
    requireExactKeys(profile.policy, Object.keys(POLICY), 'policy');
    for (const key of Object.keys(POLICY)) {
        if (profile.policy[key] !== POLICY[key]) throw new Error('Ongeldige standaardpolicy: ' + key);
    }

    // Exact paths only: no wildcard, prefix, absolute path, alias or traversal.
    if (!Array.isArray(profile.sources) || profile.sources.length !== Object.keys(SOURCE_CATALOG).length) {
        throw new Error('Broninventaris heeft geen exact aantal kandidaten.');
    }
    const seen = new Set();
    for (const item of profile.sources) {
        if (!item || typeof item.path !== 'string' || !Object.hasOwn(SOURCE_CATALOG, item.path)
            || seen.has(item.path)) throw new Error('Onbekend of dubbel bronpad.');
        const action = SOURCE_CATALOG[item.path];
        requireExactKeys(item, action === 'review-required'
            ? ['path', 'action', 'reason'] : ['path', 'action'], 'bronkandidaat');
        if (item.action !== action) throw new Error('Reviewstatus ontbreekt of wijkt af: ' + item.path);
        if (action === 'review-required') nonEmptyText(item.reason, item.path);
        seen.add(item.path);
    }

    if (!Array.isArray(profile.generated) || profile.generated.length !== GENERATED.length) {
        throw new Error('Onjuiste lijst van geplande nieuwe bestanden.');
    }
    const generated = new Set();
    for (const item of profile.generated) {
        requireExactKeys(item, ['path', 'purpose'], 'gepland bestand');
        if (!GENERATED.includes(item.path) || generated.has(item.path)) {
            throw new Error('Onbekend of dubbel gepland bestand.');
        }
        nonEmptyText(item.purpose, item.path);
        generated.add(item.path);
    }

    if (!Array.isArray(profile.blockers) || profile.blockers.length !== BLOCKERS.length) {
        throw new Error('Openstaande releasevoorwaarden ontbreken.');
    }
    const blockers = new Set();
    for (const item of profile.blockers) {
        requireExactKeys(item, ['id', 'description'], 'releasevoorwaarde');
        if (!BLOCKERS.includes(item.id) || blockers.has(item.id)) {
            throw new Error('Onbekende of dubbele releasevoorwaarde.');
        }
        nonEmptyText(item.description, item.id);
        blockers.add(item.id);
    }
    return profile;
}

function git(root, args) {
    const result = spawnSync('git', ['--no-optional-locks', ...args], {
        cwd: root, encoding: 'utf8', windowsHide: true, shell: false,
        timeout: 30000, maxBuffer: 8 * 1024 * 1024,
        env: {...process.env, GIT_OPTIONAL_LOCKS: '0'}
    });
    if (result.error || result.signal || result.status !== 0) {
        throw new Error('Git-controle mislukt: ' + (result.error?.code || result.signal || result.status));
    }
    return result.stdout;
}

function samePath(a, b) {
    return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

// Source files must be ordinary files under their actual project paths.
function checkRegularPath(root, relative) {
    if (!Object.hasOwn(SOURCE_CATALOG, relative)) return false;
    try {
        const realRoot = fs.realpathSync(root);
        let current = realRoot;
        for (const part of relative.split('/')) {
            current = path.join(current, part);
            if (fs.lstatSync(current).isSymbolicLink()) return false;
            if (!samePath(fs.realpathSync(current), current)) return false;
        }
        return fs.statSync(current).isFile();
    } catch { return false; }
}

function parseTree(output, allowed) {
    const paths = new Map();
    for (const item of output.split('\0').filter(Boolean)) {
        const m = /^(100644|100755|120000|160000|040000) (blob|commit|tree) ([0-9a-f]{40,64})\t([^\r\n]+)$/.exec(item);
        if (!m || !allowed.has(m[4]) || paths.has(m[4])) {
            throw new Error('Onverwacht Git-boomrecord.');
        }
        paths.set(m[4], {
            regular: m[2] === 'blob' && (m[1] === '100644' || m[1] === '100755'),
            mode: m[1], hash: m[3]
        });
    }
    return paths;
}

function inspectSources(root, profile, options = {}) {
    validateProfile(profile);
    const paths = profile.sources.map(item => item.path);
    const allowed = new Set(paths);
    const runGit = options.runGit ?? (args => git(root, args));
    const regular = options.regular ?? (relative => checkRegularPath(root, relative));
    const head = runGit(['rev-parse', 'HEAD']).trim();
    if (!/^[0-9a-f]{40,64}$/.test(head)) throw new Error('Onverwacht Git-commit-ID.');
    const baseline = parseTree(runGit(['ls-tree', '-r', '-z', BASELINE, '--', ...paths]), allowed);
    const tracked = parseTree(runGit(['ls-tree', '-r', '-z', 'HEAD', '--', ...paths]), allowed);
    const modified = new Set(runGit(['diff', '--no-ext-diff', '--no-textconv', '--name-only', '-z', 'HEAD', '--', ...paths]).split('\0').filter(Boolean));
    const rows = paths.map(relative => {
        let issue = null;
        if (!baseline.get(relative)?.regular) issue = 'ontbreekt als regulier bestand in referentiecommit';
        else if (!tracked.get(relative)?.regular) issue = 'ontbreekt als regulier bestand in HEAD';
        else if (tracked.get(relative).hash !== baseline.get(relative).hash
            || tracked.get(relative).mode !== baseline.get(relative).mode) issue = 'wijkt af van referentiecommit: kandidaat opnieuw beoordelen';
        else if (!regular(relative)) issue = 'lokaal bestand ontbreekt of is een link/alias';
        else if (modified.has(relative)) issue = 'lokale wijziging: kandidaat opnieuw beoordelen';
        return {path: relative, action: SOURCE_CATALOG[relative], ok: issue === null, issue};
    });
    return {head, rows, valid: rows.every(row => row.ok)};
}

function main() {
    if (process.argv.length !== 2) {
        console.error('Gebruik: node bin/tng-distribution-check.js (zonder argumenten).');
        return 2;
    }
    console.log('=== TNG Scanner Distribution – Bestand 1 ===');
    try {
        const filename = path.join(ROOT, 'distribution', 'tng', 'profile.json');
        if (fs.statSync(filename).size > 65536) throw new Error('Profiel is te groot.');
        const profile = validateProfile(JSON.parse(fs.readFileSync(filename, 'utf8')));
        const result = inspectSources(ROOT, profile);
        console.log('Referentiecommit:', profile.baseline_commit.slice(0, 7));
        console.log('Huidige HEAD:', result.head.slice(0, 7));
        console.log('\n=== Broninventaris (geen export) ===');
        for (const row of result.rows) {
            console.log((row.ok ? '[OK]' : '[FOUT]') + ' ' + row.path + ' — ' + (row.issue ?? row.action));
        }
        console.log('\n=== Planning ===');
        console.log('Bronkandidaten:', result.rows.length);
        console.log('Hergebruikkandidaten:', result.rows.filter(row => row.action === 'reuse-candidate').length);
        console.log('Review vereist:', result.rows.filter(row => row.action === 'review-required').length);
        console.log('Geplande nieuwe bestanden:', profile.generated.length);
        console.log('Openstaande releasevoorwaarden:', profile.blockers.length);
        for (const blocker of profile.blockers) console.log(' - ' + blocker.description);
        console.log('Export toegestaan: NEE');
        console.log('Geen bestanden geëxporteerd, geen websites gescand.');
        if (!result.valid) {
            console.error('BRONINVENTARIS NIET GEREED.');
            return 1;
        }
        console.log('DISTRIBUTIEFUNDAMENT GEREED — PUBLICATIE NOG GEBLOKKEERD.');
        return 0;
    } catch (error) {
        console.error('[FOUT] ' + error.message);
        return 2;
    }
}

if (require.main === module) process.exitCode = main();

module.exports = {validateProfile, inspectSources, parseTree, checkRegularPath, SOURCE_CATALOG, POLICY, BASELINE};
