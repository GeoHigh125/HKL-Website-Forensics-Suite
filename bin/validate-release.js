'use strict';

/**
 * Commit 0003d release gate. Run from a trusted local project checkout:
 * node bin/validate-release.js
 *
 * Only known repository test files and PHP sources are used.
 * No website path, scan report, network request, or Git mutation.
 */
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const PHP_SUITES = Object.freeze([
    'tests/DetectionTokenizerRegression.php',
    'tests/DetectionMemoryRegression.php',
    'tests/DetectionLocationRegression.php',
    'tests/DetectionFindingRegression.php',
    'tests/DetectionCallRegression.php',
    'tests/TNGDetectionRegression.php',
    'tests/TNGDirectoryClassificationRegression.php',
    'tests/TNGSpecificRiskRegression.php',
    'tests/TNGPrecisionIntegrationRegression.php',
    'tests/TNGPrecisionCalibrationRegression.php',
    'tests/TNGBatchRiskRegression.php',
    'tests/TNGDashboardRegression.php',
    'tests/ScanPerformanceRegression.php'
]);
const JS_SUITES = Object.freeze([
    'tests/UnifiedDashboardRegression.js',
    'tests/TNGDashboardBrowserRegression.js',
    'tests/ScanPerformanceBrowserRegression.js'
]);
const PHP_LINT = Object.freeze([
    'app/Core/Detection/DetectionScore.php',
    'app/Core/Detection/FindingConsolidator.php',
    'app/Core/Detection/PhpAnalysisLimits.php',
    'app/Core/Detection/PhpAnalysisContext.php',
    'app/Core/Detection/PhpAnalysisWorker.php',
    'app/Core/Detection/PhpBinaryMarker.php',
    'app/Core/Detection/PhpFileAnalyzer.php',
    'app/Core/Detection/PhpPatternAnalyzer.php',
    'app/Core/Detection/PhpSourceTokenizer.php',
    'app/Core/Detection/PhpUploadEvidence.php',
    'app/Core/Detection/SafeContext.php',
    'app/Core/Inventory/BatchFileInventory.php',
    'app/Core/Metadata/MetadataEngine.php',
    'app/Core/Performance/ScanPerformanceReport.php',
    'app/Http/Controllers/TNGDashboardController.php',
    'app/Modules/MediaWiki/BatchMediaWikiRiskScanner.php',
    'app/Modules/MediaWiki/MediaWikiRiskScanner.php',
    'app/Modules/TNG/BatchTNGRiskScanner.php',
    'app/Modules/TNG/TNGContentProbe.php',
    'app/Modules/TNG/TNGDetector.php',
    'app/Modules/TNG/TNGDirectoryClassifier.php',
    'app/Modules/TNG/TNGRiskScanner.php',
    'app/Modules/TNG/TNGScanInventory.php',
    'app/Modules/TNG/TNGScanStorage.php',
    'app/Modules/TNG/TNGSpecificRiskDetector.php',
    'bin/scan-performance.php',
    'bin/tng-risk-scan.php',
    'public/index.php',
    'public/tng-api.php',
    'public/tng.php',
    'resources/views/dashboard_findings.php',
    'resources/views/dashboard_header.php',
    ...PHP_SUITES
]);
const JS_CHECK = Object.freeze([
    'public/assets/js/dashboard-ui.js',
    'public/assets/js/risk-engine.js',
    'public/assets/js/scan-dashboard.js',
    'public/assets/js/scan-engine.js',
    'public/assets/js/tng-dashboard.js',
    ...JS_SUITES,
    'bin/validate-release.js'
]);

function run(command, args, timeout = 300000) {
    // No shell interpolation; each invocation has a fixed argument array.
    const executable = command === 'php'
        ? (process.env.HKL_PHP_BINARY || command)
        : command;
    const result = spawnSync(executable, args, {
        cwd: ROOT, encoding: 'utf8', windowsHide: true,
        shell: false, timeout, maxBuffer: 8 * 1024 * 1024
    });
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    if (result.error) console.error('[FOUT]', result.error.message);
    if (result.signal) console.error('[FOUT] Proces gestopt:', result.signal);
    return {
        ok: !result.error && result.status === 0 && !result.signal,
        output: result.stdout || '',
        status: result.status
    };
}

function phpSummary(output) {
    const matches = [...output.matchAll(/^\s*(\d+)\/(\d+) tests geslaagd(?:;\s*(\d+) overgeslagen)?(?:;\s*(\d+) mislukt)?\.\s*$/gm)];
    if (matches.length !== 1) return null;
    const [, p, n, s, f] = matches[0];
    const passed = Number(p), total = Number(n), skipped = Number(s || 0);
    const failed = f === undefined ? total - passed - skipped : Number(f);
    if (![passed, total, skipped, failed].every(value => Number.isSafeInteger(value) && value >= 0)
        || total <= 0 || passed + skipped + failed !== total) return null;
    return {passed, total, skipped, failed};
}

function nodeSummary(output) {
    const values = {};
    for (const key of ['tests', 'pass', 'fail', 'cancelled', 'skipped', 'todo']) {
        const matches = [...output.matchAll(new RegExp('^# ' + key + ' (\\d+)\\s*$', 'gm'))];
        if (matches.length !== 1) return null;
        values[key] = Number(matches[0][1]);
    }
    const {tests, pass, fail, cancelled, skipped, todo} = values;
    if (!Object.values(values).every(value => Number.isSafeInteger(value) && value >= 0)
        || tests <= 0 || pass + fail + cancelled + skipped + todo !== tests) return null;
    return {passed: pass, total: tests, skipped: skipped + todo, failed: fail + cancelled};
}

function main() {
    if (process.argv.length > 2) {
        console.error('Gebruik: node bin/validate-release.js (zonder argumenten).');
        return 2;
    }
    console.log('=== HKL Website Forensics Suite — Commit 0003d eindvalidatie ===');
    console.log('Alleen syntaxis en lokale regressiefixtures; geen websitescan of Git-wijziging.');
    console.log('Node.js:', process.version);

    const files = [...new Set([...PHP_LINT, ...JS_CHECK, 'vendor/autoload.php'])];
    const missing = files.filter(file => {
        try { return !fs.statSync(path.join(ROOT, file)).isFile(); }
        catch { return true; }
    });
    if (missing.length) {
        console.error('\n[FOUT] Vereiste projectbestanden ontbreken:');
        missing.forEach(file => console.error(' - ' + file));
        console.error('Installeer eerst de ontbrekende updates en zo nodig composer install.');
        return 2;
    }

    console.log('\n=== PHP-runtime ===');
    const php = run('php', ['-r', 'echo PHP_VERSION, PHP_EOL; exit(PHP_VERSION_ID >= 80100 ? 0 : 1);'], 20000);
    if (!php.ok) {
        console.error('[FOUT] PHP 8.1 of hoger is vereist. Gebruik PATH of HKL_PHP_BINARY met het pad naar php.exe.');
        return 2;
    }

    console.log('\n=== Syntaxis ===');
    let syntaxFailed = 0;
    for (const file of PHP_LINT) {
        if (!run('php', ['-l', file], 30000).ok) {
            syntaxFailed++;
            console.error('[FOUT] PHP-syntaxis:', file);
        }
    }
    for (const file of JS_CHECK) {
        if (!run(process.execPath, ['--check', file], 30000).ok) {
            syntaxFailed++;
            console.error('[FOUT] JavaScript-syntaxis:', file);
        }
    }
    const syntaxTotal = PHP_LINT.length + JS_CHECK.length;
    console.log('Syntaxis:', syntaxTotal - syntaxFailed + '/' + syntaxTotal, 'geslaagd.');
    if (syntaxFailed) {
        console.error('EINDVALIDATIE MISLUKT — herstel de syntaxis voordat regressies worden uitgevoerd.');
        return 1;
    }

    console.log('\n=== PHP-regressies (128 MiB, geen scanpad) ===');
    const rows = [];
    let invalidSuites = 0;
    for (const file of PHP_SUITES) {
        console.log('\n--- ' + file + ' ---');
        const result = run('php', ['-d', 'memory_limit=128M', file]);
        const summary = phpSummary(result.output);
        const valid = result.ok && summary !== null && summary.failed === 0 && summary.passed > 0;
        rows.push({name: file, valid, summary});
        if (!valid) invalidSuites++;
    }

    console.log('\n=== JavaScript-regressies (gesimuleerde DOM/API) ===');
    const node = run(process.execPath, ['--test', '--test-reporter=tap', ...JS_SUITES]);
    const js = nodeSummary(node.output);
    const jsValid = node.ok && js !== null && js.failed === 0 && js.passed > 0;
    rows.push({name: 'JavaScript (3 bestanden)', valid: jsValid, summary: js});
    if (!jsValid) invalidSuites++;

    console.log('\n=== EINDRESULTAAT ===');
    const totals = {passed: 0, total: 0, skipped: 0, failed: 0};
    for (const row of rows) {
        if (row.summary) {
            const s = row.summary;
            for (const key of Object.keys(totals)) totals[key] += s[key];
            console.log((row.valid ? '[OK]' : '[FOUT]') + ' ' + row.name
                + ': ' + s.passed + '/' + s.total + ' geslaagd; ' + s.skipped
                + ' overgeslagen; ' + s.failed + ' mislukt.');
        } else {
            console.log('[FOUT] ' + row.name + ': geen geldige testtellingen.');
        }
    }
    console.log('Syntaxis: ' + syntaxTotal + '/' + syntaxTotal + ' geslaagd.');
    console.log('Getelde regressietests: ' + totals.passed + '/' + totals.total
        + ' geslaagd; ' + totals.skipped + ' overgeslagen; ' + totals.failed + ' mislukt.');
    console.log('Testgroepen met fout of ontbrekend resultaat: ' + invalidSuites);
    if (invalidSuites) {
        console.error('EINDVALIDATIE MISLUKT — nog niet committen.');
        return 1;
    }
    if (totals.skipped) {
        console.log('EINDVALIDATIE GESLAAGD MET OVERSLAGEN TESTS — controleer de SKIP-redenen vóór de Git-cycle.');
    } else {
        console.log('EINDVALIDATIE GESLAAGD.');
    }
    console.log('Nog vereist: praktijk- en Git-controle. Dit is geen malwarevrijverklaring.');
    return 0;
}

if (require.main === module) process.exitCode = main();

module.exports = {phpSummary, nodeSummary, PHP_SUITES, JS_SUITES, PHP_LINT, JS_CHECK};
