'use strict';

/**
 * Commit 0003e development validation gate. Run from a trusted local project checkout:
 * node bin/validate-release.js
 *
 * Only known repository test files and PHP sources are used.
 * No website path, existing scan report, external network or Git mutation.
 * The HTTP group starts only its own loopback server and synthetic fixtures.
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
    'tests/ScanPerformanceRegression.php',
    'tests/TNGDistributionPolicyRegression.php',
    'tests/TNGStandaloneHttpRegression.php',
    'tests/TNGBinaryPrecisionRegression.php',
    'tests/TNGBinaryMarkerContextRegression.php'
]);
const JS_SUITES = Object.freeze([
    'tests/UnifiedDashboardRegression.js',
    'tests/TNGDashboardBrowserRegression.js',
    'tests/ScanPerformanceBrowserRegression.js',
    'tests/TNGDistributionProfileRegression.js',
    'tests/TNGDistributionIsolationRegression.js',
    'tests/TNGStandaloneBrowserRegression.js',
    'tests/TNGReleaseBuilderRegression.js',
    'tests/TNGDistributionHygieneRegression.js',
    'tests/TNGBinaryVerificationRegression.js',
    'tests/TNGBinaryReviewRegression.js',
    'tests/TNGBinaryDashboardIntegrationRegression.js',
    'tests/TNGFinalValidationRegression.js'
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
    'app/Core/PathGuard.php',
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
    'app/Core/Distribution/TNGDistributionPolicy.php',
    'app/Internal/HklInternalProfile.php',
    'bin/tng-standalone-preview.php',
    'distribution/tng/variants/TNGDistributionPolicy.php.dist',
    'distribution/tng/standalone/bin/standalone-bootstrap.php',
    'distribution/tng/standalone/bin/standalone-check.php',
    'distribution/tng/standalone/bin/standalone-router.php',
    'distribution/tng/standalone/public/index.php',
    'distribution/tng/standalone/public/tng-api.php',
    'tests/fixtures/BinaryContainerFixtures.php',
    ...PHP_SUITES
]);
const JS_CHECK = Object.freeze([
    'public/assets/js/dashboard-ui.js',
    'public/assets/js/risk-engine.js',
    'public/assets/js/scan-dashboard.js',
    'public/assets/js/scan-engine.js',
    'public/assets/js/tng-dashboard.js',
    'public/assets/js/binary-review-panel.js',
    'distribution/tng/standalone/public/assets/js/standalone-dashboard.js',
    'distribution/tng/standalone/public/assets/js/standalone-language.js',
    'distribution/tng/standalone/public/assets/js/standalone-ui.js',
    'bin/tng-distribution-check.js',
    'bin/tng-release-builder.js',
    'bin/tng-binary-review.js',
    'bin/tng-binary-verify.js',
    'bin/tng-review-policy.js',
    'bin/check-0003e-git.js',
    ...JS_SUITES,
    'bin/validate-release.js'
]);

const JS_VARIANT = 'distribution/tng/variants/tng-review-policy.js.dist';
const POLICY_SUITE = 'tests/TNGDistributionPolicyRegression.php';
function run(command, args, timeout = 300000, input = undefined) {
    // No shell interpolation; each invocation has a fixed argument array.
    const executable = command === 'php'
        ? (process.env.HKL_PHP_BINARY || command)
        : command;
    const result = spawnSync(executable, args, {
        cwd: ROOT, encoding: 'utf8', windowsHide: true,
        shell: false, timeout, input, maxBuffer: 8 * 1024 * 1024,
        env: {...process.env, HKL_VALIDATION_NODE: process.execPath}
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

function counts(p,n,s,f) {
    const passed=Number(p), total=Number(n), skipped=Number(s||0);
    const failed=f===undefined?total-passed-skipped:Number(f);
    if (![passed,total,skipped,failed].every(value=>Number.isSafeInteger(value)&&value>=0)
        || total<=0 || passed+skipped+failed!==total) return null;
    return {passed,total,skipped,failed};
}
function phpSummary(output) {
    // All non-policy groups must have one complete, unambiguous summary.
    const matches=[...output.matchAll(/^\s*(\d+)\/(\d+)(?: tests)? geslaagd(?:;\s*(\d+) overgeslagen)?(?:;\s*(\d+) mislukt)?\.\s*$/gm)];
    return matches.length===1?counts(...matches[0].slice(1)):null;
}
function policySummary(output) {
    const lines=[...output.matchAll(/^(Standaardfixture|Ontwikkelprofiel \+ fixturetest): (\d+)\/(\d+) geslaagd; (\d+) overgeslagen; (\d+) mislukt\.\s*$/gm)];
    if(lines.length!==2||lines[0][1]!=='Standaardfixture'||lines[1][1]!=='Ontwikkelprofiel + fixturetest')return null;
    const nested=counts(...lines[0].slice(2)), outer=counts(...lines[1].slice(2));
    // The outer suite's fifth case contains the child fixture; do not
    // double count child assertions. Require both independently valid.
    if(!nested||!outer||nested.total!==13||outer.total!==5
        || nested.failed||nested.skipped||outer.failed||outer.skipped)return null;
    return {outer,nested};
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
    return {passed: pass, total: tests, skipped, failed: fail + cancelled + todo};
}

function main() {
    if (process.argv.length > 2) {
        console.error('Gebruik: node bin/validate-release.js (zonder argumenten).');
        return 2;
    }
    console.log('=== HKL Website Forensics Suite — Commit 0003e eindvalidatie ===');
    console.log('Alleen syntaxis, lokale regressiefixtures en eigen loopback-testserver; geen websitescan of Git-wijziging.');
    console.log('Openbare release blijft geblokkeerd.');
    console.log('Node.js:', process.version);

    if (Number(process.versions.node.split('.')[0])<20) {
        console.error('[FOUT] Node.js 20 of hoger is vereist.'); return 2;
    }
    const files = [...new Set([...PHP_LINT, ...JS_CHECK, JS_VARIANT, 'vendor/autoload.php',
        'distribution/tng/profile.json','distribution/tng/release-sources.json','docs/COMMIT_0003e_FILES.txt'])];
    const missing = files.filter(file => {
        try { const info=fs.lstatSync(path.join(ROOT,file)); return !info.isFile() || info.isSymbolicLink(); }
        catch { return true; }
    });
    if (missing.length) {
        console.error('\n[FOUT] Vereiste projectbestanden ontbreken:');
        missing.forEach(file => console.error(' - ' + file));
        console.error('Installeer eerst de ontbrekende updates en zo nodig composer install.');
        return 2;
    }

    console.log('\n=== Vastgelegde distributiebronnen ===');
    if (!run(process.execPath,['bin/tng-release-builder.js','check'],60000).ok) {
        console.error('[FOUT] Bronlock of distributiepolicy wijkt af; niet automatisch aanpassen.');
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
    if (!run(process.execPath,['--check'],30000,fs.readFileSync(path.join(ROOT,JS_VARIANT))).ok) {
        syntaxFailed++; console.error('[FOUT] JavaScript-syntaxis:',JS_VARIANT);
    }
    const syntaxTotal = PHP_LINT.length + JS_CHECK.length + 1;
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
        const result=run('php',['-d','memory_limit=128M','-d','auto_prepend_file=','-d','auto_append_file=',file]);
        const policy=file===POLICY_SUITE?policySummary(result.output):null;
        const summary=file===POLICY_SUITE?policy?.outer??null:phpSummary(result.output);
        const valid=result.ok&&summary!==null&&summary.failed===0&&summary.passed>0;
        rows.push({name:file,valid,summary,nested:policy?.nested});
        if(!valid)invalidSuites++;
    }

    console.log('\n=== JavaScript-regressies (per testbestand) ===');
    for(const file of JS_SUITES){
        console.log('\n--- '+file+' ---');
        const result=run(process.execPath,['--test','--test-reporter=tap',file]);
        const summary=nodeSummary(result.output);
        const valid=result.ok&&summary!==null&&summary.failed===0&&summary.passed>0;
        rows.push({name:file,valid,summary});
        if(!valid)invalidSuites++;
    }

    console.log('\n=== EINDRESULTAAT ===');
    const totals = {passed: 0, total: 0, skipped: 0, failed: 0};
    for (const row of rows) {
        if (row.summary) {
            const s = row.summary;
            for (const key of Object.keys(totals)) totals[key] += s[key];
            console.log((row.valid ? '[OK]' : '[FOUT]') + ' ' + row.name
                + ': ' + s.passed + '/' + s.total + ' geslaagd; ' + s.skipped
                + ' overgeslagen; ' + s.failed + ' mislukt.');
            if(row.nested)console.log('  Standaardfixture: '+row.nested.passed+'/'+row.nested.total+' inbegrepen, niet dubbel geteld.');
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
    console.log('Nog vereist: beoordeel SKIP-redenen, praktijkbewijs en Git-controle.');
    console.log('Intern ontwikkelmoment; openbare distributie blijft geblokkeerd. Dit is geen malwarevrijverklaring.');
    return 0;
}

if (require.main === module) process.exitCode = main();

module.exports = {phpSummary, policySummary, nodeSummary, PHP_SUITES, JS_SUITES, PHP_LINT, JS_CHECK, JS_VARIANT};
