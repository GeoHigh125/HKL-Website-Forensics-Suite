<?php

declare(strict_types=1);

/**
 * Developer-only, local integration fixture. It does not produce a release,
 * copy existing scans/vendor/Git data or write inside a website source.
 */
if (PHP_SAPI !== 'cli' || PHP_VERSION_ID < 80100
    || !in_array(count($argv), [1,2], true) || (isset($argv[1]) && $argv[1] !== '--path-only')) {
    fwrite(STDERR, "Usage: php bin/tng-standalone-preview.php [--path-only]\n");
    exit(2);
}

function fixturePath(string $root, string $relative): string
{
    // All paths passed by the caller are fixed source-list entries.
    $path = $root . '/' . $relative;
    $real = realpath($path);
    $normal = static fn(string $p): string => DIRECTORY_SEPARATOR === '\\'
        ? strtolower(str_replace('\\', '/', $p)) : $p;
    if ($real === false || !is_file($real) || is_link($path) || $normal($real) !== $normal($path)) {
        throw new RuntimeException('Missing or aliased preview source: ' . $relative);
    }
    return $real;
}
function fixtureWrite(string $destination, string $content): void
{
    $parent = dirname($destination);
    if (!is_dir($parent) && !mkdir($parent, 0700, true)) {
        throw new RuntimeException('Preview subdirectory could not be created.');
    }
    $h = fopen($destination, 'xb');
    if ($h === false) throw new RuntimeException('Preview file already exists or could not be created.');
    try {
        if (fwrite($h, $content) !== strlen($content)) throw new RuntimeException('Preview write incomplete.');
    } finally { fclose($h); }
}
function fixtureRemove(string $path): void
{
    if (is_dir($path) && !is_link($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            fixtureRemove($entry->getPathname());
        }
        rmdir($path);
    } elseif (is_file($path) || is_link($path)) {
        unlink($path);
    }
}

$project = realpath(dirname(__DIR__));
$root = null;
try {
    if ($project === false) throw new RuntimeException('Developer project root unavailable.');
    $temp = realpath(sys_get_temp_dir());
    if ($temp === false) throw new RuntimeException('Temporary directory unavailable.');
    // Unique new target, never overwrite a local folder or reuse existing storage.
    $candidate = $temp . DIRECTORY_SEPARATOR . 'hkl-tng-preview-' . bin2hex(random_bytes(8));
    if (!mkdir($candidate, 0700)) throw new RuntimeException('Preview directory could not be created.');
    $root = $candidate;
    $copy = [
        'app/Core/Detection/DetectionScore.php',
        'app/Core/Detection/FindingConsolidator.php',
        'app/Core/Detection/PhpAnalysisContext.php',
        'app/Core/Detection/PhpAnalysisLimits.php',
        'app/Core/Detection/PhpAnalysisWorker.php',
        'app/Core/Detection/PhpBinaryMarker.php',
        'app/Core/Detection/PhpFileAnalyzer.php',
        'app/Core/Detection/PhpPatternAnalyzer.php',
        'app/Core/Detection/PhpSourceTokenizer.php',
        'app/Core/Detection/PhpUploadEvidence.php',
        'app/Core/Detection/SafeContext.php',
        'app/Core/PathGuard.php',
        'app/Http/Controllers/TNGDashboardController.php',
        'app/Modules/TNG/BatchTNGRiskScanner.php',
        'app/Modules/TNG/TNGContentProbe.php',
        'app/Modules/TNG/TNGDetector.php',
        'app/Modules/TNG/TNGDirectoryClassifier.php',
        'app/Modules/TNG/TNGRiskScanner.php',
        'app/Modules/TNG/TNGScanInventory.php',
        'app/Modules/TNG/TNGScanStorage.php',
        'app/Modules/TNG/TNGSpecificRiskDetector.php',
        'public/assets/css/dashboard.css',
        'bin/tng-risk-scan.php',
        'bin/tng-binary-review.js',
        'bin/tng-binary-verify.js',
        'public/assets/js/binary-review-panel.js',

    ];
    $map = array_combine($copy, $copy);
    $map['app/Core/Distribution/TNGDistributionPolicy.php'] = 'distribution/tng/variants/TNGDistributionPolicy.php.dist';
    $map['bin/tng-review-policy.js'] = 'distribution/tng/variants/tng-review-policy.js.dist';
    foreach ([
        'public/index.php','public/tng-api.php','public/assets/css/standalone.css',
        'public/assets/js/standalone-language.js','public/assets/js/standalone-ui.js',
        'public/assets/js/standalone-dashboard.js','start-tng.cmd','bin/start-tng.ps1','QUICKSTART.txt',
        'bin/standalone-bootstrap.php','bin/standalone-router.php','bin/standalone-check.php'
    ] as $path) {
        $map[$path] = 'distribution/tng/standalone/' . $path;
    }
    foreach ($map as $destination => $source) {
        $bytes = file_get_contents(fixturePath($project, $source));
        if ($bytes === false) throw new RuntimeException('Could not read preview source.');
        fixtureWrite($root . '/' . $destination, $bytes);
    }
    fixtureWrite($root . '/vendor/autoload.php', <<<'AUTOLOAD'
<?php
spl_autoload_register(static function (string $class): void {
    $prefix = 'HKL\\Forensics\\';
    if (!str_starts_with($class,$prefix)) return;
    $path = dirname(__DIR__).'/app/'.str_replace('\\','/',substr($class,strlen($prefix))).'.php';
    if (is_file($path)) require $path;
});
AUTOLOAD
    );
    if (!mkdir($root . '/storage', 0700)) throw new RuntimeException('Preview storage unavailable.');
    fixtureWrite($root . '/PREVIEW.txt', "Private developer preview. Not a public release. No website data or former scan reports included.\n");
    if (isset($argv[1])) {
        echo $root, PHP_EOL;
    } else {
        echo "Standalone developer preview (no release):", PHP_EOL, $root, PHP_EOL;
        echo "Windows: launch start-tng.cmd in this preview directory.", PHP_EOL;
        echo "Keep preview storage if you want to resume a scan; delete the preview directory when no longer needed.", PHP_EOL;
    }
} catch (Throwable $e) {
    if ($root !== null) fixtureRemove($root);
    fwrite(STDERR, 'Preview creation failed: ' . $e->getMessage() . PHP_EOL);
    exit(2);
}
