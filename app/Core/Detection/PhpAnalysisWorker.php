<?php

declare(strict_types=1);

/**
 * Interne HKL-CLI-worker. Wordt uitsluitend door PhpFileAnalyzer gestart.
 * De argumenten wijzen naar te lezen tekst; nooit naar uit te voeren PHP.
 */

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Detection\PhpSourceTokenizer;

if (PHP_SAPI !== 'cli' || !isset($argv) || !in_array(count($argv), [3, 4], true)) {
    exit(2);
}

require dirname(__DIR__, 3) . '/vendor/autoload.php';

try {
    // De processtarter heeft het geheugen al tot 512 MiB begrensd.
    // Verifieer dit ook wanneer het script buiten de launcher wordt gestart.
    $memoryLimit = PhpAnalysisLimits::parseMemoryLimit((string) ini_get('memory_limit'));
    $maxMemory = PhpAnalysisLimits::WORKER_MEMORY_MB * 1024 * 1024;
    if ($memoryLimit === null || $memoryLimit === -1 || $memoryLimit > $maxMemory) {
        if (ini_set('memory_limit', PhpAnalysisLimits::WORKER_MEMORY_MB . 'M') === false) {
            throw new RuntimeException('Worker memory limit kon niet worden ingesteld.');
        }
    }

    $analysisContext = isset($argv[3])
        ? PhpAnalysisContext::fromWorkerArgument($argv[3])
        : null;
    PhpAnalysisContext::assertForRuntime($analysisContext);

    TNGDistributionPolicy::requireLocalSource($argv[1]);
    $source = PhpAnalysisLimits::readSource($argv[1], PhpAnalysisLimits::MAX_SOURCE_BYTES);
    $analyzer = new PhpPatternAnalyzer(null, new PhpSourceTokenizer(true));

    $result = [
        'status' => 'complete',
        'source_bytes' => strlen($source),
        'analysis' => $analyzer->analyse($argv[2], $source, $analysisContext),
    ];

    echo json_encode($result, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
    exit(0);
} catch (Throwable $exception) {
    // Geen broncode, configuratie-inhoud of stacktrace in het JSON-rapport.
    fwrite(STDERR, 'HKL: afzonderlijke bronanalyse is niet volledig afgerond.' . PHP_EOL);
    exit(1);
}
