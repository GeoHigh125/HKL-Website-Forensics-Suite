<?php

declare(strict_types=1);

/**
 * HKL – Commit 0003c.1 / bestand 8.
 * php -d memory_limit=128M tests/DetectionFindingRegression.php
 *
 * De tijdelijke bronbestanden zijn uitsluitend testtekst en worden
 * nooit geladen of uitgevoerd.
 */

use HKL\Forensics\Core\Detection\FindingConsolidator;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Modules\MediaWiki\BatchMediaWikiRiskScanner;
use HKL\Forensics\Modules\MediaWiki\MediaWikiRiskScanner;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function recordFor(string $path, string $relative, string $category = 'core'): array
{
    return [
        'status' => 'processed',
        'relative_path' => $relative,
        'absolute_path' => $path,
        'directory' => ['category' => $category],
        'file' => ['type' => 'php', 'extension' => 'php'],
    ];
}

function metadata(string $severity, string $category = 'suspicious-filename', string $path = 'example.php'): array
{
    return FindingConsolidator::scoreMetadata([
        'path' => $path,
        'severity' => $severity,
        'category' => $category,
        'reason' => 'Controle: ' . $category,
        'indicators' => ['gedeelde indicator', $category],
    ]);
}

function one(array $results): array
{
    check(count($results) === 1, 'Verwacht exact één bevinding; gekregen: ' . count($results));
    return $results[0];
}

function evidence(array $finding, string $category): array
{
    foreach ($finding['evidence'] ?? [] as $entry) {
        if (($entry['category'] ?? null) === $category) {
            return $entry;
        }
    }
    throw new RuntimeException('Onderliggende bevinding ontbreekt: ' . $category);
}

function checkStatistics(array $statistics, int $totalKeyValue, string $totalKey = 'total'): void
{
    check(($statistics[$totalKey] ?? null) === $totalKeyValue, 'Onjuist totaal.');
    check(
        $statistics['critical'] + $statistics['high'] + $statistics['medium'] + $statistics['low'] === $totalKeyValue,
        'Som van de ernstcategorieën wijkt af van het totaal.'
    );
}

function writeRecords(string $path, array $records): void
{
    $text = '';
    foreach ($records as $record) {
        $text .= json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    }
    check(file_put_contents($path, $text) === strlen($text), 'Inventaris schrijven mislukt.');
}

$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-findings-8-' . bin2hex(random_bytes(6));
if (!mkdir($directory, 0700)) {
    throw new RuntimeException('Tijdelijke testmap kon niet worden aangemaakt.');
}

$benign = $directory . DIRECTORY_SEPARATOR . 'benign.php';
$strong = $directory . DIRECTORY_SEPARATOR . 'strong.php';
$missing = $directory . DIRECTORY_SEPARATOR . 'missing.php';
$inventory = $directory . DIRECTORY_SEPARATOR . 'inventory.jsonl';
$batchDir = $directory . DIRECTORY_SEPARATOR . 'scans' . DIRECTORY_SEPARATOR . 'TEST8';
$scanner = new MediaWikiRiskScanner();
$analyzer = new PhpPatternAnalyzer();

$benignSource = '<?php echo "voorbeeld";';
$strongSource = '<?php eval($_POST["example"]);';

$incomplete = [
    'path' => 'example.php',
    'severity' => 'medium',
    'category' => 'analysis-incomplete',
    'reason' => 'Volledige analyse niet afgerond.',
    'indicators' => ['analysis_status=incomplete'],
    'analysis_status' => 'incomplete',
    'analysis_mode' => 'textual-fallback',
    'reason_code' => 'test-incomplete',
];

$failures = 0;
$cases = [];

try {
    check(file_put_contents($benign, $benignSource) === strlen($benignSource), 'Testbestand schrijven mislukt.');
    check(file_put_contents($strong, $strongSource) === strlen($strongSource), 'Testbestand schrijven mislukt.');

    $cases = [
        'Geen bevindingen blijft een lege lijst' => static function (): void {
            check(FindingConsolidator::consolidate([]) === [], 'Lege lijst gewijzigd.');
        },
        'Alle metadata-ernstniveaus gebruiken dezelfde scoreschaal' => static function (): void {
            foreach (['low' => 25, 'medium' => 60, 'high' => 100, 'critical' => 130] as $severity => $points) {
                $result = metadata($severity);
                check($result['severity'] === $severity, 'Ernstniveau gewijzigd: ' . $severity);
                check($result['score'] === $points, 'Onjuist aantal punten.');
                check(is_int($result['confidence']) && $result['confidence'] > 0 && $result['confidence'] <= 100, 'Zekerheidsindex ontbreekt of is ongeldig.');
                check($result['score_basis'] === 'metadata', 'Scorebron ontbreekt.');
            }
        },
        'Eén bevinding behoudt alle oorspronkelijke gegevens' => static function (): void {
            $raw = metadata('low');
            $merged = one(FindingConsolidator::consolidate([$raw]));
            foreach ($raw as $field => $value) {
                check($merged[$field] === $value, 'Oorspronkelijk veld gewijzigd: ' . $field);
            }
            check($merged['evidence'] === [$raw] && $merged['finding_count'] === 1, 'Evidence ontbreekt.');
        },
        'Exact dezelfde controle wordt niet dubbel geteld' => static function (): void {
            $raw = metadata('low');
            $merged = one(FindingConsolidator::consolidate([$raw, $raw]));
            check($merged['finding_count'] === 1 && count($merged['evidence']) === 1, 'Dubbele evidence blijft.');
            check($merged['score'] === 25, 'Dubbele score.');
        },
        'Onafhankelijke controles behouden hun evidence zonder optelling' => static function (): void {
            $a = metadata('high', 'executable-in-images');
            $b = metadata('medium', 'suspicious-filename');
            $merged = one(FindingConsolidator::consolidate([$a, $b]));
            check($merged['score'] === 100 && $merged['severity'] === 'high', 'Scores zijn opgeteld of gewijzigd.');
            check($merged['categories'] === ['executable-in-images', 'suspicious-filename'], 'Categorie verloren.');
            check($merged['evidence'] === [$a, $b], 'Onderliggende gegevens verloren.');
            check(substr_count($merged['reason'], 'Controle:') === 2, 'Reden verloren.');
            check(count(array_keys($merged['indicators'], 'gedeelde indicator', true)) === 1, 'Dubbele indicator.');
        },
        'Omgekeerde volgorde behoudt hoogste ernst en score' => static function (): void {
            $a = metadata('high');
            $b = metadata('medium', 'executable-in-risk-location');
            $merged = one(FindingConsolidator::consolidate([$b, $a]));
            check($merged['score'] === 100 && $merged['severity'] === 'high', 'Volgorde beïnvloedt de ernst.');
        },
        'Gelijke ernst kiest de hoogste aanwezige score' => static function (): void {
            $a = metadata('low', 'suspicious-filename');
            $b = $a;
            $b['category'] = 'php-patterns';
            $b['score'] = 35;
            $b['score_basis'] = 'php-patterns';
            $merged = one(FindingConsolidator::consolidate([$a, $b]));
            check($merged['score'] === 35 && $merged['category'] === 'php-patterns', 'Hoogste score niet gekozen.');
        },
        'Bij gelijke score krijgt de inhoudelijke bron voorrang' => static function (): void {
            $a = metadata('high');
            $b = $a;
            $b['category'] = 'php-patterns';
            $b['score_basis'] = 'php-patterns';
            $b['adjustments'] = [['type' => 'increase', 'points' => 100, 'label' => 'test']];
            $merged = one(FindingConsolidator::consolidate([$a, $b]));
            check($merged['category'] === 'php-patterns' && $merged['adjustments'] === $b['adjustments'], 'Inhoudelijke bron of scoreverantwoording verloren.');
        },
        'Afzonderlijke bestanden worden nooit samengevoegd' => static function (): void {
            try {
                FindingConsolidator::consolidate([metadata('low', 'filename', 'A.php'), metadata('low', 'filename', 'a.php')]);
            } catch (InvalidArgumentException $exception) {
                return;
            }
            throw new RuntimeException('Hoofdlettergevoelige paden zijn samengevoegd.');
        },
        'Onvolledige analyse krijgt geen kunstmatige score' => static function () use ($incomplete): void {
            $merged = one(FindingConsolidator::consolidate([$incomplete]));
            check($merged['analysis_status'] === 'incomplete' && $merged['severity'] === 'medium', 'Status of ernst verloren.');
            check(!isset($merged['score']) && !isset($merged['confidence']), 'Onvolledigheid kreeg een score of zekerheid.');
        },
        'Hogere metadata-score verbergt onvolledige analyse niet' => static function () use ($incomplete): void {
            $merged = one(FindingConsolidator::consolidate([$incomplete, metadata('high')]));
            check($merged['score'] === 100 && $merged['score_basis'] === 'metadata', 'Metadata-score verloren.');
            check($merged['analysis_status'] === 'incomplete' && $merged['reason_code'] === 'test-incomplete', 'Onvolledige analyse verborgen.');
            check(evidence($merged, 'analysis-incomplete') === $incomplete, 'Onvolledige evidence verdwenen.');
        },
        'Kritieke onvolledigheid gaat voor op lagere berekende score' => static function () use ($incomplete): void {
            $critical = $incomplete;
            $critical['severity'] = 'critical';
            $merged = one(FindingConsolidator::consolidate([metadata('high'), $critical]));
            check($merged['severity'] === 'critical' && !isset($merged['score']) && !isset($merged['confidence']), 'Onvolledigheid kreeg onterecht een score of lagere ernst.');
            check(evidence($merged, 'suspicious-filename')['score'] === 100, 'Onderliggende score verloren.');
        },
        'Onschuldig normaal programmabestand blijft zonder bevinding' => static function () use ($scanner, $benign): void {
            check($scanner->scanRecord(recordFor($benign, 'includes/Upload/Foo.php')) === [], 'Foutpositieve melding uit bestand 7 teruggekeerd.');
        },
        'Echte uploadlocatie wordt één rij met locatie-evidence' => static function () use ($scanner, $benign): void {
            $merged = one($scanner->scanRecord(recordFor($benign, 'images/a/Foo.php', 'images')));
            check($merged['severity'] === 'high' && $merged['score'] === 100, 'Uploadprioriteit niet behouden.');
            check($merged['finding_count'] === 2, 'Dubbele controle niet samengevoegd.');
            check(evidence($merged, 'php-patterns')['score'] === 25, 'Oorspronkelijke contextscore verloren.');
        },
        'Echte tijdelijke locatie wordt één medium rij' => static function () use ($scanner, $benign): void {
            $merged = one($scanner->scanRecord(recordFor($benign, 'tmp/Foo.php')));
            check($merged['severity'] === 'medium' && $merged['score'] === 60, 'Runtimeprioriteit niet behouden.');
            check(evidence($merged, 'php-patterns')['score'] === 25, 'Locatie-evidence verloren.');
        },
        'Sterke inhoud en uploadlocatie worden niet bij elkaar opgeteld' => static function () use ($scanner, $strong, $analyzer, $strongSource): void {
            $path = 'images/a/Foo.php';
            $expected = $analyzer->analyse($path, $strongSource);
            $merged = one($scanner->scanRecord(recordFor($strong, $path, 'images')));
            check($merged['score'] === $expected['score'] && $merged['severity'] === $expected['severity'], 'Inhoudelijke score is gewijzigd of opgehoogd.');
            check($merged['score_basis'] === 'php-patterns' && $merged['analysis_status'] === 'complete', 'Inhoudelijke bron/status verloren.');
            check(evidence($merged, 'executable-in-images')['score'] === 100, 'Locatie-evidence verloren.');
        },
        'Verdachte naam en locatie blijven afzonderlijke onderliggende controles' => static function () use ($scanner, $benign): void {
            $merged = one($scanner->scanRecord(recordFor($benign, 'images/backdoor.php', 'images')));
            check($merged['finding_count'] === 3 && $merged['score'] === 100, 'Onjuiste samenvoeging van drie controles.');
            check(evidence($merged, 'suspicious-filename')['severity'] === 'high', 'Naamcontrole verloren.');
            check(evidence($merged, 'executable-in-images')['severity'] === 'high', 'Locatiecontrole verloren.');
        },
        'Metadata met dubbele extensie krijgt controleprioriteit en score' => static function () use ($scanner, $benign): void {
            $merged = one($scanner->scanRecord(recordFor($benign, 'includes/photo.jpg.php')));
            check($merged['category'] === 'double-extension' && $merged['severity'] === 'high' && $merged['score'] === 100, 'Dubbele extensie niet consistent gescoord.');
        },
        'Ontbrekende bron in opslag houdt beide controles zichtbaar' => static function () use ($scanner, $missing): void {
            $merged = one($scanner->scanRecord(recordFor($missing, 'images/Foo.php', 'images')));
            check($merged['severity'] === 'high' && $merged['analysis_status'] === 'incomplete', 'Onvolledigheid niet zichtbaar.');
            check($merged['score_basis'] === 'metadata' && $merged['score'] === 100, 'Metadata-score niet herkenbaar.');
            check(!isset(evidence($merged, 'analysis-incomplete')['score']), 'Onvolledige analyse kreeg een score.');
        },
        'Volledige inventarisscan levert één rij per normaal uniek pad' => static function () use ($scanner, $inventory, $benign, $strong, $missing): void {
            writeRecords($inventory, [
                recordFor($benign, 'includes/Foo.php'),
                recordFor($benign, 'includes/shell.php'),
                recordFor($strong, 'images/Strong.php', 'images'),
                recordFor($missing, 'includes/Missing.php'),
            ]);
            $result = $scanner->scanInventory($inventory);
            check($result['scanned_files'] === 4 && count($result['findings']) === 3, 'Onjuiste synchrone telling.');
            checkStatistics($result['statistics'], 3);
            check(count(array_unique(array_column($result['findings'], 'path'))) === 3, 'Dubbele paden.');
        },
        'Batchtelling, opgeslagen regels, filter en summary blijven gelijk' => static function () use ($directory, $batchDir, $benign, $strong, $missing): void {
            check(mkdir($batchDir, 0700, true), 'Batchmap aanmaken mislukt.');
            $bad = recordFor($benign, 'includes/Error.php');
            // Een ongeldige recordwaarde forceert alleen in deze test
            // een analysefout: de PHP-waarschuwing wordt een exception.
            $bad['absolute_path'] = [];
            writeRecords($batchDir . DIRECTORY_SEPARATOR . 'inventory.jsonl', [
                recordFor($benign, 'includes/Foo.php'),
                recordFor($benign, 'includes/shell.php'),
                recordFor($strong, 'images/Strong.php', 'images'),
                recordFor($missing, 'includes/Missing.php'),
                $bad,
            ]);

            $batch = new BatchMediaWikiRiskScanner();
            $initial = $batch->initialize('TEST8', $directory);
            checkStatistics($initial, 0, 'findings');
            $first = $batch->processBatch('TEST8', $directory, 2);
            checkStatistics($first, 1, 'findings');

            set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
                if ($severity === E_WARNING && str_contains($message, 'Array to string conversion')) {
                    throw new ErrorException($message, 0, $severity, $file, $line);
                }
                return false;
            });
            try {
                $final = $batch->processBatch('TEST8', $directory, 3);
            } finally {
                restore_error_handler();
            }
            check($final['status'] === 'completed' && $final['processed_records'] === 5 && $final['failed_records'] === 1, 'Batchstatus of fouttelling onjuist.');
            checkStatistics($final, 4, 'findings');
            $findings = $batch->findings('TEST8', $directory);
            check(count($findings) === 4 && count(array_unique(array_column($findings, 'path'))) === 4, 'Opgeslagen telling wijkt af.');
            $errors = array_values(array_filter($findings, static fn (array $finding): bool => $finding['category'] === 'analysis-error'));
            $error = one($errors);
            check($error['severity'] === 'medium' && $error['analysis_status'] === 'incomplete' && !isset($error['score']), 'Analysefout onjuist gerapporteerd.');
            foreach (['critical', 'high', 'medium', 'low'] as $severity) {
                check(count($batch->findings('TEST8', $directory, $severity)) === $final[$severity], 'Ernstfilter wijkt af: ' . $severity);
            }

            $summary = json_decode(file_get_contents($batchDir . DIRECTORY_SEPARATOR . 'risk-summary.json'), true, 512, JSON_THROW_ON_ERROR);
            checkStatistics($summary, 4, 'findings');
            check($summary['failed_records'] === 1, 'Fout niet opgenomen in summary.');
            check($batch->progress('TEST8', $directory) === $final, 'Voortgang niet opgeslagen.');
            check($batch->processBatch('TEST8', $directory, 3) === $final, 'Afgeronde batch wijzigde de telling.');
        },
    ];

    foreach ($cases as $name => $run) {
        try {
            $run();
            echo '[OK] ' . $name . PHP_EOL;
        } catch (Throwable $exception) {
            ++$failures;
            echo '[FOUT] ' . $name . ': ' . $exception->getMessage() . PHP_EOL;
        }
    }
} finally {
    foreach ([$benign, $strong, $inventory] as $path) {
        if (is_file($path)) {
            @unlink($path);
        }
    }
    if (is_dir($batchDir)) {
        foreach (['inventory.jsonl', 'risk-progress.json', 'risk-summary.json', 'findings.jsonl'] as $name) {
            $path = $batchDir . DIRECTORY_SEPARATOR . $name;
            if (is_file($path)) {
                @unlink($path);
            }
        }
        @rmdir($batchDir);
        @rmdir(dirname($batchDir));
    }
    @rmdir($directory);
}

echo PHP_EOL . (count($cases) - $failures) . '/' . count($cases) . ' tests geslaagd.' . PHP_EOL;
exit($failures === 0 ? 0 : 1);
