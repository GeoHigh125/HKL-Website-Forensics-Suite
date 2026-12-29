<?php

declare(strict_types=1);

/**
 * HKL – Commit 0003c.1 / bestand 6c.
 * Uitvoeren: php -d memory_limit=128M tests/DetectionMemoryRegression.php
 * Alleen fictieve PHP-brontekst in tijdelijke bestanden; nooit uitvoeren.
 */

use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Detection\PhpSourceTokenizer;
use HKL\Forensics\Modules\MediaWiki\MediaWikiRiskScanner;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

/** @param array<string, mixed> $result */
function checkComplete(array $result, string $mode, int $minimum = 0): void
{
    check(($result['status'] ?? '') === 'complete',
        'Niet volledig: ' . ($result['reason_code'] ?? 'onbekend'));
    check(($result['mode'] ?? '') === $mode,
        'Onverwachte analyseroute: ' . ($result['mode'] ?? 'onbekend'));
    check(($result['analysis']['score'] ?? -1) >= $minimum,
        'De verwachte inhoudelijke indicator is niet behouden.');
}

/** @return array<string, mixed> */
function recordFor(string $path): array
{
    return [
        'status' => 'processed',
        'relative_path' => 'example.php',
        'absolute_path' => $path,
        'directory' => ['category' => 'root'],
        'file' => ['type' => 'php', 'extension' => 'php'],
    ];
}

$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-6c-' . bin2hex(random_bytes(6));
if (!mkdir($directory, 0700)) {
    throw new RuntimeException('Tijdelijke testmap kon niet worden aangemaakt.');
}

$small = $directory . DIRECTORY_SEPARATOR . 'small.php';
$large = $directory . DIRECTORY_SEPARATOR . 'large file with spaces.php';
$benign = $directory . DIRECTORY_SEPARATOR . 'benign large.php';
$oversized = $directory . DIRECTORY_SEPARATOR . 'oversized.php';
$boundary = $directory . DIRECTORY_SEPARATOR . 'boundary.php';
$overFallback = $directory . DIRECTORY_SEPARATOR . 'over-fallback-cap.php';
$missing = $directory . DIRECTORY_SEPARATOR . 'missing.php';
$analyzer = new PhpPatternAnalyzer();
$tokenizer = new PhpSourceTokenizer();
$files = new PhpFileAnalyzer($analyzer);
$noWorker = new PhpFileAnalyzer($analyzer, false);
$smallSource = '<?php eval($_POST["example"]);';

$cases = [];
$failures = 0;

try {
    // De inhoud staat alleen in tijdelijke bestanden en wordt als tekst gelezen.
    check(file_put_contents($small, $smallSource) === strlen($smallSource), 'Testbestand schrijven mislukt.');

    // Een groot bestand met veel tokens en een signaal na de directe leesgrens.
    $largeSource = '<?php ' . str_repeat('$value = 1; ', 45_000) . 'eval($_POST["example"]);';
    check(file_put_contents($large, $largeSource) === strlen($largeSource), 'Grote fixture schrijven mislukt.');
    unset($largeSource);

    $benignSource = '<?php /* ' . str_repeat('x', 220_000) . ' */ echo "example";';
    check(file_put_contents($benign, $benignSource) === strlen($benignSource), 'Fixture schrijven mislukt.');
    unset($benignSource);

    // Bekende tekstindicator verdeeld over twee leesblokken, in commentaar.
    $first = '<?php /* ';
    $boundarySource = $first
        . str_repeat('x', PhpAnalysisLimits::CHUNK_BYTES - strlen($first) - 5)
        . ' pemudaterang.site '
        . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES)
        . ' */';
    check(file_put_contents($boundary, $boundarySource) === strlen($boundarySource), 'Fixture schrijven mislukt.');
    unset($boundarySource);

    // Overschrijd de harde analysegrens zonder in de test zelf een groot
    // bronbestand in het geheugen op te bouwen. Plaats IOC na die grens.
    $handle = fopen($oversized, 'wb');
    check(is_resource($handle), 'Grote fixture openen mislukt.');
    try {
        $chunk = str_repeat('x', PhpAnalysisLimits::CHUNK_BYTES);
        check(fwrite($handle, '<?php /* ') === 9, 'Fixture schrijven mislukt.');
        for ($count = 0; $count < intdiv(PhpAnalysisLimits::MAX_SOURCE_BYTES, PhpAnalysisLimits::CHUNK_BYTES); ++$count) {
            check(fwrite($handle, $chunk) === strlen($chunk), 'Fixture schrijven mislukt.');
        }
        check(fwrite($handle, ' pemudaterang.site */') === 21, 'Fixture schrijven mislukt.');
    } finally {
        fclose($handle);
    }

    // Maak een bron met een ongelezen staart voorbij de tekstcontrolegrens.
    $handle = fopen($overFallback, 'wb');
    check(is_resource($handle), 'Fixture voor tekstcontrolegrens openen mislukt.');
    try {
        check(fwrite($handle, '<?php /* ') === 9, 'Fixture schrijven mislukt.');
        check(fseek($handle, PhpAnalysisLimits::MAX_FALLBACK_BYTES + 100) === 0, 'Fixture vergroten mislukt.');
        check(fwrite($handle, ' pemudaterang.site */') === 21, 'Fixture schrijven mislukt.');
    } finally {
        fclose($handle);
    }

    $cases = [
        'PHP-geheugeneenheden worden goed geïnterpreteerd' => static function (): void {
            check(PhpAnalysisLimits::parseMemoryLimit('128M') === 134217728, '128M');
            check(PhpAnalysisLimits::parseMemoryLimit('512m') === 536870912, '512m');
            check(PhpAnalysisLimits::parseMemoryLimit('1G') === 1073741824, '1G');
            check(PhpAnalysisLimits::parseMemoryLimit('1024K') === 1048576, '1024K');
            check(PhpAnalysisLimits::parseMemoryLimit('-1') === -1, '-1');
            check(PhpAnalysisLimits::parseMemoryLimit('onbekend') === null, 'onbekende waarde');
        },
        'Grootte- en geheugenbudget houden de directe route begrensd' => static function (): void {
            check(PhpAnalysisLimits::canAnalyseInProcess(32), 'Onvoldoende geheugen voor kleine test; start met 128M.');
            check(!PhpAnalysisLimits::canAnalyseInProcess(PhpAnalysisLimits::MAX_DIRECT_BYTES + 1), 'Directe grens niet gehandhaafd.');
        },
        'Een krappe PHP-geheugenlimiet wordt vooraf herkend' => static function (): void {
            $previous = ini_get('memory_limit');
            check(is_string($previous), 'Geheugeninstelling ontbreekt.');
            check(ini_set('memory_limit', '32M') !== false, 'Tijdelijke testinstelling niet beschikbaar.');
            try {
                check(!PhpAnalysisLimits::hasMemoryHeadroom(64 * 1024 * 1024), 'Geheugencontrole negeerde limiet.');
                check(!PhpAnalysisLimits::canAnalyseInProcess(32 * 1024), 'Conservatieve tokengrens niet toegepast.');
            } finally {
                ini_set('memory_limit', $previous);
            }
        },
        'Compacte weergave behoudt alle voor detectie gebruikte gegevens' => static function () use ($tokenizer): void {
            $source = "<?php\r\n" . <<<'SOURCE'
// voorbeeld: é en emoji 😀
$x = 'gewone tekst';
$y = "{$object->render(system($command))}";
$h = <<<'TEXT'
letterlijke nowdoc
TEXT;
SOURCE;
            $full = $tokenizer->tokenize($source);
            $compact = $tokenizer->tokenizeForAnalysis($source);
            check(!array_key_exists('code_only', $compact), 'Overbodige weergave bleef aanwezig.');
            unset($full['code_only']);
            check($full === $compact, 'Inhoud of byteposities zijn gewijzigd.');
            foreach (['analysis_code', 'without_comments'] as $key) {
                check(strlen($compact[$key]) === strlen($source), 'Byteposities gewijzigd.');
                check(substr_count($compact[$key], "\n") === substr_count($source, "\n"), 'Regels gewijzigd.');
            }
        },
        'Directe tokenisatie boven de limiet stopt vóór token_get_all' => static function () use ($tokenizer): void {
            $threw = false;
            try {
                $tokenizer->tokenize('<?php /* ' . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES) . ' */');
            } catch (RuntimeException $exception) {
                $threw = true;
            }
            check($threw, 'Te grote bron is zonder begrenzing geaccepteerd.');
        },
        'PCRE-fout is niet hetzelfde als een ontbrekende match' => static function () use ($analyzer): void {
            $method = new ReflectionMethod(PhpPatternAnalyzer::class, 'checkedMatch');
            $threw = false;
            try {
                // Ongeldig testpatroon; geen uitvoering van broncode.
                $method->invoke($analyzer, '/(/', 'example');
            } catch (RuntimeException $exception) {
                $threw = true;
            }
            check($threw, 'Een PCRE-fout werd ongemerkt als geen match behandeld.');
        },
        'Kleine bron krijgt dezelfde score als 6b' => static function () use ($files, $small, $analyzer, $smallSource): void {
            $result = $files->analyse($small, 'example.php');
            checkComplete($result, 'direct', 110);
            check($result['analysis'] === $analyzer->analyse('example.php', $smallSource), 'Detectieresultaat veranderd.');
        },
        'Grote bron wordt volledig in aparte worker geanalyseerd' => static function () use ($files, $large): void {
            $result = $files->analyse($large, 'example.php');
            checkComplete($result, 'worker', 110);
            check($result['source_bytes'] === filesize($large), 'Bron niet volledig meegenomen.');
        },
        'Onschuldige grote bron heeft geen kunstmatige risico-indicator' => static function () use ($files, $benign): void {
            $result = $files->analyse($benign, 'example.php');
            checkComplete($result, 'worker');
            check($result['analysis']['score'] === 0, 'Onschuldige grote bron kreeg een score.');
            check($result['analysis']['reportable'] === false, 'Onschuldige bron werd gerapporteerd.');
        },
        'Worker uitgeschakeld: onvolledigheid wordt gerapporteerd' => static function () use ($noWorker, $large): void {
            $result = $noWorker->analyse($large, 'example.php');
            check($result['status'] === 'incomplete', 'Bestand werd ongemerkt goedgekeurd.');
            check($result['reason_code'] === 'worker-unavailable', 'Verkeerde oorzaak.');
            check(!isset($result['analysis']), 'Er is ten onrechte een volledige analyse.');
        },
        'Tekstuele IOC blijft herkenbaar bij een blokkengrens' => static function () use ($noWorker, $boundary): void {
            $result = $noWorker->analyse($boundary, 'example.php');
            check($result['status'] === 'incomplete', 'Status niet onvolledig.');
            check(count($result['textual_indicators']) === 1, 'IOC bij blokkengrens gemist.');
            check($result['textual_bytes_scanned'] === filesize($boundary), 'Tekstcontrole niet volledig voor deze fixture.');
        },
        'Boven 8 MiB volgt gecontroleerde beperkte analyse' => static function () use ($files, $oversized): void {
            $result = $files->analyse($oversized, 'example.php');
            check($result['status'] === 'incomplete', 'Harde bronlimiet niet gehandhaafd.');
            check($result['reason_code'] === 'size-limit', 'Verkeerde oorzaak.');
            check(count($result['textual_indicators']) === 1, 'IOC na volledige-analysegrens gemist.');
            check($result['textual_bytes_scanned'] === filesize($oversized), 'Tekstcontrole niet volledig voor deze fixture.');
        },
        'Beperkte tekstcontrole stopt bij 16 MiB en houdt onvolledige status' => static function () use ($files, $overFallback): void {
            $result = $files->analyse($overFallback, 'example.php');
            check($result['status'] === 'incomplete', 'Ongelezen staart werd ongemerkt goedgekeurd.');
            check($result['reason_code'] === 'size-limit', 'Verkeerde oorzaak.');
            check($result['textual_bytes_scanned'] === PhpAnalysisLimits::MAX_FALLBACK_BYTES, 'Tekstcontrolegrens niet gehandhaafd.');
            check($result['textual_indicators'] === [], 'IOC buiten het gelezen bereik is onterecht gerapporteerd.');
        },
        'Begrensde leesroutine weigert een te groot bestand' => static function () use ($large): void {
            $threw = false;
            try {
                PhpAnalysisLimits::readSource($large, 100);
            } catch (RuntimeException $exception) {
                $threw = true;
            }
            check($threw, 'Leesgrens niet gehandhaafd.');
        },
        'Ontbrekend bestand krijgt een expliciete melding' => static function () use ($files, $missing): void {
            $result = $files->analyse($missing, 'example.php');
            check($result['status'] === 'incomplete', 'Ontbrekend bestand ongemerkt overgeslagen.');
            check($result['reason_code'] === 'unreadable', 'Verkeerde oorzaak.');
            check($result['textual_bytes_scanned'] === 0, 'Verkeerde dekking.');
        },
        'MediaWiki-scanner bewaart inhoudelijke scores' => static function () use ($small): void {
            $scanner = new MediaWikiRiskScanner();
            $findings = $scanner->scanRecord(recordFor($small));
            check(count($findings) === 1, 'Onverwachte findingtelling.');
            check($findings[0]['category'] === 'php-patterns', 'Verkeerde categorie.');
            check($findings[0]['score'] === 110, 'Score 6b gewijzigd.');
            check($findings[0]['analysis_status'] === 'complete', 'Status ontbreekt.');
        },
        'MediaWiki-scanner rapporteert onvolledigheid en gaat verder' => static function () use ($noWorker, $large, $small): void {
            $scanner = new MediaWikiRiskScanner(fileAnalyzer: $noWorker);
            $limited = $scanner->scanRecord(recordFor($large));
            check(count($limited) === 1, 'Onvolledig bestand niet gerapporteerd.');
            check($limited[0]['category'] === 'analysis-incomplete', 'Verkeerde categorie.');
            check($limited[0]['severity'] === 'medium', 'Controleprioriteit ontbreekt.');
            check(!isset($limited[0]['score']), 'Onvolledigheid kreeg een kunstmatige score.');
            $next = $scanner->scanRecord(recordFor($small));
            check($next[0]['score'] === 110, 'Volgend bestand niet normaal geanalyseerd.');
        },
        'MediaWiki-scanner beschermt bekende IOC in beperkte analyse' => static function () use ($noWorker, $boundary): void {
            $scanner = new MediaWikiRiskScanner(fileAnalyzer: $noWorker);
            $findings = $scanner->scanRecord(recordFor($boundary));
            check(count($findings) === 1 && $findings[0]['category'] === 'analysis-incomplete', 'Beperkte analyse niet zichtbaar.');
            check($findings[0]['severity'] === 'critical', 'Bekende tekstindicator werd verlaagd.');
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
    foreach ([$small, $large, $benign, $boundary, $oversized, $overFallback] as $path) {
        if (is_file($path)) {
            @unlink($path);
        }
    }
    @rmdir($directory);
}

echo PHP_EOL . (count($cases) - $failures) . '/' . count($cases) . ' tests geslaagd.' . PHP_EOL;
exit($failures === 0 ? 0 : 1);
