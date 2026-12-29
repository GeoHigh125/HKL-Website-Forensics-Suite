<?php

declare(strict_types=1);

/**
 * HKL – Commit 0003c.1 / bestand 7.
 * php -d memory_limit=128M tests/DetectionLocationRegression.php
 *
 * Uitsluitend statische analyse van tijdelijke fictieve PHP-brontekst.
 * De bronbestanden worden niet uitgevoerd.
 */

use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Detection\SafeContext;
use HKL\Forensics\Modules\MediaWiki\MediaWikiRiskScanner;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function recordFor(string $path, string $relativePath, string $category = 'core'): array
{
    return [
        'status' => 'processed',
        'relative_path' => $relativePath,
        'absolute_path' => $path,
        'directory' => ['category' => $category],
        'file' => ['type' => 'php', 'extension' => 'php'],
    ];
}

function findCategory(array $findings, string $category): ?array
{
    foreach ($findings as $finding) {
        // Bestand 8 bewaart de oorspronkelijke controles in evidence.
        // Controleer die eerst, zodat de assertions van bestand 7
        // nog steeds de precieze oorspronkelijke scores toetsen.
        foreach ($finding['evidence'] ?? [$finding] as $entry) {
            if (($entry['category'] ?? null) === $category) {
                return $entry;
            }
        }
    }

    return null;
}

$context = new SafeContext();
$analyzer = new PhpPatternAnalyzer();
$scanner = new MediaWikiRiskScanner();
$directory = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-location-7-' . bin2hex(random_bytes(6));
if (!mkdir($directory, 0700)) {
    throw new RuntimeException('Tijdelijke testmap kon niet worden aangemaakt.');
}

$benign = $directory . DIRECTORY_SEPARATOR . 'benign.php';
$strong = $directory . DIRECTORY_SEPARATOR . 'strong.php';
$large = $directory . DIRECTORY_SEPARATOR . 'large source.php';
$missing = $directory . DIRECTORY_SEPARATOR . 'missing.php';
$benignSource = '<?php echo "voorbeeld";';
$strongSource = '<?php eval($_POST["example"]);';

$cases = [];
$failures = 0;

// Alle 74 paden uit de 148 uitsluitend locatiegerelateerde bevindingen
// van de praktijkmeting van commit 0003c.1, zonder lokale absolute paden.
$previousLocationPaths = [
    'extensions/Echo/includes/Cache/LocalCache.php',
    'extensions/Echo/includes/Cache/RevisionLocalCache.php',
    'extensions/Echo/includes/Cache/TitleLocalCache.php',
    'extensions/Echo/tests/phpunit/Cache/TitleLocalCacheTest.php',
    'includes/Settings/Cache/CacheableSource.php',
    'includes/Settings/Cache/CachedSource.php',
    'includes/Upload/Exception/UploadChunkFileException.php',
    'includes/Upload/Exception/UploadChunkVerificationException.php',
    'includes/Upload/Exception/UploadChunkZeroLengthFileException.php',
    'includes/Upload/Exception/UploadStashBadPathException.php',
    'includes/Upload/Exception/UploadStashException.php',
    'includes/Upload/Exception/UploadStashFileException.php',
    'includes/Upload/Exception/UploadStashFileNotFoundException.php',
    'includes/Upload/Exception/UploadStashNoSuchKeyException.php',
    'includes/Upload/Exception/UploadStashNotLoggedInException.php',
    'includes/Upload/Exception/UploadStashWrongOwnerException.php',
    'includes/Upload/Exception/UploadStashZeroLengthFileException.php',
    'includes/Upload/Hook/IsUploadAllowedFromUrlHook.php',
    'includes/Upload/Hook/UploadCompleteHook.php',
    'includes/Upload/Hook/UploadCreateFromRequestHook.php',
    'includes/Upload/Hook/UploadStashFileHook.php',
    'includes/Upload/Hook/UploadVerifyFileHook.php',
    'includes/Upload/Hook/UploadVerifyUploadHook.php',
    'includes/Upload/SVGCSSChecker.php',
    'includes/Upload/UploadBase.php',
    'includes/Upload/UploadFromChunks.php',
    'includes/Upload/UploadFromFile.php',
    'includes/Upload/UploadFromStash.php',
    'includes/Upload/UploadFromUrl.php',
    'includes/Upload/UploadStash.php',
    'includes/Upload/UploadStashFile.php',
    'includes/Upload/UploadVerification.php',
    'includes/Upload/UploadVerificationStatus.php',
    'includes/cache/BacklinkCache.php',
    'includes/cache/BacklinkCacheFactory.php',
    'includes/cache/CacheKeyHelper.php',
    'includes/cache/FileCacheBase.php',
    'includes/cache/GenderCache.php',
    'includes/cache/HTMLFileCache.php',
    'includes/cache/Hook/BacklinkCacheGetConditionsHook.php',
    'includes/cache/Hook/BacklinkCacheGetPrefixHook.php',
    'includes/cache/Hook/HTMLFileCache__useFileCacheHook.php',
    'includes/cache/Hook/HtmlCacheUpdaterAppendUrlsHook.php',
    'includes/cache/Hook/HtmlCacheUpdaterVaryUrlsHook.php',
    'includes/cache/Hook/MessageCacheFetchOverridesHook.php',
    'includes/cache/Hook/MessageCacheReplaceHook.php',
    'includes/cache/Hook/MessageCache__getHook.php',
    'includes/cache/Hook/MessagesPreLoadHook.php',
    'includes/cache/HtmlCacheUpdater.php',
    'includes/cache/LinkBatch.php',
    'includes/cache/LinkBatchFactory.php',
    'includes/cache/LinkCache.php',
    'includes/cache/ResourceFileCache.php',
    'includes/cache/UserCache.php',
    'tests/phpunit/includes/Upload/UploadBaseTest.php',
    'tests/phpunit/includes/Upload/UploadFromChunksTest.php',
    'tests/phpunit/includes/Upload/UploadFromFileTest.php',
    'tests/phpunit/includes/Upload/UploadFromStashTest.php',
    'tests/phpunit/includes/Upload/UploadFromUrlTest.php',
    'tests/phpunit/includes/Upload/UploadStashTest.php',
    'tests/phpunit/includes/Upload/UploadVerificationTest.php',
    'tests/phpunit/includes/cache/BacklinkCacheTest.php',
    'tests/phpunit/includes/cache/GenderCacheTest.php',
    'tests/phpunit/includes/cache/LinkBatchTest.php',
    'tests/phpunit/includes/cache/LinkCacheTest.php',
    'tests/phpunit/includes/cache/LinkCacheTestTrait.php',
    'tests/phpunit/includes/cache/LocalisationCacheTest.php',
    'tests/phpunit/includes/cache/MessageCacheTest.php',
    'tests/phpunit/integration/includes/cache/HtmlCacheUpdaterIntegrationTest.php',
    'tests/phpunit/unit/includes/Settings/Cache/CachedSourceTest.php',
    'tests/phpunit/unit/includes/cache/BacklinkCacheFactoryTest.php',
    'tests/phpunit/unit/includes/cache/CacheKeyHelperTest.php',
    'tests/phpunit/unit/includes/cache/HTMLCacheUpdaterTest.php',
    'tests/phpunit/unit/includes/cache/LinkBatchFactoryTest.php',
];

try {
    check(file_put_contents($benign, $benignSource) === strlen($benignSource), 'Testbestand schrijven mislukt.');
    check(file_put_contents($strong, $strongSource) === strlen($strongSource), 'Testbestand schrijven mislukt.');

    $largeSource = '<?php /* ' . str_repeat('x', 220_000) . ' */ eval($_POST["example"]);';
    check(file_put_contents($large, $largeSource) === strlen($largeSource), 'Grote fixture schrijven mislukt.');
    unset($largeSource);

    // Directe padtests. Valideer ook isRiskLocation(), de methode die de
    // bestaande PHP-analyzer en contextverlaging gebruiken.
    $pathCases = [
        ['includes/Upload/Exception/Example.php', 'source'],
        ['includes/cache/Example.php', 'source'],
        ['includes/Settings/Cache/Example.php', 'source'],
        ['extensions/Echo/includes/Cache/Example.php', 'source'],
        ['extensions/Example/includes/Upload/Example.php', 'source'],
        ['extensions/Echo/tests/phpunit/Cache/Example.php', 'source'],
        ['tests/phpunit/includes/Upload/Example.php', 'source'],
        ['tests/phpunit/unit/includes/cache/Example.php', 'source'],
        ['tests/phpunit/integration/includes/cache/Example.php', 'source'],
        ['tests/phpunit/unit/includes/Settings/Cache/Example.php', 'source'],
        ['INCLUDES\\UPLOAD\\Exception\\Example.php', 'source'],
        ['./includes//cache/./Example.php', 'source'],
        ['images/a/ab/example.php', 'upload'],
        ['upload/example.php', 'upload'],
        ['uploads/example.php', 'upload'],
        ['IMAGES\\Ab\\Example.php', 'upload'],
        ['cache/example.php', 'runtime'],
        ['tmp/example.php', 'runtime'],
        ['temp/example.php', 'runtime'],
        ['storage/cache/example.php', 'runtime'],
        ['custom/Upload/example.php', 'upload'],
        ['extensions/Example/uploads/example.php', 'upload'],
        ['vendor/package/images/example.php', 'upload'],
        ['includes/Upload/generated/uploads/example.php', 'upload'],
        ['extensions/Echo/includes/Cache/tmp/example.php', 'runtime'],
        ['includes/cache/generated/cache/example.php', 'runtime'],
        ['images/includes/Upload/example.php', 'upload'],
        ['cache/uploads/example.php', 'upload'],
        ['includes/Uploads/example.php', 'upload'],
        ['tests/fixtures/images/example.php', 'upload'],
        ['other/includes/Upload/example.php', 'upload'],
        ['includes/Upload/../example.php', 'upload'],
        ['includes/Upload.php', 'ordinary'],
        ['cache.php', 'ordinary'],
        ['includes/UploadHelper/example.php', 'ordinary'],
        ['includes/Example.php', 'ordinary'],
    ];

    foreach ($pathCases as [$path, $expected]) {
        $cases['Pad: ' . $path . ' => ' . $expected] = static function () use ($context, $path, $expected): void {
            $actual = $context->classifyLocation($path);
            check($actual === $expected, 'Verwacht ' . $expected . ', gekregen ' . $actual);
            check(
                $context->isRiskLocation($path) === in_array($expected, ['upload', 'runtime'], true),
                'Classificatie en risicolocatie zijn niet consistent.'
            );
        };
    }

    $cases += [
        'Alle 74 gemelde programmapaden zijn herkend; beide locatiebevindingen verdwijnen' =>
            static function () use ($context, $scanner, $benign, $previousLocationPaths): void {
                check(count($previousLocationPaths) === 74, 'Onvolledige lijst met praktijkpaden.');
                foreach ($previousLocationPaths as $path) {
                    check($context->classifyLocation($path) === 'source', 'Onjuiste classificatie: ' . $path);
                    check(!$context->isRiskLocation($path), 'Onterechte contextscore: ' . $path);
                    // De fictieve, onschuldige inhoud maakt uitsluitend de
                    // locatie- en bestandsnaamdetectie zichtbaar.
                    $findings = $scanner->scanRecord(recordFor($benign, $path));
                    check($findings === [], 'Locatiegerelateerde melding blijft: ' . $path);
                }
            },
        'Programmapad gaat voor op een onjuiste inventariscategorie' =>
            static function () use ($context, $scanner, $benign): void {
                check($context->classifyLocation('includes/Upload/Foo.php', 'images') === 'source', 'Uploadcategorie overschrijft broncode.');
                check($context->classifyLocation('includes/cache/Foo.php', 'cache') === 'source', 'Cachecategorie overschrijft broncode.');
                check($scanner->scanRecord(recordFor($benign, 'includes/Upload/Foo.php', 'images')) === [], 'Onterechte hoge melding.');
                check($scanner->scanRecord(recordFor($benign, 'includes/cache/Foo.php', 'cache')) === [], 'Onterechte cachemelding.');
            },
        'Expliciet geclassificeerde afwijkende opslaglocatie blijft zichtbaar' =>
            static function () use ($context, $scanner, $benign): void {
                check($context->classifyLocation('custom-store/Foo.php', 'images') === 'upload', 'Aanvullende uploadcategorie verloren.');
                check($context->classifyLocation('custom-store/Foo.php', 'cache') === 'runtime', 'Aanvullende cachecategorie verloren.');
                $upload = $scanner->scanRecord(recordFor($benign, 'custom-store/Foo.php', 'images'));
                $cache = $scanner->scanRecord(recordFor($benign, 'custom-store/Foo.php', 'cache'));
                check((findCategory($upload, 'executable-in-images')['severity'] ?? null) === 'high', 'Uploadmelding ontbreekt.');
                check((findCategory($cache, 'executable-in-risk-location')['severity'] ?? null) === 'medium', 'Cachemelding ontbreekt.');
            },
        'Echte uploadopslag behoudt beide bestaande risico-indicatoren' =>
            static function () use ($scanner, $benign): void {
                $findings = $scanner->scanRecord(recordFor($benign, 'images/a/Foo.php', 'images'));
                check((findCategory($findings, 'executable-in-images')['severity'] ?? null) === 'high', 'Hoge locatiemelding ontbreekt.');
                check((findCategory($findings, 'php-patterns')['score'] ?? null) === 25, 'Locatiecontextscore ontbreekt.');
            },
        'Echte cache en tijdelijke opslag behouden hun bestaande risico-indicatoren' =>
            static function () use ($scanner, $benign): void {
                foreach (['cache/Foo.php', 'tmp/Foo.php', 'temp/Foo.php'] as $path) {
                    $findings = $scanner->scanRecord(recordFor($benign, $path));
                    check((findCategory($findings, 'executable-in-risk-location')['severity'] ?? null) === 'medium', 'Locatiemelding ontbreekt: ' . $path);
                    check((findCategory($findings, 'php-patterns')['score'] ?? null) === 25, 'Contextscore ontbreekt: ' . $path);
                }
            },
        'Geneste opslag binnen programmanamespace behoudt waarschuwing' =>
            static function () use ($scanner, $benign): void {
                $findings = $scanner->scanRecord(recordFor($benign, 'includes/Upload/data/uploads/Foo.php'));
                check((findCategory($findings, 'executable-in-images')['severity'] ?? null) === 'high', 'Geneste uploadmap werd uitgezonderd.');
                $findings = $scanner->scanRecord(recordFor($benign, 'extensions/Echo/includes/Cache/tmp/Foo.php', 'extension'));
                check((findCategory($findings, 'executable-in-risk-location')['severity'] ?? null) === 'medium', 'Geneste tijdelijke map werd uitgezonderd.');
            },
        'Contextverlaging blijft beschermd voor echte opslaglocaties' =>
            static function () use ($context): void {
                check($context->pathScoreReduction('vendor/package/Foo.php') === 10, 'Normale vendor-context gewijzigd.');
                check($context->pathScoreReduction('vendor/package/uploads/Foo.php') === 0, 'Werkelijke uploadlocatie kreeg contextverlaging.');
                check($context->pathScoreReduction('tests/phpunit/includes/Upload/Foo.php') === 15, 'Normale testcontext niet hersteld.');
            },
        'Ernstige inhoudelijke indicator blijft in programmapad behouden' =>
            static function () use ($analyzer, $strongSource): void {
                foreach (['includes/Upload/Foo.php', 'includes/cache/Foo.php', 'tests/phpunit/includes/Upload/Foo.php', 'extensions/Echo/includes/Cache/Foo.php'] as $path) {
                    $result = $analyzer->analyse($path, $strongSource);
                    check($result['score'] === 110 && $result['reportable'], 'Ernstige indicator verloren: ' . $path);
                    check($result['reductions'] === [], 'Ernstige indicator kreeg een contextverlaging: ' . $path);
                }
            },
        'Volledige bestandsanalyse in programmapad blijft actief' =>
            static function () use ($scanner, $strong): void {
                $findings = $scanner->scanRecord(recordFor($strong, 'includes/Upload/Foo.php'));
                check(count($findings) === 1, 'Onverwachte bevindingen.');
                check((findCategory($findings, 'php-patterns')['score'] ?? null) === 110, 'Inhoudelijke detectie niet behouden.');
            },
        'Afzonderlijke worker gebruikt dezelfde programmapadclassificatie' =>
            static function () use ($scanner, $large): void {
                $findings = $scanner->scanRecord(recordFor($large, 'includes/Upload/Foo.php'));
                $finding = findCategory($findings, 'php-patterns');
                check($finding !== null, 'Worker-analyse ontbreekt.');
                check(($finding['analysis_mode'] ?? null) === 'worker', 'Worker-route werd niet gebruikt.');
                check(($finding['score'] ?? null) === 110, 'Worker gebruikt andere padcontext.');
                check(count($findings) === 1, 'Onterechte locatiebevinding uit worker.');
            },
        'Sterke indicator in werkelijke opslag krijgt nog steeds locatiepunten' =>
            static function () use ($analyzer, $strongSource): void {
                $result = $analyzer->analyse('images/a/Foo.php', $strongSource);
                check($result['score'] === 135 && $result['reportable'], 'Extra risicocontext verloren.');
            },
        'Bekende verdachte bestandsnaam wordt niet vrijgesteld in broncode' =>
            static function () use ($scanner, $benign): void {
                $findings = $scanner->scanRecord(recordFor($benign, 'includes/Upload/backdoor.php'));
                check((findCategory($findings, 'suspicious-filename')['severity'] ?? null) === 'high', 'Bestandsnaamindicator verloren.');
            },
        'Dubbele uitvoerbare extensie wordt niet vrijgesteld in broncode' =>
            static function () use ($scanner, $benign): void {
                $findings = $scanner->scanRecord(recordFor($benign, 'includes/Upload/photo.jpg.php'));
                check((findCategory($findings, 'double-extension')['severity'] ?? null) === 'high', 'Dubbele extensie niet herkend.');
            },
        'Onvolledige analyse uit 6c blijft zichtbaar in programmapad' =>
            static function () use ($scanner, $missing): void {
                $findings = $scanner->scanRecord(recordFor($missing, 'includes/Upload/Foo.php'));
                check((findCategory($findings, 'analysis-incomplete')['analysis_status'] ?? null) === 'incomplete', 'Onvolledige analyse verdween.');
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
    foreach ([$benign, $strong, $large] as $path) {
        if (is_file($path)) {
            @unlink($path);
        }
    }
    @rmdir($directory);
}

echo PHP_EOL . (count($cases) - $failures) . '/' . count($cases) . ' tests geslaagd.' . PHP_EOL;
exit($failures === 0 ? 0 : 1);
