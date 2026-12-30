<?php

declare(strict_types=1);

/** Commit 0003d – bestand 1. Test fixtures are never executed. */
use HKL\Forensics\Modules\TNG\TNGDetector;

require dirname(__DIR__) . '/vendor/autoload.php';

final class TNGDetectionTestSkipped extends RuntimeException {}

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function removeFixture(string $path): void
{
    if (is_link($path) || is_file($path)) {
        unlink($path);
        return;
    }
    if (!is_dir($path)) {
        return;
    }
    foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
        removeFixture($entry->getPathname());
    }
    rmdir($path);
}

$detector = new TNGDetector();
$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-' . bin2hex(random_bytes(8));
mkdir($base);
$cases = [];

// Each test receives a new, independent fixture. All PHP strings below are inert.
$makeTng = static function (string $root): void {
    foreach (['begin.php', 'genlib.php', 'getperson.php', 'pedigree.php'] as $name) {
        file_put_contents($root . '/' . $name, '<?php // synthetic marker');
    }
};

$cases['Ongeldige map wordt afgewezen'] = static function (string $root) use ($detector): void {
    try {
        $detector->detect($root . '/missing');
    } catch (InvalidArgumentException $expected) {
        return;
    }
    throw new RuntimeException('Ongeldig pad werd aanvaard.');
};
$cases['Gewone PHP-site wordt niet als TNG herkend'] = static function (string $root) use ($detector): void {
    file_put_contents($root . '/index.php', '<?php');
    file_put_contents($root . '/config.php', '<?php');
    mkdir($root . '/photos');
    $result = $detector->detect($root);
    check(!$result['recognized'] && $result['version'] === null, 'Onterechte herkenning.');
    check(count($result['missing_required']) === 4, 'Vereiste bestanden onjuist.');
};
$cases['MediaWiki-structuur wordt niet als TNG herkend'] = static function (string $root) use ($detector): void {
    file_put_contents($root . '/index.php', '<?php');
    file_put_contents($root . '/LocalSettings.php', '<?php');
    mkdir($root . '/includes');
    check(!$detector->detect($root)['recognized'], 'Onterechte herkenning.');
};
$cases['Een gedeeltelijke TNG-kopie geeft ontbrekende markers'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    unlink($root . '/getperson.php');
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0.5";');
    $result = $detector->detect($root);
    check(!$result['recognized'], 'Onvolledige kopie herkend.');
    check($result['missing_required'] === ['getperson.php'], 'Verkeerde ontbrekende marker.');
    check($result['version'] === null, 'Versie ondanks ontbrekende marker.');
};
$cases['Een directory met PHP-bestandsnaam is geen marker'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    unlink($root . '/pedigree.php');
    mkdir($root . '/pedigree.php');
    check(!$detector->detect($root)['recognized'], 'Directory als bestand geteld.');
};
$cases['TNG-layout zonder versie wordt herkend'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    $result = $detector->detect($root);
    check($result['recognized'] && $result['platform'] === 'TNG', 'Layout niet herkend.');
    check($result['root_path'] === realpath($root), 'Rootpad onjuist.');
    check($result['version'] === null && $result['version_source'] === null, 'Versie verzonnen.');
    check($result['missing_required'] === [] && $result['warnings'] !== [], 'Resultaat onjuist.');
};
$cases['Optionele mappen verhelpen of verhinderen herkenning niet'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    mkdir($root . '/photos');
    $result = $detector->detect($root);
    check($result['recognized'] && $result['optional_checks']['photos'], 'Optionele map gemist.');
    check(!$result['optional_checks']['documents'], 'Afwezige map gevonden.');
};
$cases['Letterlijke versie en bron worden gerapporteerd'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0.5";');
    $result = $detector->detect($root);
    check($result['version'] === '15.0.5' && $result['version_source'] === 'version.php', 'Versie of bron onjuist.');
};
$cases['Enkele aanhalingstekens, commentaar en witruimte zijn toegestaan'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/begin.php', '<?php $tng_version /* note */ = ' . "'14.0.2';");
    $result = $detector->detect($root);
    check($result['version'] === '14.0.2' && $result['version_source'] === 'begin.php', 'Versie niet gelezen.');
};
$cases['Versie in commentaar wordt genegeerd'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php /* $tng_version = "15.0.5"; */');
    check($detector->detect($root)['version'] === null, 'Commentaar als versie gelezen.');
};
$cases['Versietekst in een letterlijke string wordt genegeerd'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', <<<'SOURCE'
<?php $example = '$tng_version = "15.0.5";';
SOURCE);
    check($detector->detect($root)['version'] === null, 'String als versie gelezen.');
};
$cases['Een dynamische berekening is geen letterlijke versie'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0." . $patch;');
    check($detector->detect($root)['version'] === null, 'Dynamische waarde aanvaard.');
};
$cases['Een property is geen globale versietoekenning'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $object->$tng_version = "15.0.5";');
    check($detector->detect($root)['version'] === null, 'Property als versie aanvaard.');
};
$cases['Niet-numerieke of vrije tekst wordt niet gerapporteerd'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "not a version";');
    check($detector->detect($root)['version'] === null, 'Ongeldige versie aanvaard.');
};
$cases['Tegenstrijdige versies blijven onbekend'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0.5";');
    file_put_contents($root . '/begin.php', '<?php $tng_version = "14.0.2";');
    $result = $detector->detect($root);
    check($result['version'] === null && $result['version_source'] === null, 'Conflict niet gemeld.');
    check(str_contains(implode(' ', $result['warnings']), 'Tegenstrijdige'), 'Waarschuwing ontbreekt.');
};
$cases['Dezelfde versie in meerdere bestanden is niet tegenstrijdig'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0.5";');
    file_put_contents($root . '/begin.php', '<?php $tng_version = "15.0.5";');
    check($detector->detect($root)['version'] === '15.0.5', 'Dubbele versie afgewezen.');
};
$cases['Versiebestand wordt nooit uitgevoerd'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0.5"; throw new RuntimeException("Do not execute fixtures");');
    check($detector->detect($root)['version'] === '15.0.5', 'Versieanalyse niet uitgevoerd.');
};
$cases['Configbestand wordt niet geopend voor versiedetectie'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/config.php', '<?php $tng_version = "99.0.0";');
    $result = $detector->detect($root);
    check($result['optional_checks']['config.php'] && $result['version'] === null, 'Config gebruikt als versiebron.');
};
$cases['Te groot versiebestand wordt begrensd'] = static function (string $root) use ($detector, $makeTng): void {
    $makeTng($root);
    file_put_contents($root . '/version.php', '<?php $tng_version = "15.0.5"; /*' . str_repeat('a', 131072) . '*/');
    $result = $detector->detect($root);
    check($result['recognized'] && $result['version'] === null, 'Te grote bron aanvaard.');
};
$cases['Marker of versie buiten de root wordt niet gevolgd'] = static function (string $root) use ($detector, $makeTng, $base): void {
    $makeTng($root);
    $outside = $base . '/outside.php';
    file_put_contents($outside, '<?php $tng_version = "99.0.0";');
    if (!function_exists('symlink') || !@symlink($outside, $root . '/version.php')) {
        throw new TNGDetectionTestSkipped('Symlinks niet beschikbaar op dit systeem.');
    }
    check($detector->detect($root)['version'] === null, 'Externe versie gelezen.');
    unlink($root . '/begin.php');
    if (!@symlink($outside, $root . '/begin.php')) {
        throw new TNGDetectionTestSkipped('Symlink-marker kon niet worden gemaakt.');
    }
    check(!$detector->detect($root)['recognized'], 'Externe marker aanvaard.');
};

$passed = 0;
$failed = 0;
$skipped = 0;
try {
    foreach ($cases as $name => $case) {
        $root = $base . '/case-' . ($passed + $failed + $skipped);
        mkdir($root);
        try {
            $case($root);
            echo "[OK] {$name}\n";
            $passed++;
        } catch (TNGDetectionTestSkipped $ex) {
            echo "[SKIP] {$name}: {$ex->getMessage()}\n";
            $skipped++;
        } catch (Throwable $ex) {
            echo "[FAIL] {$name}: {$ex->getMessage()}\n";
            $failed++;
        }
    }
} finally {
    removeFixture($base);
}
printf("\n%d/%d tests geslaagd; %d overgeslagen; %d mislukt.\n", $passed, count($cases), $skipped, $failed);
if ($failed > 0) {
    exit(1);
}

// Optional: inspect an actual local TNG copy, without changing its files.
if (isset($argv[1])) {
    try {
        $result = $detector->detect($argv[1]);
        echo "\nTNG-platformdetectie op lokale kopie:\n";
        echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
        exit($result['recognized'] ? 0 : 2);
    } catch (Throwable $ex) {
        fwrite(STDERR, $ex->getMessage() . PHP_EOL);
        exit(2);
    }
}
