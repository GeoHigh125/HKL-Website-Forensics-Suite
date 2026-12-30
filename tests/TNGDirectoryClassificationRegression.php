<?php

declare(strict_types=1);

use HKL\Forensics\Modules\TNG\TNGDetector;
use HKL\Forensics\Modules\TNG\TNGDirectoryClassifier;

require dirname(__DIR__) . '/vendor/autoload.php';

final class TNGDirectoryTestSkipped extends RuntimeException {}

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function rejects(callable $action): void
{
    try {
        $action();
    } catch (InvalidArgumentException $expected) {
        return;
    }
    throw new RuntimeException('Ongeldige invoer werd niet afgewezen.');
}

function removeFixture(string $path): void
{
    if (is_link($path)) {
        if (DIRECTORY_SEPARATOR === '\\' && is_dir($path)) {
            rmdir($path);
        } else {
            unlink($path);
        }
        return;
    }
    if (is_file($path)) {
        unlink($path);
        return;
    }
    if (is_dir($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($path);
    }
}

function byPath(array $records): array
{
    return array_column($records, null, 'relative_path');
}

$default = new TNGDirectoryClassifier();
$hkl = TNGDirectoryClassifier::forHKL();

// Expected classifications for the 23 directories from the user's listing.
$expected = [
    'bidprentjes' => ['images', 'upload', true],
    'cgi-bin' => ['cgi', 'mixed', false],
    'bot-trap' => ['security', 'mixed', true],
    'languages' => ['languages', 'source', false],
    'headstones' => ['images', 'upload', false],
    'admin' => ['core', 'source', false],
    'css' => ['resources', 'source', false],
    'timeline_2.3.1' => ['extension', 'mixed', true],
    'histories' => ['history', 'mixed', false],
    'gendex' => ['export', 'data', false],
    'js' => ['resources', 'source', false],
    'mods' => ['extension', 'mixed', false],
    'classes' => ['core', 'source', false],
    'media' => ['images', 'upload', false],
    'extensions' => ['extension', 'mixed', false],
    'hkl_gedcom' => ['gedcom', 'sensitive', true],
    'private' => ['private', 'sensitive', false],
    'photos' => ['images', 'upload', false],
    'img' => ['resources', 'mixed', false],
    'documents' => ['images', 'upload', false],
    'templates' => ['template', 'source', false],
    'font' => ['resources', 'mixed', false],
    'hkl_gena_backup' => ['backup', 'sensitive', true],
];

$cases = [];
foreach ($expected as $name => [$category, $location, $siteSpecific]) {
    $cases['HKL-hoofdmap: ' . $name] = static function (string $root) use (
        $hkl, $default, $name, $category, $location, $siteSpecific
    ): void {
        mkdir($root . '/' . $name);
        $info = $hkl->classify($root, $root . '/' . $name);
        check($info['known'] && !$info['skipped'], 'Map niet geclassificeerd.');
        check($info['category'] === $category && $info['location'] === $location, 'Onjuiste categorie of locatiecontext.');
        check($info['relative_path'] === $name, 'Relatief pad onjuist.');
        check($info['absolute_path'] === realpath($root . '/' . $name), 'Absoluut pad onjuist.');
        $general = $default->classifyRelative($name);
        check($general['known'] === !$siteSpecific, 'HKL-profiel onjuist toegepast.');
        check(($info['origin'] === 'custom-profile') === $siteSpecific, 'Herkomst onjuist.');
    };
}

$cases['Hoofdmap is afzonderlijke categorie'] = static function (string $root) use ($default): void {
    $info = $default->classify($root, $root);
    check($info['known'] && $info['category'] === 'root' && $info['component'] === null, 'Rootclassificatie onjuist.');
    check($info['relative_path'] === '', 'Rootpad onjuist.');
};

$cases['Windows-pad en hoofdlettervariatie blijven herkenbaar'] = static function (string $root) use ($default): void {
    $info = $default->classifyRelative('PHOTOS\\album\\2026');
    check($info['category'] === 'images' && $info['location'] === 'upload', 'Windows-pad niet herkend.');
    check($info['relative_path'] === 'PHOTOS/album/2026', 'Pad niet genormaliseerd.');
};

$cases['Geneste mediamap behoudt opslagcontext'] = static function (string $root) use ($default): void {
    $info = $default->classifyRelative('photos/classes/tests');
    check($info['category'] === 'images' && $info['location'] === 'upload', 'Opslagcontext overschreven.');
};

$cases['Geneste privé- en back-upmappen behouden context'] = static function (string $root) use ($default, $hkl): void {
    check($default->classifyRelative('private/tests')['location'] === 'sensitive', 'Private-context verloren.');
    check($hkl->classifyRelative('hkl_gena_backup/templates')['category'] === 'backup', 'Backupcontext verloren.');
};

$cases['Geneste histories blijft gemengd'] = static function (string $root) use ($default): void {
    $info = $default->classifyRelative('histories/archive');
    check($info['category'] === 'history' && $info['location'] === 'mixed', 'Histories onterecht als pure opslag behandeld.');
};

$cases['Geneste resources zijn niet automatisch uploadmappen'] = static function (string $root) use ($default): void {
    $info = $default->classifyRelative('templates/template1/img');
    check($info['category'] === 'template' && $info['component'] === 'template1', 'Templatecomponent verloren.');
};

$cases['Extensiecomponent wordt correct bepaald'] = static function (string $root) use ($default): void {
    $info = $default->classifyRelative('extensions/example/includes');
    check($info['category'] === 'extension' && $info['component'] === 'example', 'Component ontbreekt.');
};

$cases['Onbekende bovenmap blijft onbekend ondanks bekende submap'] = static function (string $root) use ($default): void {
    $info = $default->classifyRelative('new-location/photos/tests');
    check(!$info['known'] && $info['category'] === 'unknown', 'Onbekende hoofdmap verhuld.');
};

$cases['Alleen hele mapnamen komen overeen'] = static function (string $root) use ($default): void {
    foreach (['photos2', 'mydocuments', 'private-old', 'modsx'] as $name) {
        check(!$default->classifyRelative($name)['known'], 'Gedeeltelijke match geaccepteerd.');
    }
};

$cases['Algemene runtime- en datamappen krijgen aparte context'] = static function (string $root) use ($default): void {
    foreach (['cache', 'tmp', 'temp', 'sessions'] as $name) {
        check($default->classifyRelative($name)['location'] === 'runtime', 'Runtimecontext ontbreekt.');
    }
    check($default->classifyRelative('gedcom')['category'] === 'gedcom', 'GEDCOM niet herkend.');
    check($default->classifyRelative('backup')['location'] === 'sensitive', 'Back-upcontext ontbreekt.');
};

$cases['Andere installaties kunnen expliciete eigen opslagmappen toevoegen'] = static function (string $root): void {
    $custom = new TNGDirectoryClassifier([
        'FamilyCollection' => ['category' => 'images', 'location' => 'upload', 'reason' => 'Lokale collectie.'],
    ]);
    $info = $custom->classifyRelative('familycollection/album');
    check($info['known'] && $info['origin'] === 'custom-profile' && $info['location'] === 'upload', 'Configuratie niet gebruikt.');
};

$cases['Ongeldige maatwerkdefinities worden afgewezen'] = static function (string $root): void {
    $valid = ['category' => 'images', 'location' => 'upload', 'reason' => 'Test.'];
    foreach (['photos', 'PHOTOS', '../outside', 'x/y', 'x\\y', 'C:x', '', '.', '..'] as $name) {
        rejects(static fn () => new TNGDirectoryClassifier([$name => $valid]));
    }
    rejects(static fn () => new TNGDirectoryClassifier(['custom' => ['category' => 'invalid', 'location' => 'upload', 'reason' => 'Test.']]));
    rejects(static fn () => new TNGDirectoryClassifier(['custom' => ['category' => 'images', 'location' => 'invalid', 'reason' => 'Test.']]));
    rejects(static fn () => new TNGDirectoryClassifier(['custom' => ['category' => 'images', 'location' => 'upload', 'reason' => '']]));
};

$cases['Absolute paden en padtraversal worden afgewezen'] = static function (string $root) use ($default): void {
    foreach (['/photos', 'C:/photos', 'D:photos', '\\\\server\\path', '../photos', 'photos/../classes', 'photos/./sub', 'photos//sub', "photos/\0bad"] as $path) {
        rejects(static fn () => $default->classifyRelative($path));
    }
};

$cases['Ongeldige of buiten-root gelegen fysieke map wordt afgewezen'] = static function (string $root) use ($default): void {
    rejects(static fn () => $default->classify($root, $root . '/missing'));
    $outside = dirname($root) . '/' . basename($root) . '-outside';
    mkdir($outside);
    rejects(static fn () => $default->classify($root, $outside));
};

$cases['Hoofdmapoverzicht bevat alleen root en de 23 directe mappen'] = static function (string $root) use ($hkl, $expected): void {
    foreach (array_keys($expected) as $name) {
        mkdir($root . '/' . $name);
    }
    mkdir($root . '/photos/nested');
    file_put_contents($root . '/ordinary.txt', 'inert fixture');
    $records = byPath($hkl->classifyTree($root, false));
    check(count($records) === 24, 'Onjuiste hoeveelheid hoofdmappen.');
    foreach (array_keys($expected) as $name) {
        check(isset($records[$name]) && $records[$name]['known'], 'Hoofdmap ontbreekt: ' . $name);
    }
    check(!isset($records['photos/nested']), 'Submap ten onrechte meegenomen.');
};

$cases['Recursieve inventaris behoudt onbekende en geneste mappen'] = static function (string $root) use ($hkl): void {
    mkdir($root . '/photos/deeper', 0777, true);
    mkdir($root . '/unknown/deeper', 0777, true);
    file_put_contents($root . '/photos/example.php', '<?php throw new RuntimeException("Never execute fixture");');
    $records = byPath($hkl->classifyTree($root));
    check(count($records) === 5, 'Recursieve inventaris onvolledig.');
    check($records['photos/deeper']['location'] === 'upload', 'Opslagcontext verloren.');
    check(!$records['unknown/deeper']['known'], 'Onbekende submap verhuld.');
    check(file_get_contents($root . '/photos/example.php') === '<?php throw new RuntimeException("Never execute fixture");', 'Fixture gewijzigd.');
};

$cases['Symbolische map naar buiten en binnen wordt niet gevolgd'] = static function (string $root) use ($default): void {
    $outside = dirname($root) . '/' . basename($root) . '-linktarget';
    mkdir($outside . '/outside-child', 0777, true);
    mkdir($root . '/photos/inside', 0777, true);
    if (!function_exists('symlink') || !@symlink($outside, $root . '/outside-link')) {
        throw new TNGDirectoryTestSkipped('Mapsymlinks niet beschikbaar op dit systeem.');
    }
    if (!@symlink($root . '/photos', $root . '/inside-link')) {
        throw new TNGDirectoryTestSkipped('Interne mapsymlink niet beschikbaar.');
    }
    $records = byPath($default->classifyTree($root));
    check($records['outside-link']['skipped'] && !$records['outside-link']['known'], 'Externe link niet gemeld.');
    check($records['inside-link']['skipped'] && !$records['inside-link']['known'], 'Interne link niet gemeld.');
    check(!isset($records['outside-link/outside-child']) && !isset($records['inside-link/inside']), 'Link gevolgd.');
    rejects(static fn () => $default->classify($root, $root . '/outside-link'));
    rejects(static fn () => $default->classify($root, $root . '/inside-link'));
};

$cases['Letterlijke Unix-backslash wordt niet als scheidingsteken behandeld'] = static function (string $root) use ($default): void {
    if (DIRECTORY_SEPARATOR !== '/') {
        throw new TNGDirectoryTestSkipped('Test alleen van toepassing op Unix-mapnamen.');
    }
    mkdir($root . '/photos\\unexpected');
    $records = byPath($default->classifyTree($root));
    check($records['photos\\unexpected']['skipped'], 'Een letterlijke backslash is genormaliseerd als padgrens.');
    rejects(static fn () => $default->classify($root, $root . '/photos\\unexpected'));
};

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-dirs-' . bin2hex(random_bytes(8));
mkdir($base);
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
        } catch (TNGDirectoryTestSkipped $ex) {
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

// Optional practical validation on a local backup. Use --hkl explicitly for
// the HKL directory profile. Only the root-level directories are inventoried.
if (isset($argv[1])) {
    try {
        if (isset($argv[2]) && $argv[2] !== '--hkl') {
            throw new InvalidArgumentException('Gebruik als tweede argument uitsluitend --hkl (optioneel).');
        }
        if (isset($argv[3])) {
            throw new InvalidArgumentException('Te veel argumenten.');
        }
        $profile = ($argv[2] ?? '') === '--hkl' ? $hkl : $default;
        $detected = (new TNGDetector())->detect($argv[1]);
        if (!$detected['recognized']) {
            throw new RuntimeException('De lokale map is niet als TNG herkend.');
        }
        $records = $profile->classifyTree($detected['root_path'], false);
        printf("\nTNG %s - hoofdmapclassificatie; profiel: %s\n", $detected['version'] ?? 'onbekend', isset($argv[2]) ? 'HKL' : 'standaard');
        printf("%-25s %-14s %-11s %-18s %s\n", 'Map', 'Categorie', 'Context', 'Herkomst', 'Status');
        $knownCount = $unknownCount = $skippedCount = 0;
        foreach ($records as $record) {
            if ($record['relative_path'] === '' && !$record['skipped']) {
                continue;
            }
            $status = $record['skipped'] ? 'OVERGESLAGEN' : ($record['known'] ? 'Bekend' : 'Onbekend');
            printf("%-25s %-14s %-11s %-18s %s\n",
                $record['relative_path'] === '' ? '(root)' : $record['relative_path'],
                $record['category'], $record['location'], $record['origin'], $status
            );
            if ($record['skipped']) {
                $skippedCount++;
                printf("  Reden: %s\n", $record['reason']);
            } elseif ($record['known']) {
                $knownCount++;
            } else {
                $unknownCount++;
            }
        }
        printf("\nHoofdmappen: %d bekend, %d onbekend, %d overgeslagen.\n", $knownCount, $unknownCount, $skippedCount);
        echo "Mapclassificatie is geen oordeel over veiligheid of malware.\n";
        exit($skippedCount > 0 ? 2 : 0);
    } catch (Throwable $ex) {
        fwrite(STDERR, $ex->getMessage() . PHP_EOL);
        exit(2);
    }
}
