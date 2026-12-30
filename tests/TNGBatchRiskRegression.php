<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Modules\TNG\BatchTNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGScanInventory;
use HKL\Forensics\Modules\TNG\TNGScanStorage;
use HKL\Forensics\Modules\TNG\TNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGSpecificRiskDetector;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/fixtures/BinaryContainerFixtures.php';

final class BatchSkip extends RuntimeException {}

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
    } catch (RuntimeException | InvalidArgumentException | JsonException $expected) {
        return;
    }
    throw new RuntimeException('Ongeldige actie werd niet afgewezen.');
}

function put(string $root, string $relative, string $text): void
{
    $path = $root . '/' . $relative;
    if (!is_dir(dirname($path))) {
        mkdir(dirname($path), 0777, true);
    }
    if (file_put_contents($path, $text) === false) {
        throw new RuntimeException('Testbestand kon niet worden gemaakt.');
    }
}

function readJson(string $path): array
{
    return json_decode((string) file_get_contents($path), true, 64, JSON_THROW_ON_ERROR);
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
    if (is_dir($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($path);
    } elseif (is_file($path)) {
        unlink($path);
    }
}

function fixture(string $base): array
{
    $root = $base . '/source';
    $store = $base . '/storage';
    mkdir($root);
    mkdir($store);
    // Inert strings only. Target code is never executed by the scanner.
    foreach (['begin.php', 'genlib.php', 'getperson.php', 'pedigree.php', 'config.php'] as $name) {
        put($root, $name, '<?php $example = 1;');
    }
    put($root, 'version.php', '<?php $tng_version = "15.0.4";');
    put($root, 'photos/ordinary.jpg', "\xff\xd8\xff\x00fixture");
    put($root, 'photos/flag.php', '<?php $example = 1;');
    put($root, 'classes/strong.php', '<?php eval($_POST["fixture"]);');
    put($root, 'mods/sample.cfg', 'fixture: <?php $example = 1; ?>');
    put($root, 'private/settings.php', '<?php $example = "PRIVATE-TEST-VALUE-321";');
    put($root, 'photos/.htaccess', "Require all denied\n");
    return [$root, $store];
}

function initialize(string $base, bool $hkl = false, bool $iocs = false): array
{
    [$root, $store] = fixture($base);
    $id = 'HKL-TNG-fixture';
    $inventory = (new TNGScanInventory())->initialize($id, $root, $store, $hkl, $iocs);
    $directory = $store . '/scans/' . $id;
    return [$root, $store, $id, $directory, $inventory];
}

function finish(string $id, string $store, int $size = 3): array
{
    $scanner = new BatchTNGRiskScanner();
    $p = $scanner->initialize($id, $store);
    $iterations = 0;
    while ($p['status'] !== 'completed') {
        $old = $p['processed_records'];
        $p = $scanner->processBatch($id, $store, $size);
        check($p['processed_records'] > $old, 'Voortgang liep vast.');
        if (++$iterations > 100) {
            throw new RuntimeException('Testscan heeft te veel batches.');
        }
    }
    return $p;
}

function severityRank(string $level): int
{
    return array_search($level, ['critical', 'high', 'medium', 'low'], true);
}

$cases = [];
$cases['TNG-inventaris herkent versie, bewaart profiel en schrijft alleen relatieve paden'] = static function (string $base): void {
    [$root, $store, $id, $dir, $p] = initialize($base, true, true);
    check($p['total_files'] === 12 && $p['processed_files'] === 12 && $p['status'] === 'completed', 'Inventaris onjuist.');
    $m = readJson($dir . '/manifest.json');
    check($m['platform'] === 'TNG' && $m['version'] === '15.0.4' && $m['map_profile'] === 'HKL' && $m['include_hkl_iocs'], 'Manifestbeleid onjuist.');
    check(hash_file('sha256', $dir . '/inventory.jsonl') === $m['inventory_sha256'], 'Inventarishash onjuist.');
    $rows = file($dir . '/inventory.jsonl', FILE_IGNORE_NEW_LINES);
    check(count($rows) === 12, 'Inventarisregel ontbreekt.');
    foreach ($rows as $line) {
        $r = json_decode($line, true, 32, JSON_THROW_ON_ERROR);
        check(!isset($r['absolute_path']) && !str_contains($r['relative_path'], ':'), 'Absoluut bronpad in record.');
    }
};
$cases['Niet-TNG bron levert geen scanmap op'] = static function (string $base): void {
    $root = $base . '/source'; $storage = $base . '/storage'; mkdir($root); mkdir($storage);
    rejects(static fn () => (new TNGScanInventory())->initialize('invalid', $root, $storage));
    check(!is_dir($storage . '/scans'), 'Scanopslag gemaakt bij ongeldige bron.');
};
$cases['Opslag binnen de TNG-bron wordt vóór elke uitvoer afgewezen'] = static function (string $base): void {
    [$root, $store] = fixture($base);
    mkdir($root . '/nested-store');
    rejects(static fn () => (new TNGScanInventory())->initialize('invalid', $root, $root . '/nested-store'));
    check(!is_dir($root . '/nested-store/scans'), 'In bronboom geschreven.');
};
$cases['Ongeldig of traverserend scan-ID wordt niet stilzwijgend gecorrigeerd'] = static function (string $base): void {
    [$root, $store] = fixture($base);
    foreach (['', '../unsafe', 'a/b', 'a\\b', 'a:b', '.hidden'] as $id) {
        rejects(static fn () => (new TNGScanInventory())->initialize($id, $root, $store));
    }
    check(!is_dir($store . '/scans'), 'Ongeldige scan-ID heeft opslag aangemaakt.');
};
$cases['Bestaande scanmap wordt niet overschreven'] = static function (string $base): void {
    [$root, $store, $id, $dir] = initialize($base);
    $previous = file_get_contents($dir . '/inventory.jsonl');
    rejects(static fn () => (new TNGScanInventory())->initialize($id, $root, $store));
    check($previous === file_get_contents($dir . '/inventory.jsonl'), 'Inventaris overschreven.');
};
$cases['Risico-initialisatie is idempotent en start op nul'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $scanner = new BatchTNGRiskScanner();
    $p = $scanner->initialize($id, $store);
    check($p['status'] === 'pending' && $p['total_records'] === 12 && $p['processed_records'] === 0, 'Startstatus onjuist.');
    check($p === $scanner->initialize($id, $store), 'Herinitialisatie veranderde checkpoint.');
    check(file_get_contents($dir . '/findings.jsonl') === '', 'Bevindingen niet leeg bij start.');
};
$cases['Batchgrootte is begrensd en bytepositie groeit'] = static function (string $base): void {
    [, $store, $id] = initialize($base);
    $scanner = new BatchTNGRiskScanner(); $scanner->initialize($id, $store);
    $a = $scanner->processBatch($id, $store, 1);
    $b = $scanner->processBatch($id, $store, 2);
    check($a['processed_records'] === 1 && $b['processed_records'] === 3 && $b['inventory_offset'] > $a['inventory_offset'], 'Batchcheckpoint onjuist.');
    check($b['status'] === 'running' && $b['percentage'] === 25.0, 'Voortgang onjuist.');
};
$cases['Hervatten met nieuwe scanner behoudt reeds verwerkt werk en profiel'] = static function (string $base): void {
    [, $store, $id] = initialize($base, true, false);
    $scanner = new BatchTNGRiskScanner(); $scanner->initialize($id, $store);
    $a = $scanner->processBatch($id, $store, 2);
    unset($scanner);
    $b = (new BatchTNGRiskScanner())->initialize($id, $store);
    check($b === $a && $b['map_profile'] === 'HKL' && !$b['include_hkl_iocs'], 'Hervatten wijzigde checkpoint of profiel.');
    $done = finish($id, $store);
    check($done['processed_records'] === 12 && $done['status'] === 'completed', 'Hervatte scan niet voltooid.');
};
$cases['Risicobatch heeft dezelfde bevindingen en tellingen als directe TNG-analyse'] = static function (string $base): void {
    [$root, $store, $id, $dir] = initialize($base);
    $direct = new TNGRiskScanner($root);
    $expected = [];
    $php = 0; $incomplete = 0;
    foreach (file($dir . '/inventory.jsonl', FILE_IGNORE_NEW_LINES) as $line) {
        $r = $direct->analyseRecord(json_decode($line, true, 32, JSON_THROW_ON_ERROR));
        $php += $r['php_status'] === 'complete' ? 1 : 0;
        $incomplete += $r['php_status'] === 'incomplete' ? 1 : 0;
        foreach ($r['findings'] as $finding) {
            $expected[$finding['path']] = $finding;
        }
    }
    $p = finish($id, $store);
    $actual = [];
    foreach ((new BatchTNGRiskScanner())->findings($id, $store) as $row) {
        $actual[$row['path']] = $row;
    }
    ksort($expected); ksort($actual);
    check($actual === $expected && $p['findings'] === count($expected), 'Bevindingen of onderliggende evidence wijken af.');
    check($p['php_complete'] === $php && $p['php_incomplete'] === $incomplete, 'PHP-dekking wijkt af.');
};
$cases['Afgeronde status en JSONL zijn onderling consistent'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $p = finish($id, $store);
    $r = readJson($dir . '/risk-summary.json');
    check($p['status'] === 'completed' && $p['percentage'] === 100 && $p['remaining_human'] === '00:00', 'Eindstatus onjuist.');
    check($p['findings'] === array_sum($r['by_severity']) && count(file($dir . '/findings.jsonl')) === $p['findings'], 'Aantallen onjuist.');
    clearstatcache(true, $dir . '/findings.jsonl');
    check(filesize($dir . '/findings.jsonl') === $p['findings_bytes'], 'Bevindingenoffset onjuist.');
    check($p['php_candidates'] + $p['php_not_candidate'] === $p['total_records'], 'PHP-dekking inconsistent.');
};
$cases['Meerdere herhalingen na afronding veranderen geen rij of teller'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $p = finish($id, $store);
    $rows = file_get_contents($dir . '/findings.jsonl');
    $scanner = new BatchTNGRiskScanner();
    check($p === $scanner->processBatch($id, $store, 100) && $p === $scanner->initialize($id, $store), 'Afgeronde scan gewijzigd.');
    check($rows === file_get_contents($dir . '/findings.jsonl'), 'Afgeronde bevindingen gewijzigd.');
};
$cases['Onvoltooide append-staart wordt hersteld zonder verlies van eerder gecommitteerde rijen'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $scanner = new BatchTNGRiskScanner(); $p = $scanner->initialize($id, $store);
    while ($p['findings'] === 0 && $p['status'] !== 'completed') {
        $p = $scanner->processBatch($id, $store, 1);
    }
    check($p['findings'] > 0, 'Fixture levert geen gecommitteerde bevinding.');
    $original = file_get_contents($dir . '/findings.jsonl');
    file_put_contents($dir . '/findings.jsonl', '{"uncommitted":', FILE_APPEND);
    $after = (new BatchTNGRiskScanner())->initialize($id, $store);
    check($after === $p && file_get_contents($dir . '/findings.jsonl') === $original, 'Onvoltooide staart niet correct hersteld.');
    $done = finish($id, $store);
    $paths = array_column((new BatchTNGRiskScanner())->findings($id, $store), 'path');
    check(count($paths) === count(array_unique($paths)) && count($paths) === $done['findings'], 'Dubbele bevinding na hervatting.');
};
$cases['Ontbrekend gecommitteerd rapportprefix wordt niet stilzwijgend gereconstrueerd'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $done = finish($id, $store);
    check($done['findings_bytes'] > 0, 'Fixture mist bevindingen.');
    file_put_contents($dir . '/findings.jsonl', '');
    rejects(static fn () => (new BatchTNGRiskScanner())->progress($id, $store));
};
$cases['Gewijzigde inventaris met gelijk aantal bytes wordt geweigerd'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $scanner = new BatchTNGRiskScanner(); $scanner->initialize($id, $store);
    $data = file_get_contents($dir . '/inventory.jsonl');
    $changed = str_replace('begin.php', 'begim.php', $data);
    check(strlen($changed) === strlen($data) && $changed !== $data, 'Testmutatie onjuist.');
    file_put_contents($dir . '/inventory.jsonl', $changed);
    rejects(static fn () => $scanner->processBatch($id, $store, 1));
    check(readJson($dir . '/risk-progress.json')['processed_records'] === 0, 'Checkpoint schoof op na corruptie.');
};
$cases['Ongeldige JSONL-regel wordt zelfs bij aangepast manifest niet overgeslagen'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    file_put_contents($dir . '/inventory.jsonl', "\n", FILE_APPEND);
    clearstatcache(true, $dir . '/inventory.jsonl');
    $manifest = readJson($dir . '/manifest.json');
    $manifest['inventory_bytes'] = filesize($dir . '/inventory.jsonl');
    $manifest['inventory_sha256'] = hash_file('sha256', $dir . '/inventory.jsonl');
    file_put_contents($dir . '/manifest.json', json_encode($manifest, JSON_THROW_ON_ERROR));
    rejects(static fn () => (new BatchTNGRiskScanner())->initialize($id, $store));
    check(!file_exists($dir . '/risk-progress.json'), 'Ongeldige inventaris als geldig gestart.');
};
$cases['Ontbrekende inventarisstatus verhindert de start'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    unlink($dir . '/progress.json');
    rejects(static fn () => (new BatchTNGRiskScanner())->initialize($id, $store));
};
$cases['MediaWiki-manifest wordt niet aangezien voor een TNG-inventaris'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $manifest = readJson($dir . '/manifest.json'); $manifest['platform'] = 'MediaWiki';
    file_put_contents($dir . '/manifest.json', json_encode($manifest, JSON_THROW_ON_ERROR));
    rejects(static fn () => (new BatchTNGRiskScanner())->initialize($id, $store));
};
$cases['Verdwenen bronbestand wordt als onvolledige bevinding geteld'] = static function (string $base): void {
    [$root, $store, $id] = initialize($base);
    unlink($root . '/photos/flag.php');
    $p = finish($id, $store);
    check($p['unavailable_files'] === 1 && $p['failed_records'] === 1 && $p['php_incomplete'] === 1
        && $p['coverage_status'] === 'limited', 'Verdwenen bron verborgen.');
};
$cases['Steekproefsgewijs onderzocht bestand geeft geen onbeperkte dekkingsclaim'] = static function (string $base): void {
    [$root, $store] = fixture($base);
    put($root, 'photos/large.dat', str_repeat('x', 70000));
    $id = 'HKL-TNG-sampled';
    (new TNGScanInventory())->initialize($id, $root, $store);
    $p = finish($id, $store);
    check($p['probe_sampled'] === 1 && $p['php_incomplete'] === 0 && $p['coverage_status'] === 'limited', 'Steekproef niet zichtbaar.');
};
$cases['Te groot PHP-bestand blijft onvolledig en de batch loopt door'] = static function (string $base): void {
    [$root, $store] = fixture($base);
    put($root, 'classes/large.php', '<?php /* inert */');
    $handle = fopen($root . '/classes/large.php', 'c+b');
    check(is_resource($handle), 'Fixture kon niet worden geopend.');
    try {
        check(ftruncate($handle, PhpAnalysisLimits::MAX_SOURCE_BYTES + 1), 'Fixture kon niet worden vergroot.');
    } finally {
        fclose($handle);
    }
    $id = 'HKL-TNG-incomplete';
    (new TNGScanInventory())->initialize($id, $root, $store);
    $p = finish($id, $store);
    check($p['total_records'] === 13 && $p['processed_records'] === 13 && $p['php_incomplete'] === 1
        && $p['incomplete_records'] === 1 && $p['coverage_status'] === 'limited', 'Onvolledige PHP-analyse verborgen.');
};
$cases['Oude onafgeronde detectieversie wordt zonder overschrijven geweigerd'] = static function (string $base): void {
    [, $store, $id, $directory] = initialize($base);
    $directory = TNGScanStorage::scanDirectory($id, $store);
    $scanner = new BatchTNGRiskScanner();
    $scanner->initialize($id, $store);
    $p = $scanner->processBatch($id, $store, 1);
    check($p['status'] !== 'completed', 'Fixture onverwacht voltooid.');
    unset($p['detection_revision']);
    TNGScanStorage::writeJson($directory, BatchTNGRiskScanner::PROGRESS, $p);
    $progressPath = $directory . '/' . BatchTNGRiskScanner::PROGRESS;
    $before = file_get_contents($progressPath);
    $findingPath = $directory . '/' . BatchTNGRiskScanner::FINDINGS;
    $rows = file_get_contents($findingPath);
    rejects(static fn () => $scanner->processBatch($id, $store, 1));
    check(file_get_contents($progressPath) === $before && file_get_contents($findingPath) === $rows,
        'Oude gegevens gewijzigd.');
};
$cases['Oud afgerond rapport blijft leesbaar zonder heranalyse'] = static function (string $base): void {
    [, $store, $id, $directory] = initialize($base);
    $directory = TNGScanStorage::scanDirectory($id, $store);
    $p = finish($id, $store);
    unset($p['detection_revision']);
    TNGScanStorage::writeJson($directory, BatchTNGRiskScanner::PROGRESS, $p);
    $scanner = new BatchTNGRiskScanner();
    check($scanner->progress($id, $store)['status'] === 'completed'
        && count($scanner->findings($id, $store)) === $p['findings'], 'Historisch rapport onleesbaar.');
};
$cases['Binaire marker- en fragmentcontext blijven in batchstatistiek zichtbaar'] = static function (string $base): void {
    [$root, $store] = fixture($base);
    put($root, 'photos/random.png', BinaryContainerFixtures::png("\x00<?=\x00\xff"));
    $id = 'HKL-TNG-context';
    (new TNGScanInventory())->initialize($id, $root, $store);
    $p = finish($id, $store);
    check(($p['marker_contexts']['ambiguous-image-bytes'] ?? 0) === 1
        && ($p['marker_contexts']['expected-fragment'] ?? 0) === 1
        && ($p['binary_marker_quality']['ambiguous'] ?? 0) === 1, 'Kalibratiestatistieken verloren.');
};
$cases['Rapportpaginering is begrensd, op ernst geordend en telt correct'] = static function (string $base): void {
    [, $store, $id] = initialize($base);
    $p = finish($id, $store);
    $scanner = new BatchTNGRiskScanner();
    $all = $scanner->findings($id, $store);
    check(count($all) >= 3, 'Te weinig fixturebevindingen.');
    $page1 = $scanner->findingsPage($id, $store, null, 2, 0);
    $page2 = $scanner->findingsPage($id, $store, null, 2, 2);
    check($page1['items'] === array_slice($all, 0, 2) && $page2['items'] === array_slice($all, 2, 2), 'Paginering onjuist.');
    check($page1['has_more'] && $page1['total'] === $p['findings'], 'Paginatelling onjuist.');
    for ($i = 1; $i < count($all); ++$i) {
        check(severityRank($all[$i - 1]['severity']) <= severityRank($all[$i]['severity']), 'Ernstsortering onjuist.');
    }
    $high = $scanner->findingsPage($id, $store, 'high', 10);
    check($high['total'] === $p['high'] && count($high['items']) === $p['high'], 'Ernstfilter onjuist.');
    $empty = $scanner->findingsPage($id, $store, null, 10, 100000);
    check($empty['items'] === [] && !$empty['has_more'], 'Pagina na einde onjuist.');
    rejects(static fn () => $scanner->findingsPage($id, $store, 'unknown'));
};
$cases['Ontbrekende afgeleide samenvatting wordt vanuit checkpoint hersteld'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $p = finish($id, $store);
    unlink($dir . '/risk-summary.json');
    $after = (new BatchTNGRiskScanner())->progress($id, $store);
    check($after === $p && readJson($dir . '/risk-summary.json')['findings'] === $p['findings'], 'Samenvatting niet hersteld.');
};
$cases['Afgerond rapport blijft leesbaar zonder aangesloten bronmap'] = static function (string $base): void {
    [$root, $store, $id] = initialize($base);
    $p = finish($id, $store);
    rename($root, $base . '/disconnected-source');
    $scanner = new BatchTNGRiskScanner();
    check($scanner->progress($id, $store) === $p && count($scanner->findings($id, $store)) === $p['findings'], 'Historisch rapport onleesbaar.');
};
$cases['Aparte scan kan niet tegelijk door twee batchaanroepen worden verwerkt'] = static function (string $base): void {
    [, $store, $id, $dir] = initialize($base);
    $scanner = new BatchTNGRiskScanner(); $scanner->initialize($id, $store);
    $lock = fopen($dir . '/.tng-risk.lock', 'c+b');
    check(is_resource($lock) && flock($lock, LOCK_EX | LOCK_NB), 'Testlock niet beschikbaar.');
    try {
        rejects(static fn () => $scanner->processBatch($id, $store, 1));
    } finally {
        flock($lock, LOCK_UN); fclose($lock);
    }
    check($scanner->progress($id, $store)['processed_records'] === 0, 'Batch verwerkt terwijl lock bezet was.');
};
$cases['Bestandslink naar buiten wordt niet geïnspecteerd'] = static function (string $base): void {
    [$root, $store] = fixture($base);
    put($base, 'outside.php', '<?php eval($_POST["fixture"]);');
    if (!function_exists('symlink') || !@symlink($base . '/outside.php', $root . '/photos/alias.php')) {
        throw new BatchSkip('Symbolische bestanden niet beschikbaar.');
    }
    $id = 'HKL-TNG-alias';
    $inventory = (new TNGScanInventory())->initialize($id, $root, $store);
    check($inventory['statistics']['skipped_links_or_aliases'] === 1 && $inventory['total_files'] === 12, 'Link opgenomen in inventaris.');
    $p = finish($id, $store);
    check($p['coverage_status'] === 'limited', 'Overgeslagen link niet zichtbaar.');
};
$cases['Scanbron wordt niet gewijzigd en ruwe configuratiewaarden worden niet opgeslagen'] = static function (string $base): void {
    [$root, $store, $id, $dir] = initialize($base);
    $before = hash_file('sha256', $root . '/private/settings.php');
    finish($id, $store);
    check($before === hash_file('sha256', $root . '/private/settings.php'), 'Bron gewijzigd.');
    foreach (['manifest.json', 'inventory.jsonl', 'risk-progress.json', 'findings.jsonl', 'risk-summary.json'] as $name) {
        check(!str_contains((string) file_get_contents($dir . '/' . $name), 'PRIVATE-TEST-VALUE-321'), 'Ruwe configuratiewaarde in rapport.');
    }
};

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-batch-' . bin2hex(random_bytes(8));
mkdir($base);
$passed = $skipped = $failed = 0;
try {
    foreach ($cases as $name => $case) {
        $directory = $base . '/case-' . ($passed + $skipped + $failed);
        mkdir($directory);
        try {
            $case($directory);
            ++$passed;
            echo "[OK] {$name}\n";
        } catch (BatchSkip $exception) {
            ++$skipped;
            echo "[SKIP] {$name}: {$exception->getMessage()}\n";
        } catch (Throwable $exception) {
            ++$failed;
            echo "[FAIL] {$name}: {$exception->getMessage()}\n";
        }
    }
} finally {
    removeFixture($base);
}
printf("\n%d/%d tests geslaagd; %d overgeslagen; %d mislukt.\n", $passed, count($cases), $skipped, $failed);
exit($failed === 0 ? 0 : 1);
