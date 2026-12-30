<?php

declare(strict_types=1);

use HKL\Forensics\Core\Inventory\BatchFileInventory;
use HKL\Forensics\Core\Metadata\MetadataEngine;
use HKL\Forensics\Core\Performance\ScanPerformanceReport;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}
function reject(callable $fn): void
{
    try { $fn(); } catch (RuntimeException | InvalidArgumentException $expected) { return; }
    throw new RuntimeException('Ongeldige vergelijking geaccepteerd.');
}
function removeFixture(string $p): void
{
    if (is_dir($p) && !is_link($p)) {
        foreach (new FilesystemIterator($p, FilesystemIterator::SKIP_DOTS) as $entry) removeFixture($entry->getPathname());
        rmdir($p);
    } elseif (file_exists($p) || is_link($p)) unlink($p);
}
function saveJson(string $p, array $data): void
{
    file_put_contents($p, json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION));
}
function loadJson(string $p): array
{
    return json_decode((string) file_get_contents($p), true, 512, JSON_THROW_ON_ERROR);
}
function finishInventory(BatchFileInventory $engine, string $id, string $storage, int $size = 3): array
{
    for ($i = 0; $i < 100; ++$i) {
        $p = $engine->processBatch($id, $storage, $size);
        if ($p['status'] === 'completed') return $p;
    }
    throw new RuntimeException('Fixture-inventaris niet afgerond.');
}
function fixtureRisk(string $dir, string $id, int $count, array $extra = []): void
{
    $risk = array_replace([
        'scan_id' => $id, 'status' => 'completed', 'processed_records' => $count,
        'total_records' => $count, 'failed_records' => 0,
        'findings' => 2, 'critical' => 0, 'high' => 1, 'medium' => 0, 'low' => 1,
        'started_at' => '2026-12-30T06:00:00+00:00', 'completed_at' => '2026-12-30T06:01:00+00:00',
    ], $extra);
    saveJson($dir . '/risk-progress.json', $risk);
    file_put_contents($dir . '/findings.jsonl',
        "{\"path\":\"sample.php\",\"severity\":\"high\",\"score\":80}\n" .
        "{\"path\":\"data.txt\",\"severity\":\"low\",\"score\":25}\n");
}

$base = sys_get_temp_dir() . '/hkl-perf-' . bin2hex(random_bytes(6));
mkdir($base);
$passed = 0;
$failed = 0;
try {
    $source = $base . '/source';
    $storage = $base . '/storage';
    mkdir($source);
    mkdir($storage);
    mkdir($source . '/images');
    $fixtures = [
        'sample.php' => '<?php $example = 1;',
        'data.txt' => "text data\n",
        'empty' => '',
        'images/photo.jpg' => "\xff\xd8\xff\x00fixture",
        'images/wrong.jpg' => '<?php echo "example";',
        'script.js' => 'const n = 1;',
        'binary.dat' => "\0\x01\x02\xff\x99",
        'data.json' => '{"text":1}',
    ];
    foreach ($fixtures as $name => $contents) file_put_contents($source . '/' . $name, $contents);
    $old = 'HKL-perf-before';
    $new = 'HKL-perf-after';
    $legacy = new MetadataEngine(false);
    $fast = new MetadataEngine();
    $report = new ScanPerformanceReport($storage);
    $beforeDir = $storage . '/scans/' . $old;
    $afterDir = $storage . '/scans/' . $new;
    $count = count($fixtures);

    $tests = [
        'MIME-hergebruik levert identieke metadata voor diverse inhoud en extensies' => function () use ($legacy, $fast, $fixtures, $source) {
            foreach (array_keys($fixtures) as $name) {
                check($legacy->analyze($source . '/' . $name) === $fast->analyze($source . '/' . $name), 'Metadata wijkt af: ' . $name);
            }
        },
        'MIME-resultaat wordt niet per bestandsnaam gecachet' => function () use ($source, $legacy, $fast) {
            $p = $source . '/temporary.dat';
            try {
                file_put_contents($p, "plain text\n");
                check($fast->analyze($p)['mime'] === $legacy->analyze($p)['mime'], 'Eerste inhoud wijkt af.');
                file_put_contents($p, "\0\xff\x01\0\x80");
                check($fast->analyze($p)['mime'] === $legacy->analyze($p)['mime'], 'Gewijzigde inhoud verkeerd gecachet.');
            } finally { unlink($p); }
        },
        'Finfo-fallback bij ontbrekende MIME-detectie behoudt oud resultaat' => function () use ($legacy, $fast, $source) {
            $expected = function_exists('mime_content_type') ? @mime_content_type($source . '/data.txt') : false;
            check($legacy->analyze($source . '/data.txt')['mime'] === ($expected !== false ? $expected : 'unknown'), 'Legacy route wijkt af.');
            check($fast->analyze($source . '/data.txt')['mime'] === ($expected !== false ? $expected : 'unknown'), 'Nieuwe route wijkt af.');
        },
        'Oude MIME-route levert volledige inventaris in batches' => function () use ($old, $legacy, $source, $storage, $count) {
            $scan = new BatchFileInventory(metadataEngine: $legacy);
            $scan->initialize($old, $source, $storage);
            $p = finishInventory($scan, $old, $storage);
            check($p['processed_files'] === $count && $p['failed_files'] === 0, 'Oude route niet volledig.');
        },
        'Zeer krappe tijdgrens stopt uitsluitend tussen volledige records' => function () use ($fast, $new, $source, $storage, $count) {
            $scan = new BatchFileInventory(metadataEngine: $fast, targetBatchMs: 0);
            $scan->initialize($new, $source, $storage);
            $p = $scan->processBatch($new, $storage, 250);
            check($p['processed_files'] === 1 && $p['performance']['last_batch_records'] === 1, 'Tijdgrens overslaat of herhaalt bestand.');
            $p = finishInventory($scan, $new, $storage, 250);
            check($p['processed_files'] === $count && $p['performance']['observed_records'] === $count
                && $p['performance']['batch_count'] === $count, 'Batchtijdgrens levert onvolledige inventory.');
        },
        'Inventarisrecords en volledige SHA-256 zijn identiek' => function () use ($beforeDir, $afterDir, $fixtures) {
            $a = file($beforeDir . '/inventory.jsonl', FILE_IGNORE_NEW_LINES);
            $b = file($afterDir . '/inventory.jsonl', FILE_IGNORE_NEW_LINES);
            check($a === $b && count($a) === count($fixtures), 'Inventaris verschilt.');
            foreach ($b as $line) {
                $row = json_decode($line, true, 64, JSON_THROW_ON_ERROR);
                check($row['hashes']['sha256'] === hash('sha256', $fixtures[$row['relative_path']]), 'Hash niet volledig.');
            }
        },
        'Meetvelden zijn cumulatief en veranderen niet bij voltooide batch' => function () use ($storage, $new, $count) {
            $scan = new BatchFileInventory();
            $p = $scan->progress($new, $storage);
            $t = $p['performance'];
            foreach (['collection_ms', 'initialize_ms', 'manifest_read_ms', 'progress_read_ms', 'classification_ms', 'metadata_ms', 'sha256_ms', 'inventory_write_ms', 'batch_compute_ms'] as $key) {
                check(is_numeric($t[$key]) && $t[$key] >= 0, 'Ongeldige meting: ' . $key);
            }
            check($t['observed_records'] === $count && $t['peak_memory_bytes'] > 0, 'Verkeerde dekking.');
            check($p === $scan->processBatch($new, $storage, 250), 'Voltooide scan gewijzigd.');
        },
        'Oud checkpoint zonder timing blijft verwerkbaar en krijgt gedeeltelijke meetdekking' => function () use ($storage, $source, $count) {
            $id = 'HKL-perf-legacy-progress';
            $scan = new BatchFileInventory();
            $scan->initialize($id, $source, $storage);
            $p = $scan->processBatch($id, $storage, 1);
            unset($p['performance']);
            saveJson($storage . '/scans/' . $id . '/progress.json', $p);
            $end = finishInventory($scan, $id, $storage);
            check($end['performance']['observed_from_processed_files'] === 1
                && $end['performance']['observed_records'] === $count - 1
                && $end['performance']['collection_ms'] === null, 'Historische tijden bijverzonnen.');
        },
        'Ontbrekend bestand blijft expliciet als mislukte rij geteld' => function () use ($source, $storage) {
            $p = $source . '/remove-before-analysis.txt';
            file_put_contents($p, 'fixture');
            $id = 'HKL-perf-missing';
            $scan = new BatchFileInventory();
            $scan->initialize($id, $source, $storage);
            unlink($p);
            $end = finishInventory($scan, $id, $storage);
            check($end['failed_files'] === 1 && $end['processed_files'] === $end['total_files'], 'Mislukte rij niet geteld.');
            $rows = $scan->inventory($id, $storage);
            check(count(array_filter($rows, fn ($row) => $row['status'] === 'failed')) === 1, 'Mislukte rij ontbreekt.');
        },
        'Vergelijking zonder afgeronde risicoanalyse wordt geweigerd' => function () use ($report, $old, $new) {
            reject(fn () => $report->compare($old, $new));
        },
        'Rapportvergelijking bevestigt dezelfde hashes, records en bevindingen' => function () use ($report, $beforeDir, $afterDir, $old, $new, $count) {
            fixtureRisk($beforeDir, $old, $count);
            fixtureRisk($afterDir, $new, $count);
            $r = $report->compare($old, $new);
            check($r['all_applicable_checks_pass'] && $r['checks']['same_per_file_sha256'] === true, 'Gelijke resultaten onterecht verschillend.');
        },
        'Volgorde van JSONL en objectvelden beïnvloedt gelijkheid niet' => function () use ($report, $old, $new, $afterDir) {
            file_put_contents($afterDir . '/findings.jsonl',
                "{\"score\":25,\"severity\":\"low\",\"path\":\"data.txt\"}\n" .
                "{\"score\":80,\"path\":\"sample.php\",\"severity\":\"high\"}\n");
            check($report->compare($old, $new)['all_applicable_checks_pass'], 'Volgorde beïnvloedt vergelijking.');
        },
        'Gelijke totaalcijfers met andere score worden niet als identiek aangemerkt' => function () use ($report, $old, $new, $afterDir, $count) {
            $p = $afterDir . '/findings.jsonl';
            file_put_contents($p, str_replace('"score":80', '"score":81', file_get_contents($p)));
            $result = $report->compare($old, $new);
            check(!$result['all_applicable_checks_pass'] && !$result['checks']['all_finding_records_identical']
                && $result['checks']['risk_severity_totals_identical'], 'Gewijzigde score genegeerd.');
            fixtureRisk($afterDir, $new, $count);
        },
        'Dubbele inventarisrij wordt ontdekt ondanks gelijk checkpoint' => function () use ($report, $old, $new, $afterDir) {
            $p = $afterDir . '/inventory.jsonl';
            $original = file_get_contents($p);
            $first = file($p)[0];
            try {
                file_put_contents($p, $original . $first);
                $r = $report->compare($old, $new);
                check(!$r['checks']['no_duplicate_inventory_paths'] && !$r['checks']['record_counts_match_checkpoints'], 'Dubbele rij niet gedetecteerd.');
            } finally { file_put_contents($p, $original); }
        },
        'TNG-padrapport claimt geen bronhashdekking' => function () use ($report, $storage) {
            foreach (['HKL-TNG-fixture-a', 'HKL-TNG-fixture-b'] as $id) {
                $dir = $storage . '/scans/' . $id;
                mkdir($dir);
                saveJson($dir . '/progress.json', ['scan_id' => $id, 'platform' => 'TNG', 'inventory_kind' => 'tng-path-inventory-v1',
                    'status' => 'completed', 'total_files' => 2, 'processed_files' => 2, 'failed_files' => 0]);
                file_put_contents($dir . '/inventory.jsonl', "{\"relative_path\":\"sample.php\",\"status\":\"processed\"}\n{\"relative_path\":\"data.txt\",\"status\":\"processed\"}\n");
                fixtureRisk($dir, $id, 2, ['map_profile' => 'HKL', 'include_hkl_iocs' => false, 'version' => '15.0.4',
                    'active_seconds' => 1.5, 'probe_sampled' => 1, 'coverage_status' => 'limited']);
            }
            $r = $report->compare('HKL-TNG-fixture-a', 'HKL-TNG-fixture-b');
            check($r['all_applicable_checks_pass'] && $r['checks']['same_per_file_sha256'] === null, 'Onterechte hashclaim.');
            check($r['after']['risk_active_seconds'] === 1.5, 'Actieve TNG-duur ontbreekt.');
            reject(fn () => $report->compare('HKL-TNG-fixture-a', 'HKL-perf-after'));
        },
        'Geen bronpad of bestandstekst in samenvatting en geen padtraversal' => function () use ($report, $old, $source) {
            $s = json_encode($report->summary($old), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            check(!str_contains($s, $source), 'Bronpad in rapport.');
            reject(fn () => $report->summary('../source'));
        },
    ];

    foreach ($tests as $name => $test) {
        try {
            $test();
            echo "[OK] $name\n";
            ++$passed;
        } catch (Throwable $e) {
            echo "[FAIL] $name: ", $e->getMessage(), "\n";
            ++$failed;
        }
    }
    echo "\n$passed/", count($tests), " tests geslaagd; $failed mislukt.\n";
} finally {
    removeFixture($base);
}
exit($failed === 0 ? 0 : 1);
