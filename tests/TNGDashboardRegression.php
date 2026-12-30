<?php

declare(strict_types=1);

use HKL\Forensics\Http\Controllers\TNGDashboardController;
use HKL\Forensics\Modules\TNG\TNGScanStorage;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}
function reject(callable $fn): void
{
    try {
        $fn();
    } catch (RuntimeException | InvalidArgumentException $expected) {
        return;
    }
    throw new RuntimeException('Ongeldige aanvraag werd niet afgewezen.');
}
function removeFixture(string $path): void
{
    if (is_dir($path) && !is_link($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($path);
    } elseif (file_exists($path) || is_link($path)) {
        unlink($path);
    }
}
function completeScan(TNGDashboardController $controller, string $id): array
{
    for ($i = 0; $i < 100; ++$i) {
        $p = $controller->dispatch('batch', ['scan_id' => $id, 'batch_size' => 3])['progress'];
        if ($p['status'] === 'completed') return $p;
    }
    throw new RuntimeException('Testscan eindigt niet.');
}

$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-dashboard-' . bin2hex(random_bytes(6));
mkdir($root);
try {
    $source = $root . '/source';
    $storage = $root . '/storage';
    mkdir($source);
    mkdir($storage);
    mkdir($source . '/photos');
    foreach (['begin.php', 'genlib.php', 'getperson.php', 'pedigree.php'] as $name) {
        file_put_contents($source . '/' . $name, '<?php $example = 1;');
    }
    file_put_contents($source . '/version.php', '<?php $tng_version = "15.0.4";');
    file_put_contents($source . '/photos/example.php', '<?php $example = "PRIVATE-DASHBOARD-FIXTURE";');
    file_put_contents($source . '/photos/second.php', '<?php $example = 2;');

    $controller = new TNGDashboardController($storage);
    $id = 'HKL-TNG-20261230-053120-60dc2266af';
    $other = 'HKL-TNG-20261230-053121-60dc2266af';
    $req = ['scan_id' => $id, 'scan_path' => $source, 'use_hkl_profile' => true, 'include_hkl_iocs' => false];
    $local = ['REMOTE_ADDR' => '127.0.0.1', 'HTTP_HOST' => '127.0.0.1:8080', 'REQUEST_METHOD' => 'POST',
        'HTTP_X_HKL_LOCAL' => '1', 'CONTENT_TYPE' => 'application/json; charset=UTF-8',
        'HTTP_ORIGIN' => 'http://127.0.0.1:8080', 'HTTP_SEC_FETCH_SITE' => 'same-origin'];

    $tests = [
        'Lokale JSON POST geaccepteerd' => function () use ($local) {
            check(TNGDashboardController::isLocalJsonPost($local), 'Lokale aanvraag geweigerd.');
            check(TNGDashboardController::isLocal(['REMOTE_ADDR' => '::1', 'HTTP_HOST' => '[::1]:8080']), 'IPv6-loopback geweigerd.');
        },
        'Niet-lokale client geweigerd' => function () use ($local) {
            check(!TNGDashboardController::isLocalJsonPost(array_replace($local, ['REMOTE_ADDR' => '192.0.2.1'])), 'Remote client geaccepteerd.');
        },
        'Vreemde Host, Origin en Fetch-Site geweigerd' => function () use ($local) {
            foreach ([['HTTP_HOST' => 'example.invalid'], ['HTTP_ORIGIN' => 'https://example.invalid'],
                ['HTTP_SEC_FETCH_SITE' => 'cross-site']] as $change) {
                check(!TNGDashboardController::isLocalJsonPost(array_replace($local, $change)), 'Cross-origin aanvraag geaccepteerd.');
            }
        },
        'GET, preflight, formulieren en ontbrekende header geweigerd' => function () use ($local) {
            foreach ([['REQUEST_METHOD' => 'GET'], ['REQUEST_METHOD' => 'OPTIONS'],
                ['CONTENT_TYPE' => 'text/plain'], ['HTTP_X_HKL_LOCAL' => '']] as $change) {
                check(!TNGDashboardController::isLocalJsonPost(array_replace($local, $change)), 'Ongeldige aanvraag geaccepteerd.');
            }
        },
        'Onbekende actie, padtraversal en MediaWiki-ID geweigerd' => function () use ($controller, $id) {
            reject(fn () => $controller->dispatch('other', ['scan_id' => $id]));
            foreach (['../storage', 'HKL-20260716-1234', "HKL-TNG-20261230-053120-60dc2266af\n"] as $bad) {
                reject(fn () => $controller->dispatch('open', ['scan_id' => $bad]));
            }
        },
        'Ongeldige profieltypes, relatieve paden en URL geweigerd' => function () use ($controller, $req) {
            foreach ([['use_hkl_profile' => 'true'], ['include_hkl_iocs' => 1], ['scan_path' => 'genealogie'],
                ['scan_path' => 'https://example.invalid/'], ['scan_path' => 'php://filter']] as $bad) {
                reject(fn () => $controller->dispatch('start', array_replace($req, $bad)));
            }
        },
        'Start maakt slechts de padinventaris aan' => function () use ($controller, $req, $storage, $id) {
            $r = $controller->dispatch('start', $req);
            check($r['inventory']['total_files'] === 7 && $r['inventory']['status'] === 'completed', 'Inventaris onjuist.');
            check(!is_file($storage . '/scans/' . $id . '/risk-progress.json'), 'Risicoanalyse onverwacht gestart.');
            reject(fn () => $controller->dispatch('start', $req));
        },
        'Open initialiseert risicoanalyse met opgeslagen profiel' => function () use ($controller, $id) {
            $p = $controller->dispatch('open', ['scan_id' => $id])['progress'];
            check($p['map_profile'] === 'HKL' && $p['include_hkl_iocs'] === false && $p['version'] === '15.0.4', 'Profiel of versie onjuist.');
            check($p['processed_records'] === 0 && array_intersect_key($p, array_flip(['inventory_offset', 'findings_bytes', 'inventory_sha256'])) === [], 'Checkpointvelden of voortgang onjuist.');
        },
        'Profileigenschappen kunnen tijdens batch niet worden overschreven' => function () use ($controller, $id) {
            reject(fn () => $controller->dispatch('batch', ['scan_id' => $id, 'include_hkl_iocs' => true]));
            foreach ([0, 251, '100', true] as $bad) reject(fn () => $controller->dispatch('batch', ['scan_id' => $id, 'batch_size' => $bad]));
        },
        'Onderbroken batch behoudt zijn checkpoint bij heropenen' => function () use ($controller, $id) {
            $p = $controller->dispatch('batch', ['scan_id' => $id, 'batch_size' => 1])['progress'];
            $opened = $controller->dispatch('open', ['scan_id' => $id])['progress'];
            check($p['processed_records'] === 1 && $opened['processed_records'] === 1, 'Checkpoint niet behouden.');
            reject(fn () => $controller->dispatch('findings', ['scan_id' => $id]));
        },
        'Hervatten verwerkt alle records zonder dubbeltelling' => function () use ($controller, $id) {
            $p = completeScan($controller, $id);
            check($p['processed_records'] === 7 && $p['findings'] === 2, 'Risicotelling onjuist.');
            check($controller->dispatch('batch', ['scan_id' => $id])['progress']['findings'] === 2, 'Afgeronde batch dubbelgeteld.');
        },
        'Rapportpagina’s en filters komen overeen met telling' => function () use ($controller, $id) {
            $a = $controller->dispatch('findings', ['scan_id' => $id, 'limit' => 1])['page'];
            $b = $controller->dispatch('findings', ['scan_id' => $id, 'limit' => 1, 'offset' => 1])['page'];
            check($a['total'] === 2 && $a['has_more'] && !$b['has_more'] && $a['items'][0]['path'] !== $b['items'][0]['path'], 'Paginering inconsistent.');
            $severity = $a['items'][0]['severity'];
            $filtered = $controller->dispatch('findings', ['scan_id' => $id, 'severity' => $severity])['page'];
            check($filtered['total'] > 0 && count($filtered['items']) === $filtered['total'], 'Filter onjuist.');
            foreach ($filtered['items'] as $row) check($row['severity'] === $severity, 'Verkeerde ernst.');
            check(!str_contains(json_encode($filtered, JSON_THROW_ON_ERROR), 'PRIVATE-DASHBOARD-FIXTURE'), 'Bronwaarde in rapport.');
        },
        'Rapportlimieten en filters gevalideerd' => function () use ($controller, $id) {
            foreach ([['severity' => 'unknown'], ['limit' => 51], ['offset' => -1], ['offset' => '0']] as $bad) {
                reject(fn () => $controller->dispatch('findings', ['scan_id' => $id] + $bad));
            }
        },
        'Standaardprofiel en incidentindicator zijn onafhankelijk' => function () use ($controller, $other, $source) {
            $controller->dispatch('start', ['scan_id' => $other, 'scan_path' => $source, 'include_hkl_iocs' => true]);
            $p = $controller->dispatch('open', ['scan_id' => $other])['progress'];
            check($p['map_profile'] === 'standard' && $p['include_hkl_iocs'] === true, 'Instellingen onjuist.');
        },
        'Afgerond rapport blijft bereikbaar zonder originele bron' => function () use ($controller, $id, $source) {
            removeFixture($source);
            $r = $controller->dispatch('open', ['scan_id' => $id]);
            check($r['progress']['status'] === 'completed', 'Afgerond rapport onbereikbaar.');
            check($controller->dispatch('findings', ['scan_id' => $id])['page']['total'] === 2, 'Rapport niet beschikbaar.');
        },
        'TNG-endpoint wijst vervalst, niet-TNG manifest af' => function () use ($controller, $storage, $other) {
            $d = TNGScanStorage::scanDirectory($other, $storage);
            $manifest = TNGScanStorage::readJson($d, 'manifest.json');
            $manifest['platform'] = 'MediaWiki';
            TNGScanStorage::writeJson($d, 'manifest.json', $manifest);
            reject(fn () => $controller->dispatch('open', ['scan_id' => $other]));
        },
    ];

    $passed = 0;
    $failed = 0;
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
    removeFixture($root);
}
exit($failed === 0 ? 0 : 1);
