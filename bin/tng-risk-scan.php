<?php

declare(strict_types=1);

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Modules\TNG\BatchTNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGScanInventory;

// A local CLI tool only. Never deploy this utility to a live webroot.
if (PHP_SAPI !== 'cli') {
    exit(2);
}
require dirname(__DIR__) . '/vendor/autoload.php';

function printJson(array $data): void
{
    echo json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        | JSON_THROW_ON_ERROR), PHP_EOL;
}

function usage(): void
{
    echo "Gebruik:\n";
    $profileOptions = TNGDistributionPolicy::STANDARD_ONLY ? "" : " [--hkl] [--hkl-iocs]";
    echo "  php bin/tng-risk-scan.php start <lokale-TNG-map>{$profileOptions} [--batch-size=100] [--max-batches=1]\n";
    echo "  php bin/tng-risk-scan.php resume <scan-id> [--batch-size=100] [--max-batches=1]\n";
    echo "  php bin/tng-risk-scan.php status <scan-id>\n";
}

try {
    $action = $argv[1] ?? '';
    $argument = $argv[2] ?? '';
    if (!in_array($action, ['start', 'resume', 'status'], true) || $argument === '') {
        usage();
        exit(2);
    }
    $storage = dirname(__DIR__) . '/storage';
    // Existing project storage is required. Do not write anywhere in a target.
    $useHkl = false;
    $iocs = false;
    $batchSize = 100;
    $maxBatches = null;
    foreach (array_slice($argv, 3) as $option) {
        if ($action === 'start' && $option === '--hkl') {
            $useHkl = true;
        } elseif ($action === 'start' && $option === '--hkl-iocs') {
            $iocs = true;
        } elseif ($action !== 'status' && preg_match('/\A--batch-size=([1-9][0-9]{0,2})\z/D', $option, $m) === 1 && (int) $m[1] <= 250) {
            $batchSize = (int) $m[1];
        } elseif ($action !== 'status' && preg_match('/\A--max-batches=([1-9][0-9]{0,5})\z/D', $option, $m) === 1) {
            $maxBatches = (int) $m[1];
        } else {
            throw new InvalidArgumentException('Ongeldige optie voor dit commando.');
        }
    }
    TNGDistributionPolicy::requireOptions($useHkl, $iocs);
    $scanner = new BatchTNGRiskScanner();
    if ($action === 'start') {
        $id = 'HKL-TNG-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(5));
        echo 'Scan-ID: ', $id, PHP_EOL;
        echo "TNG-padinventaris aanmaken (alleen-lezen bron)...\n";
        $inventory = (new TNGScanInventory())->initialize($id, $argument, $storage, $useHkl, $iocs);
        printf("Inventaris gereed: %d bestanden.\n", $inventory['total_files']);
        $progress = $scanner->initialize($id, $storage);
    } else {
        $id = $argument;
        // If a run stopped after inventory creation, initialize is idempotent.
        $progress = $action === 'resume' ? $scanner->initialize($id, $storage) : $scanner->progress($id, $storage);
    }
    if ($action !== 'status') {
        $batches = 0;
        while ($progress['status'] !== 'completed' && ($maxBatches === null || $batches < $maxBatches)) {
            $progress = $scanner->processBatch($id, $storage, $batchSize);
            ++$batches;
            printf("Voortgang: %d/%d (%.2f%%), %d bevindingen, %d PHP onvolledig, %s verstreken.\n",
                $progress['processed_records'], $progress['total_records'], $progress['percentage'],
                $progress['findings'], $progress['php_incomplete'], $progress['elapsed_human']);
        }
    }
    $summary = $progress;
    unset($summary['inventory_offset'], $summary['findings_bytes'], $summary['inventory_sha256']);
    printJson($summary);
    echo PHP_EOL;
    echo "Rapport: storage/scans/", $id, "/risk-summary.json\n";
    echo "Alle bevindingen: storage/scans/", $id, "/findings.jsonl\n";
    if ($progress['status'] !== 'completed') {
        echo "Scan gepauzeerd. Hervat met: php -d memory_limit=128M bin/tng-risk-scan.php resume ", $id, PHP_EOL;
    } else {
        echo "\nRisicoanalyse afgerond; dit is geen schoonverklaring van de installatie.\n";
        echo "Bekijk de onvolledige, overgeslagen en steekproefsgewijs gecontroleerde aantallen.\n";
        if ($progress['incomplete_records'] > 0) {
            exit(3);
        }
        $coverage = $progress['inventory_coverage'];
        if ($coverage['skipped_links_or_aliases'] + $coverage['skipped_directories'] + $coverage['skipped_entries'] > 0) {
            exit(3);
        }
    }
} catch (Throwable $exception) {
    // All messages from the scan engine are bounded operational diagnostics;
    // avoid printing unexpected raw exception details or a stack trace.
    fwrite(STDERR, "HKL: TNG-scan kon niet worden afgerond. Controleer scan-ID, invoer, opslag en inventaris.\n");
    if ($exception instanceof InvalidArgumentException || $exception instanceof RuntimeException) {
        fwrite(STDERR, $exception->getMessage() . PHP_EOL);
    }
    exit(2);
}
