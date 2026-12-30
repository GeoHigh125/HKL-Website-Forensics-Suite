<?php

declare(strict_types=1);

use HKL\Forensics\Core\Performance\ScanPerformanceReport;

if (PHP_SAPI !== 'cli') exit(2);
require dirname(__DIR__) . '/vendor/autoload.php';

try {
    $report = new ScanPerformanceReport(dirname(__DIR__) . '/storage');
    $action = $argv[1] ?? 'list';
    if ($action === 'list' && count($argv) <= 2) {
        $rows = $report->latest();
        printf("%-42s %-10s %8s %12s %12s %9s %s\n", 'Scan-ID', 'Platform', 'Best.', 'Invent. sec', 'Risico sec', 'Risico’s', 'Status');
        foreach ($rows as $s) {
            printf("%-42s %-10s %8s %12s %12s %9s %s\n",
                $s['scan_id'], $s['platform'] ?? '—', $s['total_files'] ?? '—',
                $s['inventory_checkpoint_seconds'] ?? '—', $s['risk_checkpoint_seconds'] ?? '—',
                $s['findings'] ?? '—', $s['risk_status'] ?? $s['inventory_status'] ?? $s['status'] ?? '—');
        }
        echo "\nDuur is checkpointtijd in seconden, niet de totale browsertijd. — = niet gemeten.\n";
        exit(0);
    }
    if ($action === 'show' && count($argv) === 3) {
        $result = $report->summary($argv[2]);
    } elseif ($action === 'compare' && count($argv) === 4) {
        $result = $report->compare($argv[2], $argv[3]);
    } else {
        throw new InvalidArgumentException('Gebruik: list | show <scan-id> | compare <oud-id> <nieuw-id>');
    }
    echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
    exit(($result['all_applicable_checks_pass'] ?? true) ? 0 : 3);
} catch (Throwable $exception) {
    fwrite(STDERR, "Prestatiecontrole mislukt: " . $exception->getMessage() . PHP_EOL);
    exit(2);
}
