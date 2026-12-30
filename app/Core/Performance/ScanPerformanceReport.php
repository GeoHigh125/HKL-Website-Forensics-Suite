<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Performance;

use DateTimeImmutable;
use HKL\Forensics\Modules\TNG\TNGScanStorage;
use RuntimeException;

/**
 * Read-only measurement and comparison of existing local scan artifacts.
 * No source files are reopened; no paths or individual findings are printed.
 */
final class ScanPerformanceReport
{
    private const MAX_RECORDS = 100000;

    public function __construct(private readonly string $storagePath)
    {
    }

    public function summary(string $scanId): array
    {
        $dir = TNGScanStorage::scanDirectory($scanId, $this->storagePath);
        $inventory = TNGScanStorage::readJson($dir, 'progress.json');
        if (($inventory['scan_id'] ?? null) !== $scanId) {
            throw new RuntimeException('Scan-ID in inventarischeckpoint klopt niet.');
        }
        $riskFile = TNGScanStorage::file($dir, 'risk-progress.json', false);
        $risk = is_file($riskFile) ? TNGScanStorage::readJson($dir, 'risk-progress.json') : null;
        if ($risk !== null && ($risk['scan_id'] ?? null) !== $scanId) {
            throw new RuntimeException('Scan-ID in risicocheckpoint klopt niet.');
        }
        $platform = ($inventory['platform'] ?? null) === 'TNG'
            && ($inventory['inventory_kind'] ?? null) === 'tng-path-inventory-v1' ? 'TNG' : 'MediaWiki';
        if (str_starts_with($scanId, 'HKL-TNG-') !== ($platform === 'TNG')) {
            throw new RuntimeException('Scan-ID en platform komen niet overeen.');
        }
        $timing = $inventory['performance'] ?? null;
        if (!is_array($timing) || ($timing['schema'] ?? null) !== 'hkl-inventory-performance-v1') {
            $timing = null;
        }

        return [
            'scan_id' => $scanId, 'platform' => $platform,
            'inventory_status' => $inventory['status'] ?? null,
            'total_files' => $inventory['total_files'] ?? null,
            'processed_files' => $inventory['processed_files'] ?? null,
            'failed_files' => $inventory['failed_files'] ?? null,
            // Legacy MW started_at is set on the first batch, not on the
            // start request. TNG inventory started_at covers path enumeration.
            'inventory_checkpoint_seconds' => self::duration($inventory),
            'inventory_server_timing' => $timing,
            'risk_status' => $risk['status'] ?? null,
            'risk_records' => $risk['processed_records'] ?? null,
            'risk_total_records' => $risk['total_records'] ?? null,
            'risk_failed_records' => $risk['failed_records'] ?? null,
            'risk_incomplete_records' => $risk['incomplete_records'] ?? null,
            'risk_checkpoint_seconds' => $risk === null ? null : self::duration($risk),
            'risk_active_seconds' => $risk['active_seconds'] ?? null,
            'php_complete' => $risk['php_complete'] ?? null,
            'php_incomplete' => $risk['php_incomplete'] ?? null,
            'probe_sampled' => $risk['probe_sampled'] ?? null,
            'coverage_status' => $risk['coverage_status'] ?? null,
            'map_profile' => $risk['map_profile'] ?? null,
            'include_hkl_iocs' => $risk['include_hkl_iocs'] ?? null,
            'version' => $risk['version'] ?? null,
            'findings' => $risk['findings'] ?? null,
            'critical' => $risk['critical'] ?? null, 'high' => $risk['high'] ?? null,
            'medium' => $risk['medium'] ?? null, 'low' => $risk['low'] ?? null,
        ];
    }

    public function latest(int $perPlatform = 6): array
    {
        $root = TNGScanStorage::scansDirectory($this->storagePath);
        $groups = ['MediaWiki' => [], 'TNG' => []];
        foreach (new \FilesystemIterator($root, \FilesystemIterator::SKIP_DOTS) as $entry) {
            $name = $entry->getFilename();
            if (!$entry->isDir() || $entry->isLink() || !preg_match('/\AHKL-[A-Za-z0-9_-]{1,90}\z/D', $name)) continue;
            $platform = str_starts_with($name, 'HKL-TNG-') ? 'TNG' : 'MediaWiki';
            $groups[$platform][$name] = $entry->getMTime();
        }
        $result = [];
        foreach ($groups as $group) {
            arsort($group);
            foreach (array_slice(array_keys($group), 0, $perPlatform) as $id) {
                try {
                    $s = $this->summary($id);
                    unset($s['inventory_server_timing']);
                    $result[] = $s;
                } catch (\Throwable) {
                    $result[] = ['scan_id' => $id, 'status' => 'Niet leesbaar of niet afgerond geïnitialiseerd.'];
                }
            }
        }
        return $result;
    }

    public function compare(string $before, string $after): array
    {
        if ($before === $after) throw new RuntimeException('Kies twee verschillende scan-ID’s.');
        $a = $this->summary($before);
        $b = $this->summary($after);
        if ($a['platform'] !== $b['platform']) throw new RuntimeException('Vergelijk alleen scans van hetzelfde platform.');
        foreach ([$a, $b] as $s) {
            if ($s['inventory_status'] !== 'completed' || $s['risk_status'] !== 'completed'
                || !is_int($s['total_files']) || $s['processed_files'] !== $s['total_files']
                || $s['risk_records'] !== $s['risk_total_records']
                || $s['risk_records'] !== $s['total_files'] || !is_int($s['findings'])) {
                throw new RuntimeException('Beide scans moeten een afgeronde inventaris en risicoanalyse bevatten.');
            }
        }
        $isMw = $a['platform'] === 'MediaWiki';
        $invA = $this->fingerprint($before, 'inventory.jsonl', 'relative_path', $isMw);
        $invB = $this->fingerprint($after, 'inventory.jsonl', 'relative_path', $isMw);
        $findA = $this->fingerprint($before, 'findings.jsonl', 'path', false);
        $findB = $this->fingerprint($after, 'findings.jsonl', 'path', false);
        $severityKeys = ['critical', 'high', 'medium', 'low'];
        $tallyMatches = static function (array $s, array $fingerprint) use ($severityKeys): bool {
            foreach ($severityKeys as $key) {
                if ($s[$key] !== ($fingerprint['severity'][$key] ?? 0)) return false;
            }
            return $s['findings'] === $fingerprint['count'];
        };
        $countsMatch = $invA['count'] === $a['total_files'] && $invB['count'] === $b['total_files']
            && $tallyMatches($a, $findA) && $tallyMatches($b, $findB);
        $allSeverityEqual = true;
        foreach ($severityKeys as $key) $allSeverityEqual = $allSeverityEqual && $a[$key] === $b[$key];
        $checks = [
            'record_counts_match_checkpoints' => $countsMatch,
            'inventory_paths_identical' => $invA['paths'] === $invB['paths'],
            'no_duplicate_inventory_paths' => $invA['duplicates'] === 0 && $invB['duplicates'] === 0,
            'no_duplicate_finding_paths' => $findA['duplicates'] === 0 && $findB['duplicates'] === 0,
            'all_inventory_records_identical' => $invA['rows'] === $invB['rows'],
            'complete_sha256_coverage' => $isMw ? $invA['hash_count'] === $invA['count'] && $invB['hash_count'] === $invB['count'] : null,
            'same_per_file_sha256' => $isMw ? $invA['hashes'] === $invB['hashes'] : null,
            'all_finding_records_identical' => $findA['rows'] === $findB['rows'],
            'risk_severity_totals_identical' => $allSeverityEqual,
            'same_scan_settings' => $a['map_profile'] === $b['map_profile'] && $a['include_hkl_iocs'] === $b['include_hkl_iocs']
                && $a['version'] === $b['version'],
            'same_reported_coverage' => array_intersect_key($a, array_flip(['failed_files','risk_failed_records','risk_incomplete_records','php_complete','php_incomplete','probe_sampled','coverage_status']))
                === array_intersect_key($b, array_flip(['failed_files','risk_failed_records','risk_incomplete_records','php_complete','php_incomplete','probe_sampled','coverage_status'])),
        ];
        return [
            'before' => $a,
            'after' => $b,
            'checks' => $checks,
            'all_applicable_checks_pass' => !in_array(false, $checks, true),
            'note' => $isMw
                ? 'Vergelijking van opgeslagen records en hashes, geen nieuwe scan of schoonverklaring.'
                : 'TNG heeft alleen een padinventaris: identiteit van bronbestanden kan niet met hashes worden bevestigd.',
            'timing_note' => 'Checkpointduur is geen zuivere CPU-tijd of browserduur. Cache, opslag, pauzes en belasting kunnen verschillen.',
        ];
    }

    private static function duration(array $progress): ?float
    {
        $started = $progress['started_at'] ?? null;
        $ended = $progress['completed_at'] ?? $progress['updated_at'] ?? null;
        if (!is_string($started) || !is_string($ended)) return null;
        try {
            return max(0.0, (float) ((new DateTimeImmutable($ended))->getTimestamp()
                - (new DateTimeImmutable($started))->getTimestamp()));
        } catch (\Throwable) {
            return null;
        }
    }

    private function fingerprint(string $id, string $file, string $pathKey, bool $hashesExpected): array
    {
        $directory = TNGScanStorage::scanDirectory($id, $this->storagePath);
        $handle = fopen(TNGScanStorage::file($directory, $file), 'rb');
        if ($handle === false) throw new RuntimeException('Rapportbestand kon niet worden geopend.');
        $rows = [];
        $paths = [];
        $hashes = [];
        $hashCount = 0;
        $severity = [];
        try {
            while (($row = TNGScanStorage::readLine($handle, TNGScanStorage::MAX_FINDING_LINE)) !== null) {
                if (count($rows) >= self::MAX_RECORDS) throw new RuntimeException('Vergelijking begrensd op 100.000 records per rapportbestand.');
                $path = $row[$pathKey] ?? null;
                if (!is_string($path) || $path === '') throw new RuntimeException('Rapportrecord heeft geen geldig pad.');
                $paths[] = hash('sha256', $path);
                $rows[] = hash('sha256', json_encode(self::canonical($row), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION));
                if ($hashesExpected) {
                    $sha = $row['hashes']['sha256'] ?? null;
                    if (($row['status'] ?? null) === 'processed' && is_string($sha) && preg_match('/\A[a-f0-9]{64}\z/iD', $sha) === 1) {
                        ++$hashCount;
                        $hashes[] = hash('sha256', $path . "\0" . strtolower($sha));
                    }
                }
                if ($pathKey === 'path') {
                    $level = $row['severity'] ?? null;
                    if (!in_array($level, ['critical', 'high', 'medium', 'low'], true)) {
                        throw new RuntimeException('Onbekend ernstniveau in rapport.');
                    }
                    $severity[$level] = ($severity[$level] ?? 0) + 1;
                }
            }
        } finally {
            fclose($handle);
        }
        sort($paths, SORT_STRING);
        $duplicates = 0;
        for ($i = 1, $n = count($paths); $i < $n; ++$i) {
            if ($paths[$i] === $paths[$i - 1]) ++$duplicates;
        }
        sort($rows, SORT_STRING);
        sort($hashes, SORT_STRING);
        // Fixed-size hex records make concatenation unambiguous. Digests are
        // independent of JSONL order and JSON object key order.
        return ['count' => count($rows), 'duplicates' => $duplicates, 'hash_count' => $hashCount,
            'paths' => self::digest($paths), 'rows' => self::digest($rows), 'hashes' => self::digest($hashes),
            'severity' => $severity];
    }

    private static function digest(array $values): string
    {
        $context = hash_init('sha256');
        foreach ($values as $value) hash_update($context, $value);
        return hash_final($context);
    }

    private static function canonical(mixed $value): mixed
    {
        if (!is_array($value)) return $value;
        if (!array_is_list($value)) ksort($value, SORT_STRING);
        foreach ($value as &$item) $item = self::canonical($item);
        unset($item);
        return $value;
    }
}
