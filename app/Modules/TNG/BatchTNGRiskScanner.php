<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Core\PathGuard;
use RuntimeException;
use Throwable;

/**
 * Resumable TNG risk analysis. A checkpoint commits both the inventory byte
 * position and the number of committed bytes in findings.jsonl. A process
 * interruption before the checkpoint may repeat work, never duplicate rows.
 * All operations are local; keep the source tree unchanged during the scan.
 */
final class BatchTNGRiskScanner
{
    public const PROGRESS = 'risk-progress.json';
    public const FINDINGS = 'findings.jsonl';
    public const SUMMARY = 'risk-summary.json';
    private const SCHEMA = 'tng-risk-checkpoint-v1';
    private const DETECTION_REVISION = 'binary-context-4b';
    private const SEVERITIES = ['critical', 'high', 'medium', 'low'];
    private const MAX_BATCH = 250;
    private const TARGET_BATCH_SECONDS = 5.0;

    public function initialize(string $scanId, string $storagePath): array
    {
        $directory = TNGScanStorage::scanDirectory($scanId, $storagePath);
        return TNGScanStorage::locked($directory, function () use ($directory, $scanId, $storagePath): array {
            $manifest = $this->manifest($directory, $scanId, $storagePath);
            $inventory = $this->openInventory($directory, $manifest);
            try {
                $checkpoint = TNGScanStorage::file($directory, self::PROGRESS, false);
                if (is_file($checkpoint)) {
                    $progress = $this->readProgress($directory, $manifest);
                    $findings = $this->openFindings($directory, $progress);
                    fclose($findings);
                    $this->writeSummary($directory, $progress);
                    return $progress;
                }
                // Validate physical records once; blank/malformed records are
                // never silently skipped or allowed to shift the checkpoint.
                $count = 0;
                while (($record = TNGScanStorage::readLine($inventory, TNGScanStorage::MAX_INVENTORY_LINE)) !== null) {
                    $this->validateRecord($record);
                    ++$count;
                }
                if ($count !== $manifest['total_files']) {
                    throw new RuntimeException('Inventarisaantal wijkt af van het manifest.');
                }
            } finally {
                fclose($inventory);
            }
            $path = TNGScanStorage::file($directory, self::FINDINGS, false);
            if (is_file($path)) {
                clearstatcache(true, $path);
                if (filesize($path) !== 0) {
                    throw new RuntimeException('Bevindingen zonder checkpoint; bestaande gegevens worden niet overschreven.');
                }
            } else {
                $handle = @fopen($path, 'x+b');
                if ($handle === false) {
                    throw new RuntimeException('Bevindingenbestand kon niet worden aangemaakt.');
                }
                fclose($handle);
            }
            $total = $manifest['total_files'];
            $progress = $this->initialProgress($manifest);
            if ($total === 0) {
                $this->complete($progress);
                $this->updateTiming($progress);
            }
            TNGScanStorage::writeJson($directory, self::PROGRESS, $progress);
            $this->writeSummary($directory, $progress);
            return $progress;
        });
    }

    public function processBatch(string $scanId, string $storagePath, int $batchSize = 100): array
    {
        $batchSize = max(1, min(self::MAX_BATCH, $batchSize));
        $directory = TNGScanStorage::scanDirectory($scanId, $storagePath);
        return TNGScanStorage::locked($directory, function () use ($directory, $scanId, $storagePath, $batchSize): array {
            $manifest = $this->manifest($directory, $scanId, $storagePath);
            $progress = $this->readProgress($directory, $manifest);
            $findings = $this->openFindings($directory, $progress);
            $inventory = null;
            try {
                if ($progress['status'] === 'completed') {
                    $this->writeSummary($directory, $progress);
                    return $progress;
                }
                $root = PathGuard::requireReadableDirectory($manifest['root_path']);
                if (!TNGScanStorage::samePath($root, $manifest['root_path'])) {
                    throw new RuntimeException('De oorspronkelijke TNG-bronmap is gewijzigd of een alias geworden.');
                }
                TNGScanStorage::requireSeparateSource($root, PathGuard::requireReadableDirectory($storagePath));
                $inventory = $this->openInventory($directory, $manifest);
                if (fseek($inventory, $progress['inventory_offset'], SEEK_SET) !== 0) {
                    throw new RuntimeException('Inventarischeckpoint kon niet worden opgezocht.');
                }
                $metadata = $manifest['map_profile'] === 'HKL'
                    ? TNGSpecificRiskDetector::forHKL($manifest['include_hkl_iocs'])
                    : new TNGSpecificRiskDetector(includeHklIncidentIndicators: $manifest['include_hkl_iocs']);
                $scanner = new TNGRiskScanner($manifest['root_path'], $metadata);
                $begin = hrtime(true);
                $progress['started_at'] ??= date(DATE_ATOM);
                $progress['status'] = 'running';
                $progress['phase'] = 'risk-analysis';
                $batchProcessed = 0;
                while ($batchProcessed < $batchSize && $progress['processed_records'] < $progress['total_records']) {
                    if ($batchProcessed > 0 && (hrtime(true) - $begin) / 1e9 >= self::TARGET_BATCH_SECONDS) {
                        break;
                    }
                    $record = TNGScanStorage::readLine($inventory, TNGScanStorage::MAX_INVENTORY_LINE);
                    if ($record === null) {
                        throw new RuntimeException('Inventaris eindigt vóór het opgegeven recordaantal.');
                    }
                    $this->validateRecord($record);
                    $relative = $record['relative_path'];
                    $progress['current_file'] = $relative;
                    try {
                        $coverage = $scanner->analyseRecord($record);
                    } catch (Throwable $exception) {
                        // Never expose arbitrary exception or raw target text.
                        $coverage = $this->failedCoverage($relative);
                    }
                    $this->accumulate($progress, $coverage, $findings);
                    ++$progress['processed_records'];
                    ++$batchProcessed;
                    $position = ftell($inventory);
                    if ($position === false) {
                        throw new RuntimeException('Inventarispositie onbekend.');
                    }
                    $progress['inventory_offset'] = $position;
                }
                if ($progress['processed_records'] === $progress['total_records']) {
                    if ($progress['inventory_offset'] !== $manifest['inventory_bytes']) {
                        throw new RuntimeException('Inventariseinde en manifest komen niet overeen.');
                    }
                    $this->complete($progress);
                }
                $progress['active_seconds'] += (hrtime(true) - $begin) / 1e9;
                $progress['last_batch_records'] = $batchProcessed;
                $progress['updated_at'] = date(DATE_ATOM);
                $this->updateTiming($progress);
                TNGScanStorage::flush($findings);
                $position = ftell($findings);
                if ($position === false) {
                    throw new RuntimeException('Bevindingencheckpoint onbekend.');
                }
                $progress['findings_bytes'] = $position;
                // Transaction order: data -> checkpoint -> derived summary.
                TNGScanStorage::writeJson($directory, self::PROGRESS, $progress);
                $this->writeSummary($directory, $progress);
                return $progress;
            } finally {
                if (is_resource($inventory)) {
                    fclose($inventory);
                }
                fclose($findings);
            }
        });
    }

    public function progress(string $scanId, string $storagePath): array
    {
        $directory = TNGScanStorage::scanDirectory($scanId, $storagePath);
        return TNGScanStorage::locked($directory, function () use ($directory, $scanId, $storagePath): array {
            $manifest = $this->manifest($directory, $scanId, $storagePath);
            $progress = $this->readProgress($directory, $manifest);
            $findings = $this->openFindings($directory, $progress);
            fclose($findings);
            // Derived summary may lag after an interrupted final write.
            $this->writeSummary($directory, $progress);
            return $progress;
        });
    }

    /**
     * Reference for an optional local binary-review import. Never repairs a
     * report, executes a tool, reads source files or accepts imported paths.
     */
    public function reviewReference(string $scanId, string $storagePath): array
    {
        $directory = TNGScanStorage::scanDirectory($scanId, $storagePath);
        return TNGScanStorage::locked($directory, function () use ($directory, $scanId, $storagePath): array {
            $manifest = $this->manifest($directory, $scanId, $storagePath);
            $progress = $this->readProgress($directory, $manifest);
            if ($progress['status'] !== 'completed' || ($progress['phase'] ?? null) !== 'completed'
                || ($progress['version'] ?? null) !== ($manifest['version'] ?? null)) {
                throw new RuntimeException('Voltooi de risicoanalyse vóór de aanvullende controle.');
            }
            if ($progress['findings'] > 10000 || $progress['findings_bytes'] > 32 * 1024 * 1024
                || $manifest['inventory_bytes'] > 32 * 1024 * 1024) {
                throw new RuntimeException('Aanvullend dashboardrapport overschrijdt de importlimiet.');
            }
            $inventory = $this->openInventory($directory, $manifest);
            fclose($inventory);
            $path = TNGScanStorage::file($directory, self::FINDINGS);
            $handle = @fopen($path, 'rb');
            if ($handle === false) {
                throw new RuntimeException('Bevindingenbestand is niet leesbaar.');
            }
            $raw = hash_init('sha256');
            $rows = hash_init('sha256');
            $seen = array_fill_keys(self::SEVERITIES, 0);
            $paths = [];
            $bytes = 0;
            // Keep the cross-language projection exact for the report's
            // safe integer values, without inventing missing scores.
            $number = static function (mixed $value): ?int {
                return (is_int($value) || (is_float($value) && floor($value) === $value))
                    && $value >= 0 && $value <= 9007199254740991 ? (int) $value : null;
            };
            try {
                $before = fstat($handle);
                if ($before === false || $before['size'] !== $progress['findings_bytes']) {
                    throw new RuntimeException('Rapportlengte wijkt af; geen reparatie uitgevoerd.');
                }
                while (($line = fgets($handle, TNGScanStorage::MAX_FINDING_LINE + 1)) !== false) {
                    $bytes += strlen($line);
                    if ($bytes > $progress['findings_bytes'] || !str_ends_with($line, "\n")
                        || strlen($line) > TNGScanStorage::MAX_FINDING_LINE) {
                        throw new RuntimeException('Onvolledig of gewijzigd rapport.');
                    }
                    $row = json_decode($line, true, 64, JSON_THROW_ON_ERROR);
                    $relative = $row['path'] ?? null;
                    $level = $row['severity'] ?? null;
                    if (!is_string($relative) || $relative === '' || strlen($relative) > 16384
                        || isset($paths[$relative]) || !is_string($level) || !array_key_exists($level, $seen)
                        || count($paths) >= $progress['findings']) {
                        throw new RuntimeException('Ongeldig of dubbel rapportrecord.');
                    }
                    $paths[$relative] = true;
                    ++$seen[$level];
                    hash_update($raw, $line);
                    hash_update($rows, json_encode([$relative, $level, $number($row['score'] ?? null),
                        $number($row['confidence'] ?? null)], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
                        | JSON_UNESCAPED_LINE_TERMINATORS | JSON_THROW_ON_ERROR) . "\n");
                }
                $after = fstat($handle);
                if (!feof($handle) || $after === false || $bytes !== $progress['findings_bytes']
                    || ($before['size'] !== $after['size'] || $before['ino'] !== $after['ino']
                        || $before['dev'] !== $after['dev'] || $before['mtime'] !== $after['mtime']
                        || $before['ctime'] !== $after['ctime']) || count($paths) !== $progress['findings']) {
                    throw new RuntimeException('Rapport gewijzigd tijdens controle.');
                }
                // Check the physical identity again, including a replacement of the
                // path, without touching or recovering the committed report.
                $digest = hash_final($raw);
                clearstatcache(true, $path);
                $current = @stat(TNGScanStorage::file($directory, self::FINDINGS));
                if ($current === false || $after['size'] !== $current['size']
                    || $after['dev'] !== $current['dev'] || $after['ino'] !== $current['ino']
                    || $after['mtime'] !== $current['mtime'] || $after['ctime'] !== $current['ctime']) {
                    throw new RuntimeException('Rapport gewijzigd tijdens controle.');
                }
            } finally {
                fclose($handle);
            }
            foreach ($seen as $level => $count) {
                if ($progress[$level] !== $count) {
                    throw new RuntimeException('Rapport wijkt af van de risicotelling.');
                }
            }
            return [
                'schema' => 'hkl-tng-review-reference-v1', 'scan_id' => $scanId,
                'scan_version' => $manifest['version'] ?? null,
                'detection_revision' => $progress['detection_revision'] ?? null,
                'findings_sha256' => $digest, 'inventory_sha256' => $manifest['inventory_sha256'],
                'rows_sha256' => hash_final($rows), 'original_findings' => $progress['findings'],
                'original_tally' => $seen,
            ];
        });
    }

    /** Bounded severity-ordered report page; complete output remains on disk. */
    public function findingsPage(string $scanId, string $storagePath, ?string $severity = null,
        int $limit = 100, int $offset = 0): array
    {
        if ($severity !== null && !in_array($severity, self::SEVERITIES, true)) {
            throw new RuntimeException('Onbekend ernstfilter.');
        }
        $limit = max(1, min(500, $limit));
        $offset = max(0, $offset);
        $directory = TNGScanStorage::scanDirectory($scanId, $storagePath);
        return TNGScanStorage::locked($directory, function () use ($directory, $scanId, $storagePath, $severity, $limit, $offset): array {
            $manifest = $this->manifest($directory, $scanId, $storagePath);
            $progress = $this->readProgress($directory, $manifest);
            $handle = $this->openFindings($directory, $progress);
            $seen = array_fill_keys(self::SEVERITIES, 0);
            $bases = [];
            $base = 0;
            foreach (self::SEVERITIES as $level) {
                $bases[$level] = $base;
                $base += $progress[$level];
            }
            $total = $severity === null ? $progress['findings'] : $progress[$severity];
            $items = [];
            $pageBytes = 0;
            try {
                if (fseek($handle, 0) !== 0) {
                    throw new RuntimeException('Bevindingenbestand kon niet worden teruggespoeld.');
                }
                while (true) {
                    $before = ftell($handle);
                    $row = TNGScanStorage::readLine($handle, TNGScanStorage::MAX_FINDING_LINE);
                    if ($row === null) {
                        break;
                    }
                    $level = $row['severity'] ?? null;
                    if (!is_string($level) || !array_key_exists($level, $seen)) {
                        throw new RuntimeException('Ongeldige opgeslagen ernstcategorie.');
                    }
                    $rank = $seen[$level]++ + ($severity === null ? $bases[$level] : 0);
                    if (($severity === null || $level === $severity) && $rank >= $offset && $rank - $offset < $limit) {
                        $after = ftell($handle);
                        if ($before === false || $after === false) {
                            throw new RuntimeException('Rapportpositie onbekend.');
                        }
                        $pageBytes += $after - $before;
                        if ($pageBytes > 4 * 1024 * 1024) {
                            throw new RuntimeException('Rapportpagina te groot; kies een kleinere limiet.');
                        }
                        $items[$rank] = $row;
                    }
                }
            } finally {
                fclose($handle);
            }
            foreach ($seen as $level => $count) {
                if ($count !== $progress[$level]) {
                    throw new RuntimeException('Opgeslagen bevindingen wijken af van de risicotelling.');
                }
            }
            ksort($items, SORT_NUMERIC);
            return ['items' => array_values($items), 'total' => $total, 'offset' => $offset,
                'limit' => $limit, 'has_more' => $offset < $total && count($items) < $total - $offset];
        });
    }

    public function findings(string $scanId, string $storagePath, ?string $severity = null,
        int $limit = 100, int $offset = 0): array
    {
        return $this->findingsPage($scanId, $storagePath, $severity, $limit, $offset)['items'];
    }

    private function manifest(string $directory, string $scanId, string $storagePath): array
    {
        $manifest = TNGScanStorage::readJson($directory, TNGScanInventory::MANIFEST);
        $inventoryProgress = TNGScanStorage::readJson($directory, TNGScanInventory::PROGRESS);
        if (($manifest['scan_id'] ?? null) !== $scanId || ($manifest['platform'] ?? null) !== 'TNG'
            || ($manifest['inventory_kind'] ?? null) !== TNGScanInventory::KIND
            || !is_string($manifest['root_path'] ?? null) || !is_int($manifest['total_files'] ?? null)
            || $manifest['total_files'] < 0 || !is_int($manifest['inventory_bytes'] ?? null) || $manifest['inventory_bytes'] < 0
            || !is_string($manifest['inventory_sha256'] ?? null) || preg_match('/\A[a-f0-9]{64}\z/D', $manifest['inventory_sha256']) !== 1
            || !in_array($manifest['map_profile'] ?? null, ['HKL', 'standard'], true)
            || !is_bool($manifest['include_hkl_iocs'] ?? null) || !is_array($manifest['inventory_coverage'] ?? null)
            || ($inventoryProgress['scan_id'] ?? null) !== $scanId || ($inventoryProgress['platform'] ?? null) !== 'TNG'
            || ($inventoryProgress['inventory_kind'] ?? null) !== TNGScanInventory::KIND
            || ($inventoryProgress['status'] ?? null) !== 'completed'
            || ($inventoryProgress['total_files'] ?? null) !== $manifest['total_files']
            || ($inventoryProgress['processed_files'] ?? null) !== $manifest['total_files']) {
            throw new RuntimeException('Geen afgeronde, geldige TNG-pad-inventaris voor dit scan-ID.');
        }
        TNGDistributionPolicy::requireManifest($manifest);
        TNGDistributionPolicy::requireLocalSource($manifest['root_path']);
        // Historical reports remain readable when the backup disk is offline.
        TNGScanStorage::requireSeparateSource($manifest['root_path'], PathGuard::requireReadableDirectory($storagePath));
        foreach (['listed_files', 'unreadable_files', 'skipped_links_or_aliases', 'skipped_directories', 'skipped_entries'] as $field) {
            if (!is_int($manifest['inventory_coverage'][$field] ?? null) || $manifest['inventory_coverage'][$field] < 0) {
                throw new RuntimeException('Inventarisdekking is ongeldig.');
            }
        }
        if ($manifest['inventory_coverage']['listed_files'] !== $manifest['total_files']) {
            throw new RuntimeException('Inventarisdekking wijkt af van het manifest.');
        }
        return $manifest;
    }

    /** @return resource */
    private function openInventory(string $directory, array $manifest)
    {
        $handle = @fopen(TNGScanStorage::file($directory, TNGScanInventory::INVENTORY), 'rb');
        if ($handle === false) {
            throw new RuntimeException('TNG-inventaris is niet leesbaar.');
        }
        try {
            $stat = fstat($handle);
            if ($stat === false || $stat['size'] !== $manifest['inventory_bytes']) {
                throw new RuntimeException('TNG-inventaris is gewijzigd sinds de aanmaak.');
            }
            $hash = hash_init('sha256');
            $bytes = hash_update_stream($hash, $handle);
            $digest = hash_final($hash);
            if ($bytes !== $manifest['inventory_bytes'] || !hash_equals($manifest['inventory_sha256'], $digest)
                || fseek($handle, 0) !== 0) {
                throw new RuntimeException('Integriteitscontrole van de TNG-inventaris is mislukt.');
            }
            return $handle;
        } catch (Throwable $exception) {
            fclose($handle);
            throw $exception;
        }
    }

    /** Recover uncommitted append-only tail. Never recreate a lost committed prefix. @return resource */
    private function openFindings(string $directory, array $progress)
    {
        $path = TNGScanStorage::file($directory, self::FINDINGS);
        $handle = @fopen($path, 'r+b');
        if ($handle === false) {
            throw new RuntimeException('Bevindingenbestand kon niet worden geopend.');
        }
        try {
            $stat = fstat($handle);
            $committed = $progress['findings_bytes'];
            if ($stat === false || $stat['size'] < $committed) {
                throw new RuntimeException('Opgeslagen bevindingen zijn korter dan het vastgelegde checkpoint.');
            }
            if ($stat['size'] > $committed) {
                if (!ftruncate($handle, $committed)) {
                    throw new RuntimeException('Onvoltooide batchstaart kon niet worden teruggedraaid.');
                }
                TNGScanStorage::flush($handle);
            }
            if (fseek($handle, $committed) !== 0) {
                throw new RuntimeException('Bevindingencheckpoint kon niet worden opgezocht.');
            }
            return $handle;
        } catch (Throwable $exception) {
            fclose($handle);
            throw $exception;
        }
    }

    private function initialProgress(array $manifest): array
    {
        $progress = [
            'schema' => self::SCHEMA, 'scan_id' => $manifest['scan_id'], 'platform' => 'TNG',
            'detection_revision' => self::DETECTION_REVISION,
            'version' => $manifest['version'] ?? null, 'map_profile' => $manifest['map_profile'],
            'include_hkl_iocs' => $manifest['include_hkl_iocs'], 'inventory_sha256' => $manifest['inventory_sha256'],
            'status' => 'pending', 'phase' => 'risk-analysis', 'total_records' => $manifest['total_files'],
            'inventory_offset' => 0, 'findings_bytes' => 0, 'percentage' => 0,
            'current_file' => null, 'started_at' => null, 'completed_at' => null, 'updated_at' => date(DATE_ATOM),
            'active_seconds' => 0.0, 'elapsed_human' => '00:00', 'remaining_human' => '-', 'coverage_status' => 'in-progress',
            'php_modes' => [], 'by_category' => [], 'marker_contexts' => [], 'binary_marker_quality' => [],
            'inventory_coverage' => $manifest['inventory_coverage'],
        ];
        if (TNGDistributionPolicy::STANDARD_ONLY) {
            $progress['distribution_policy'] = TNGDistributionPolicy::SCAN_POLICY;
        }
        foreach (self::counterNames() as $key) {
            $progress[$key] = 0;
        }
        return $progress;
    }

    private static function counterNames(): array
    {
        return ['processed_records', 'failed_records', 'incomplete_records', 'available_files', 'unavailable_files',
            'findings', 'files_with_findings', 'critical', 'high', 'medium', 'low', 'php_candidates', 'php_complete',
            'php_incomplete', 'php_not_candidate', 'php_candidate_by_extension', 'php_candidate_by_marker',
            'probe_full', 'probe_sampled', 'probe_incomplete', 'probe_not_needed', 'probe_bytes',
            'htaccess_complete', 'htaccess_incomplete', 'script_header_hints', 'image_signatures', 'last_batch_records'];
    }

    private function readProgress(string $directory, array $manifest): array
    {
        $p = TNGScanStorage::readJson($directory, self::PROGRESS);
        TNGDistributionPolicy::requireManifest($p);
        if (($p['schema'] ?? null) !== self::SCHEMA || ($p['scan_id'] ?? null) !== $manifest['scan_id']
            || ($p['platform'] ?? null) !== 'TNG' || ($p['inventory_sha256'] ?? null) !== $manifest['inventory_sha256']
            || ($p['total_records'] ?? null) !== $manifest['total_files'] || ($p['map_profile'] ?? null) !== $manifest['map_profile']
            || ($p['include_hkl_iocs'] ?? null) !== $manifest['include_hkl_iocs']
            || ($p['inventory_coverage'] ?? null) !== $manifest['inventory_coverage']
            || !in_array($p['status'] ?? null, ['pending', 'running', 'completed'], true)) {
            throw new RuntimeException('Risicocheckpoint behoort niet bij deze TNG-inventaris.');
        }
        if ($p['status'] !== 'completed' && ($p['detection_revision'] ?? null) !== self::DETECTION_REVISION) {
            throw new RuntimeException('Detectieversie van dit onafgeronde rapport wijkt af. Start een nieuwe scan; bestaande gegevens blijven behouden.');
        }
        foreach ([...self::counterNames(), 'inventory_offset', 'findings_bytes'] as $key) {
            if (!is_int($p[$key] ?? null) || $p[$key] < 0) {
                throw new RuntimeException('Ongeldige teller in risicocheckpoint.');
            }
        }
        foreach (['php_modes', 'by_category', 'marker_contexts', 'binary_marker_quality'] as $key) {
            if (!is_array($p[$key] ?? null)) {
                throw new RuntimeException('Ongeldige statistiek in risicocheckpoint.');
            }
            foreach ($p[$key] as $value) {
                if (!is_int($value) || $value < 0) {
                    throw new RuntimeException('Ongeldige statistiekteller in risicocheckpoint.');
                }
            }
        }
        if ((!is_float($p['active_seconds'] ?? null) && !is_int($p['active_seconds'] ?? null))
            || $p['active_seconds'] < 0 || $p['processed_records'] > $p['total_records']
            || $p['inventory_offset'] > $manifest['inventory_bytes']
            || ($p['status'] === 'completed' && ($p['processed_records'] !== $p['total_records']
                || $p['inventory_offset'] !== $manifest['inventory_bytes']))
            || $p['findings'] !== $p['critical'] + $p['high'] + $p['medium'] + $p['low']
            || $p['findings'] !== $p['files_with_findings'] || $p['findings'] > $p['processed_records']
            || ($p['findings'] === 0) !== ($p['findings_bytes'] === 0)
            || ($p['processed_records'] === 0) !== ($p['inventory_offset'] === 0)
            || $p['failed_records'] !== $p['unavailable_files'] || $p['incomplete_records'] > $p['processed_records']
            || $p['incomplete_records'] < $p['failed_records']
            || $p['available_files'] + $p['unavailable_files'] !== $p['processed_records']
            || $p['php_complete'] + $p['php_incomplete'] !== $p['php_candidates']
            || $p['php_candidates'] + $p['php_not_candidate'] !== $p['processed_records']
            || $p['php_candidate_by_extension'] + $p['php_candidate_by_marker'] !== $p['php_candidates']
            || $p['probe_full'] + $p['probe_sampled'] + $p['probe_not_needed'] + $p['probe_incomplete'] !== $p['processed_records']) {
            throw new RuntimeException('Risicocheckpoint heeft inconsistente voortgang of tellingen.');
        }
        return $p;
    }

    private function validateRecord(array $record): void
    {
        if (!is_string($record['relative_path'] ?? null) || $record['relative_path'] === ''
            || !in_array($record['status'] ?? null, ['processed', 'failed'], true)) {
            throw new RuntimeException('Onbruikbaar TNG-inventarisrecord.');
        }
    }

    private function failedCoverage(string $path): array
    {
        return [
            'file_status' => 'unavailable', 'php_status' => 'not-candidate', 'php_candidate_reason' => null,
            'php_mode' => null, 'probe_status' => 'incomplete', 'probe_bytes' => 0,
            'htaccess_status' => 'not-applicable', 'script_hint' => false,
            'image_signature' => null, 'marker_context' => null, 'binary_marker_quality' => null,
            'findings' => [[
                'path' => $path, 'severity' => 'medium', 'category' => 'analysis-error',
                'categories' => ['analysis-error'], 'reason' => 'Record kon niet volledig worden geanalyseerd.',
                'indicators' => ['coverage_status=incomplete'], 'analysis_status' => 'incomplete',
            ]],
        ];
    }

    /** @param resource $handle */
    private function accumulate(array &$p, array $r, $handle): void
    {
        $available = $r['file_status'] === 'processed';
        ++$p[$available ? 'available_files' : 'unavailable_files'];
        if (!$available) {
            ++$p['failed_records'];
        }
        if (!$available || $r['php_status'] === 'incomplete' || $r['probe_status'] === 'incomplete'
            || $r['htaccess_status'] === 'incomplete') {
            ++$p['incomplete_records'];
        }
        ++$p['php_' . str_replace('-', '_', $r['php_status'])];
        if ($r['php_candidate_reason'] !== null) {
            ++$p['php_candidates'];
            ++$p['php_candidate_by_' . $r['php_candidate_reason']];
        }
        ++$p['probe_' . str_replace('-', '_', $r['probe_status'])];
        $p['probe_bytes'] += $r['probe_bytes'];
        if ($r['htaccess_status'] !== 'not-applicable') {
            ++$p['htaccess_' . $r['htaccess_status']];
        }
        if ($r['script_hint']) {
            ++$p['script_header_hints'];
        }
        if ($r['image_signature'] !== null) {
            ++$p['image_signatures'];
        }
        foreach (['php_mode' => 'php_modes', 'marker_context' => 'marker_contexts',
            'binary_marker_quality' => 'binary_marker_quality'] as $field => $counter) {
            $value = $r[$field];
            if ($value !== null) {
                $p[$counter][$value] = ($p[$counter][$value] ?? 0) + 1;
            }
        }
        // TNGRiskScanner consolidates independent evidence into one row.
        if (count($r['findings']) > 1) {
            throw new RuntimeException('Verwacht maximaal één risicorij per inventarisrecord.');
        }
        if ($r['findings'] !== []) {
            $finding = $r['findings'][0];
            $level = $finding['severity'] ?? null;
            if (!in_array($level, self::SEVERITIES, true)) {
                throw new RuntimeException('Ongeldige risicocategorie.');
            }
            TNGScanStorage::writeAll($handle, TNGScanStorage::jsonLine($finding, TNGScanStorage::MAX_FINDING_LINE));
            ++$p['findings'];
            ++$p['files_with_findings'];
            ++$p[$level];
            foreach (array_unique($finding['categories'] ?? [$finding['category']]) as $category) {
                $p['by_category'][$category] = ($p['by_category'][$category] ?? 0) + 1;
            }
        }
    }

    private function complete(array &$progress): void
    {
        $progress['status'] = 'completed';
        $progress['phase'] = 'completed';
        $progress['percentage'] = 100;
        $progress['last_file'] = $progress['current_file'];
        $progress['completed_at'] = date(DATE_ATOM);
        $stats = $progress['inventory_coverage'];
        $limited = $progress['incomplete_records'] > 0 || $progress['probe_sampled'] > 0
            || $stats['skipped_links_or_aliases'] + $stats['skipped_directories'] + $stats['skipped_entries'] > 0;
        $progress['coverage_status'] = $limited ? 'limited' : 'within-scope';
    }

    private function updateTiming(array &$p): void
    {
        $total = $p['total_records'];
        $done = $p['processed_records'];
        $p['percentage'] = $total === 0 || $done === $total ? 100 : min(99.99, round($done / $total * 100, 2));
        $p['elapsed_human'] = self::duration($p['active_seconds']);
        $p['remaining_human'] = $done === $total ? '00:00'
            : ($done > 0 ? self::duration($p['active_seconds'] / $done * ($total - $done)) : '-');
    }

    private static function duration(float $seconds): string
    {
        $seconds = (int) max(0, ceil($seconds));
        return sprintf('%02d:%02d', intdiv($seconds, 60), $seconds % 60);
    }

    private function writeSummary(string $directory, array $progress): void
    {
        $summary = $progress;
        unset($summary['inventory_offset'], $summary['findings_bytes'], $summary['inventory_sha256']);
        $summary['by_severity'] = array_intersect_key($summary, array_fill_keys(self::SEVERITIES, true));
        $summary['elapsed_seconds'] = round($summary['active_seconds'], 2);
        $summary['limitations'] = ['Lokale statische PHP-analyse, geen database-, server-, shell- of archiefanalyse.',
            'Grotere niet-PHP-bestanden worden steekproefsgewijs onderzocht.',
            'De padinventaris bevat geen bronbestand-hashes en vereist een stabiele lokale kopie.'];
        if (in_array($summary['detection_revision'] ?? null, [self::DETECTION_REVISION, 'binary-precision-4a'], true)) {
            $summary['limitations'][] = 'Binaire context is een begrensde structuurcontrole; geen volledige decoder, PDF-analyse of schoonverklaring.';
        }
        TNGScanStorage::writeJson($directory, self::SUMMARY, $summary);
    }
}
