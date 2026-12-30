<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use FilesystemIterator;
use HKL\Forensics\Core\PathGuard;
use RuntimeException;
use UnexpectedValueException;

/**
 * Streaming path inventory for the TNG risk phase. This is intentionally
 * not the older MediaWiki metadata/hash inventory: no source hashes yet.
 * It inventories one stable local copy without following aliases.
 */
final class TNGScanInventory
{
    public const KIND = 'tng-path-inventory-v1';
    public const MANIFEST = 'manifest.json';
    public const PROGRESS = 'progress.json';
    public const INVENTORY = 'inventory.jsonl';

    public function initialize(string $scanId, string $rootPath, string $storagePath,
        bool $useHklProfile = false, bool $includeHklIocs = false): array
    {
        TNGDistributionPolicy::requireOptions($useHklProfile, $includeHklIocs);
        TNGDistributionPolicy::requireLocalSource($rootPath);
        $platform = (new TNGDetector())->detect($rootPath);
        if (!$platform['recognized']) {
            throw new RuntimeException('De lokale bronmap is niet als TNG herkend.');
        }
        $root = $platform['root_path'];
        $storage = PathGuard::requireReadableDirectory($storagePath);
        TNGScanStorage::requireSeparateSource($root, $storage);
        $directory = TNGScanStorage::scanDirectory($scanId, $storage, true);

        return TNGScanStorage::locked($directory, function () use ($root, $directory, $scanId, $platform, $useHklProfile, $includeHklIocs): array {
            $started = date(DATE_ATOM);
            $stats = [
                'listed_files' => 0, 'unreadable_files' => 0, 'skipped_links_or_aliases' => 0,
                'skipped_directories' => 0, 'skipped_entries' => 0, 'categories' => [],
            ];
            $classifier = $useHklProfile ? TNGDirectoryClassifier::forHKL() : new TNGDirectoryClassifier();
            $path = TNGScanStorage::file($directory, self::INVENTORY, false);
            $handle = @fopen($path, 'x+b');
            if ($handle === false) {
                throw new RuntimeException('TNG-inventaris kon niet worden aangemaakt.');
            }
            $hash = hash_init('sha256');
            try {
                $this->inventoryTree($root, $handle, $hash, $classifier, $stats);
                TNGScanStorage::flush($handle);
                $bytes = ftell($handle);
                if ($bytes === false) {
                    throw new RuntimeException('Inventarispositie onbekend.');
                }
            } finally {
                fclose($handle);
            }
            ksort($stats['categories']);
            $total = $stats['listed_files'];
            $manifest = [
                'scan_id' => $scanId, 'platform' => 'TNG', 'version' => $platform['version'],
                'version_source' => $platform['version_source'], 'root_path' => $root,
                'inventory_kind' => self::KIND, 'map_profile' => $useHklProfile ? 'HKL' : 'standard',
                'include_hkl_iocs' => $includeHklIocs, 'created_at' => $started,
                'total_files' => $total, 'inventory_bytes' => $bytes,
                'inventory_sha256' => hash_final($hash), 'inventory_coverage' => $stats,
            ];
            if (TNGDistributionPolicy::STANDARD_ONLY) {
                $manifest['distribution_policy'] = TNGDistributionPolicy::SCAN_POLICY;
            }
            $progress = [
                'scan_id' => $scanId, 'platform' => 'TNG', 'status' => 'completed', 'phase' => 'completed',
                'inventory_kind' => self::KIND, 'total_files' => $total, 'processed_files' => $total,
                'failed_files' => $stats['unreadable_files'], 'percentage' => 100,
                'current_file' => null, 'statistics' => $stats, 'started_at' => $started,
                'updated_at' => date(DATE_ATOM), 'completed_at' => date(DATE_ATOM),
            ];
            // Publish the manifest and completed status only after the list
            // is fully written. A failed initialization is never a clean scan.
            TNGScanStorage::writeJson($directory, self::MANIFEST, $manifest);
            TNGScanStorage::writeJson($directory, self::PROGRESS, $progress);
            return $progress;
        });
    }

    /** @param resource $handle */
    private function inventoryTree(string $root, $handle, \HashContext $hash,
        TNGDirectoryClassifier $classifier, array &$stats): void
    {
        $pending = [[$root, '']];
        while ($pending !== []) {
            [$current, $parent] = array_pop($pending);
            clearstatcache(true, $current);
            if (is_link($current) || !is_dir($current) || !is_readable($current)
                || !is_string($resolved = realpath($current)) || !TNGScanStorage::samePath($current, $resolved)) {
                $stats['skipped_directories']++;
                continue;
            }
            try {
                $iterator = new FilesystemIterator($current, FilesystemIterator::SKIP_DOTS);
                foreach ($iterator as $entry) {
                    $name = $entry->getFilename();
                    if (preg_match('/[\x00-\x1f\x7f:]/', $name) === 1
                        || (DIRECTORY_SEPARATOR === '/' && str_contains($name, '\\'))
                        || rtrim($name, ". ") === '' || preg_match('//u', $name) !== 1) {
                        $stats['skipped_entries']++;
                        continue;
                    }
                    $relative = $parent === '' ? $name : $parent . '/' . $name;
                    $absolute = $entry->getPathname();
                    clearstatcache(true, $absolute);
                    if ($entry->isLink()) {
                        $stats['skipped_links_or_aliases']++;
                        continue;
                    }
                    $resolved = realpath($absolute);
                    if ($resolved === false) {
                        $stats['skipped_entries']++;
                        continue;
                    }
                    if (!TNGScanStorage::samePath($absolute, $resolved)) {
                        $stats['skipped_links_or_aliases']++;
                        continue;
                    }
                    if ($entry->isDir()) {
                        $pending[] = [$resolved, $relative];
                        continue;
                    }
                    if (!$entry->isFile()) {
                        $stats['skipped_entries']++;
                        continue;
                    }
                    $readable = is_readable($resolved);
                    $classification = $classifier->classifyRelative($parent);
                    $record = [
                        'relative_path' => $relative, 'status' => $readable ? 'processed' : 'failed',
                        'directory_category' => $classification['category'], 'location' => $classification['location'],
                    ];
                    $line = TNGScanStorage::jsonLine($record, TNGScanStorage::MAX_INVENTORY_LINE);
                    TNGScanStorage::writeAll($handle, $line);
                    hash_update($hash, $line);
                    $stats['listed_files']++;
                    if (!$readable) {
                        $stats['unreadable_files']++;
                    }
                    $category = $classification['category'];
                    $stats['categories'][$category] = ($stats['categories'][$category] ?? 0) + 1;
                }
            } catch (UnexpectedValueException $exception) {
                // Directory iterator failures are coverage gaps, not silent skips.
                $stats['skipped_directories']++;
            }
        }
    }
}
