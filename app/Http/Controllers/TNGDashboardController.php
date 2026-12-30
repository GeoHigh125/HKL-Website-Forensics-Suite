<?php

declare(strict_types=1);

namespace HKL\Forensics\Http\Controllers;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Modules\TNG\BatchTNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGScanInventory;
use HKL\Forensics\Modules\TNG\TNGScanStorage;
use InvalidArgumentException;
use RuntimeException;

/** Local TNG API. Separate from the MediaWiki API; the stored manifest is authoritative. */
final class TNGDashboardController
{
    public function __construct(private readonly string $storagePath)
    {
    }

    /** Reject non-loopback clients and DNS rebinding (also for the HTML page). */
    public static function isLocal(array $server): bool
    {
        $remote = $server['REMOTE_ADDR'] ?? '';
        $host = $server['HTTP_HOST'] ?? '';
        return is_string($remote) && in_array($remote, ['127.0.0.1', '::1'], true)
            && is_string($host)
            && preg_match('/\A(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?\z/iD', $host) === 1;
    }

    public static function isLocalJsonPost(array $server): bool
    {
        if (!self::isLocal($server) || ($server['REQUEST_METHOD'] ?? '') !== 'POST'
            || ($server['HTTP_X_HKL_LOCAL'] ?? '') !== '1'
            || !is_string($server['CONTENT_TYPE'] ?? null)
            || strtolower(trim(explode(';', $server['CONTENT_TYPE'], 2)[0])) !== 'application/json') {
            return false;
        }
        // No CORS. A cross-origin browser cannot send this custom header
        // without an approved preflight. Also reject an unexpected Origin.
        if (isset($server['HTTP_SEC_FETCH_SITE'])
            && !in_array($server['HTTP_SEC_FETCH_SITE'], ['same-origin', 'none'], true)) {
            return false;
        }
        if (isset($server['HTTP_ORIGIN'])) {
            $scheme = !empty($server['HTTPS']) && $server['HTTPS'] !== 'off' ? 'https' : 'http';
            if ($server['HTTP_ORIGIN'] !== $scheme . '://' . $server['HTTP_HOST']) {
                return false;
            }
        }
        return true;
    }

    public function dispatch(string $action, array $request): array
    {
        $allowed = match ($action) {
            'start' => ['scan_id', 'scan_path', 'use_hkl_profile', 'include_hkl_iocs'],
            'open', 'review-reference' => ['scan_id'],
            'batch' => ['scan_id', 'batch_size'],
            'findings' => ['scan_id', 'severity', 'limit', 'offset'],
            default => throw new InvalidArgumentException('Onbekende TNG-actie.'),
        };
        if (array_diff(array_keys($request), $allowed) !== []) {
            throw new InvalidArgumentException('Onbekende of ongeldige invoervelden.');
        }
        $id = $request['scan_id'] ?? null;
        if (!is_string($id) || preg_match('/\AHKL-TNG-[0-9]{8}-[0-9]{6}-[a-f0-9]{10}\z/D', $id) !== 1) {
            throw new InvalidArgumentException('Ongeldig TNG-scan-ID. Gebruik het ID uit de scanmap.');
        }
        $scanner = new BatchTNGRiskScanner();

        if ($action === 'start') {
            $path = $request['scan_path'] ?? null;
            $hkl = $request['use_hkl_profile'] ?? false;
            $iocs = $request['include_hkl_iocs'] ?? false;
            if (!is_string($path) || strlen($path) > 4096 || preg_match('/[\x00-\x1f\x7f]/', $path) === 1
                || !is_bool($hkl) || !is_bool($iocs)) {
                throw new InvalidArgumentException('Ongeldig scanpad of profiel.');
            }
            TNGDistributionPolicy::requireOptions($hkl, $iocs);
            $path = trim($path);
            // Accept an absolute local path only; no URL, stream wrapper or UNC share.
            $absolute = DIRECTORY_SEPARATOR === '\\'
                ? preg_match('~\A[A-Za-z]:[\\\\/]~D', $path) === 1
                : str_starts_with($path, '/') && !str_starts_with($path, '//');
            if (!$absolute) {
                throw new InvalidArgumentException('Geef het absolute pad van een lokale TNG-kopie op.');
            }
            $inventory = (new TNGScanInventory())->initialize($id, $path, $this->storagePath, $hkl, $iocs);
            return ['success' => true, 'scan_id' => $id, 'inventory' => $inventory];
        }

        if ($action === 'open') {
            $directory = TNGScanStorage::scanDirectory($id, $this->storagePath);
            $checkpoint = TNGScanStorage::file($directory, BatchTNGRiskScanner::PROGRESS, false);
            // Existing reports can be opened even if the original disk is offline.
            // Every method verifies the immutable TNG manifest and checkpoint.
            $progress = is_file($checkpoint)
                ? $scanner->progress($id, $this->storagePath)
                : $scanner->initialize($id, $this->storagePath);
            $inventory = TNGScanStorage::readJson($directory, TNGScanInventory::PROGRESS);
            return ['success' => true, 'scan_id' => $id, 'inventory' => $inventory,
                'progress' => self::publicProgress($progress)];
        }

        if ($action === 'review-reference') {
            return ['success' => true, 'scan_id' => $id,
                'reference' => $scanner->reviewReference($id, $this->storagePath)];
        }

        if ($action === 'batch') {
            $size = self::integer($request, 'batch_size', 100, 1, 250);
            $progress = $scanner->processBatch($id, $this->storagePath, $size);
            return ['success' => true, 'scan_id' => $id, 'progress' => self::publicProgress($progress)];
        }

        $severity = $request['severity'] ?? null;
        if ($severity !== null && !in_array($severity, ['critical', 'high', 'medium', 'low'], true)) {
            throw new InvalidArgumentException('Ongeldig ernstfilter.');
        }
        $limit = self::integer($request, 'limit', 25, 1, 50);
        $offset = self::integer($request, 'offset', 0, 0, PHP_INT_MAX);
        $progress = $scanner->progress($id, $this->storagePath);
        if ($progress['status'] !== 'completed') {
            throw new RuntimeException('Voltooi de risicoanalyse voordat je het eindrapport opent.');
        }
        // Keep responses bounded even if individual findings have extensive evidence.
        while (true) {
            try {
                $page = $scanner->findingsPage($id, $this->storagePath, $severity, $limit, $offset);
                break;
            } catch (RuntimeException $exception) {
                if ($limit === 1 || $exception->getMessage() !== 'Rapportpagina te groot; kies een kleinere limiet.') {
                    throw $exception;
                }
                $limit = max(1, intdiv($limit, 2));
            }
        }
        return ['success' => true, 'scan_id' => $id, 'severity' => $severity, 'page' => $page];
    }

    private static function integer(array $request, string $key, int $default, int $min, int $max): int
    {
        $value = $request[$key] ?? $default;
        if (!is_int($value) || $value < $min || $value > $max) {
            throw new InvalidArgumentException('Ongeldige numerieke instelling: ' . $key);
        }
        return $value;
    }

    private static function publicProgress(array $progress): array
    {
        unset($progress['inventory_offset'], $progress['findings_bytes'], $progress['inventory_sha256']);
        return $progress;
    }
}
