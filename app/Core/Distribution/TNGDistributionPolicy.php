<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Distribution;

use InvalidArgumentException;
use RuntimeException;

/**
 * Build-time policy. No request parameter, environment variable or scan
 * manifest can select the edition. The release builder must install the
 * standard-only variant and omit the internal profile entirely.
 */
final class TNGDistributionPolicy
{
    public const STANDARD_ONLY = false;
    public const SCAN_POLICY = 'tng-standard-v1';

    public static function requireInternal(): void
    {
        if (self::STANDARD_ONLY) {
            throw new InvalidArgumentException('Interne profielen zijn niet beschikbaar in de standaardeditie.');
        }
    }

    public static function requireOptions(bool $customProfile, bool $historicalIndicators): void
    {
        if ($customProfile || $historicalIndicators) {
            self::requireInternal();
        }
    }

    public static function requireManifest(array $manifest): void
    {
        if (self::STANDARD_ONLY
            && (($manifest['platform'] ?? null) !== 'TNG'
                || ($manifest['map_profile'] ?? null) !== 'standard'
                || ($manifest['include_hkl_iocs'] ?? null) !== false
                || ($manifest['distribution_policy'] ?? null) !== self::SCAN_POLICY)) {
            throw new RuntimeException('Scan is niet afkomstig uit de standaardeditie. Start een nieuwe lokale scan.');
        }
    }

    /** Reject relative paths, wrappers, control characters and UNC syntax. */
    public static function requireLocalSource(string $path): void
    {
        if (!self::STANDARD_ONLY) {
            return;
        }
        $absolute = DIRECTORY_SEPARATOR === '\\'
            ? preg_match('~\A[A-Za-z]:[\\\\/]~D', $path) === 1
            : str_starts_with($path, '/') && !str_starts_with($path, '//');
        if (!$absolute || strlen($path) > 4096 || preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            throw new InvalidArgumentException('Geef het absolute pad van een lokale TNG-kopie op.');
        }
    }
}
