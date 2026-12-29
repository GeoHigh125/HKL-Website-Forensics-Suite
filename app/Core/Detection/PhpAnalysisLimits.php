<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use RuntimeException;

/**
 * Conservatief geheugenbeleid voor statische PHP-bronanalyse.
 * Een schatting is geen harde bovengrens voor de Zend-tokenizer.
 */
final class PhpAnalysisLimits
{
    public const MAX_DIRECT_BYTES = 192 * 1024;
    public const MAX_SOURCE_BYTES = 8 * 1024 * 1024;
    public const MAX_FALLBACK_BYTES = 16 * 1024 * 1024;
    public const CHUNK_BYTES = 64 * 1024;
    public const WORKER_MEMORY_MB = 512;
    public const WORKER_TIMEOUT_SECONDS = 12.0;

    private const ESTIMATED_TOKEN_BYTES_PER_SOURCE_BYTE = 512;
    private const RESERVE_BYTES = 24 * 1024 * 1024;

    /**
     * -1 staat voor onbeperkt PHP-geheugen; de eigen bestandsgrenzen
     * blijven ook dan gelden. null betekent een onbekende instelling.
     */
    public static function parseMemoryLimit(string $value): ?int
    {
        $value = trim($value);
        if ($value === '-1') {
            return -1;
        }

        if (preg_match('/^(\d+)\s*([KMG]?)$/iD', $value, $match) !== 1) {
            return null;
        }

        $multiplier = match (strtoupper($match[2])) {
            'K' => 1024,
            'M' => 1024 * 1024,
            'G' => 1024 * 1024 * 1024,
            default => 1,
        };

        // Behandel onrealistisch hoge of overlopende waarden conservatief.
        $number = (float) $match[1];
        if ($number >= PHP_INT_MAX / $multiplier) {
            return null;
        }

        return (int) $number * $multiplier;
    }

    public static function hasMemoryHeadroom(int $required): bool
    {
        $limit = self::parseMemoryLimit((string) ini_get('memory_limit'));
        if ($limit === null || $required < 0) {
            return false;
        }
        return $limit === -1 || $limit - memory_get_usage(true) >= $required;
    }

    public static function canAnalyseInProcess(int $bytes): bool
    {
        if ($bytes < 0 || $bytes > self::MAX_DIRECT_BYTES) {
            return false;
        }

        $required = self::RESERVE_BYTES
            + $bytes * self::ESTIMATED_TOKEN_BYTES_PER_SOURCE_BYTE;

        return self::hasMemoryHeadroom($required);
    }

    public static function assertTokenizationAllowed(
        int $bytes,
        bool $isolatedProcess
    ): void {
        if ($bytes < 0 || $bytes > self::MAX_SOURCE_BYTES) {
            throw new RuntimeException('HKL: harde bestandsgroottegrens overschreden.');
        }

        // Alleen de afzonderlijke worker mag de in-process-grens passeren.
        if (!$isolatedProcess && !self::canAnalyseInProcess($bytes)) {
            throw new RuntimeException('HKL: te weinig veilig werkgeheugen voor tokenisatie in dit proces.');
        }
    }

    /**
     * Leest alleen een regulier lokaal bestand als tekst, met een harde
     * bovengrens, ook wanneer het bestand na de inventarisatie is gegroeid.
     * De gescande bron wordt nooit uitgevoerd.
     */
    public static function readSource(string $path, int $maxBytes): string
    {
        if ($maxBytes < 0 || $maxBytes > self::MAX_SOURCE_BYTES) {
            throw new RuntimeException('HKL: ongeldige leesgrens.');
        }

        clearstatcache(true, $path);
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            throw new RuntimeException('HKL: bronbestand ontbreekt of is niet leesbaar.');
        }

        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            throw new RuntimeException('HKL: bronbestand kon niet worden geopend.');
        }

        try {
            $before = fstat($handle);
            if ($before === false || $before['size'] < 0
                || $before['size'] > $maxBytes
            ) {
                throw new RuntimeException('HKL: bestand groter dan de toegestane leesgrens.');
            }

            // Maximaal één extra byte om groei na de groottecontrole te herkennen.
            $source = stream_get_contents($handle, (int) $before['size'] + 1);
            $after = fstat($handle);

            if ($source === false || $after === false
                || strlen($source) !== (int) $before['size']
                || $before['size'] !== $after['size']
                || $before['mtime'] !== $after['mtime']
            ) {
                throw new RuntimeException('HKL: bronbestand is gewijzigd of kon niet volledig worden gelezen.');
            }

            return $source;
        } finally {
            fclose($handle);
        }
    }
}
