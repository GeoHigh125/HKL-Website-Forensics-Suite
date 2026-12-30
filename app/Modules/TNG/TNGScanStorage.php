<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\PathGuard;
use RuntimeException;

/** Local, private scan output. Never write into a source tree. */
final class TNGScanStorage
{
    public const MAX_JSON_BYTES = 1048576;
    public const MAX_INVENTORY_LINE = 262144;
    public const MAX_FINDING_LINE = 1048576;
    private const LOCK_FILE = '.tng-risk.lock';

    public static function samePath(string $first, string $second): bool
    {
        return self::normalized($first) === self::normalized($second);
    }

    private static function normalized(string $path): string
    {
        $path = DIRECTORY_SEPARATOR === '\\' ? strtolower(str_replace('\\', '/', $path)) : $path;
        return rtrim($path, '/');
    }

    public static function requireSeparateSource(string $source, string $storage): void
    {
        $source = self::normalized($source);
        $storage = self::normalized($storage);
        if ($source === $storage || str_starts_with($storage, $source . '/')
            || str_starts_with($source, $storage . '/')) {
            throw new RuntimeException('Scanbron en opslag moeten gescheiden lokale mappen zijn.');
        }
    }

    public static function scansDirectory(string $storagePath, bool $create = false): string
    {
        $root = PathGuard::requireReadableDirectory($storagePath);
        $path = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'scans';
        if ($create && !file_exists($path) && !is_link($path)) {
            if (!@mkdir($path, 0700) && !is_dir($path)) {
                throw new RuntimeException('Scanopslag kon niet worden aangemaakt.');
            }
        }
        return self::requirePhysicalDirectory($path);
    }

    public static function scanDirectory(string $scanId, string $storagePath, bool $create = false): string
    {
        if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9_-]{0,95}\z/D', $scanId) !== 1) {
            throw new RuntimeException('Ongeldig scan-ID.');
        }
        $path = self::scansDirectory($storagePath, $create) . DIRECTORY_SEPARATOR . $scanId;
        if ($create) {
            if (file_exists($path) || is_link($path) || !@mkdir($path, 0700)) {
                throw new RuntimeException('Scanmap bestaat al of kon niet worden aangemaakt.');
            }
        }
        return self::requirePhysicalDirectory($path);
    }

    private static function requirePhysicalDirectory(string $path): string
    {
        clearstatcache(true, $path);
        $resolved = realpath($path);
        if ($resolved === false || is_link($path) || !is_dir($resolved)
            || !self::samePath($path, $resolved)) {
            throw new RuntimeException('Scanmap ontbreekt of is een alias.');
        }
        return $resolved;
    }

    public static function file(string $directory, string $name, bool $required = true): string
    {
        // Only fixed private filenames or random temporary filenames.
        if (preg_match('/\A[A-Za-z0-9_.-]+\z/D', $name) !== 1 || in_array($name, ['.', '..'], true)) {
            throw new RuntimeException('Ongeldige opslagbestandsnaam.');
        }
        $path = $directory . DIRECTORY_SEPARATOR . $name;
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new RuntimeException('Opslagbestand is een symbolische koppeling.');
        }
        if (file_exists($path)) {
            $resolved = realpath($path);
            if ($resolved === false || !is_file($path) || !self::samePath($resolved, $path)) {
                throw new RuntimeException('Ongeldig fysiek opslagbestand.');
            }
            $stat = @stat($path);
            if ($stat === false || ($stat['nlink'] ?? 1) > 1) {
                throw new RuntimeException('Opslagbestand is onleesbaar of heeft meerdere harde koppelingen.');
            }
        } elseif ($required) {
            throw new RuntimeException('Vereist opslagbestand ontbreekt: ' . $name);
        }
        return $path;
    }

    public static function locked(string $directory, callable $action): mixed
    {
        $path = self::file($directory, self::LOCK_FILE, false);
        $handle = @fopen($path, 'c+b');
        if ($handle === false) {
            throw new RuntimeException('Scanvergrendeling kon niet worden geopend.');
        }
        try {
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('Deze TNG-scan is bezig; probeer opnieuw na de huidige batch.');
            }
            try {
                return $action();
            } finally {
                flock($handle, LOCK_UN);
            }
        } finally {
            fclose($handle);
        }
    }

    public static function readJson(string $directory, string $name): array
    {
        $path = self::file($directory, $name);
        $contents = @file_get_contents($path, false, null, 0, self::MAX_JSON_BYTES + 1);
        if (!is_string($contents) || strlen($contents) > self::MAX_JSON_BYTES) {
            throw new RuntimeException('JSON-opslag niet leesbaar of te groot: ' . $name);
        }
        $data = json_decode($contents, true, 64, JSON_THROW_ON_ERROR);
        if (!is_array($data)) {
            throw new RuntimeException('Ongeldige JSON-opslag: ' . $name);
        }
        return $data;
    }

    /** Atomic replacement on the same local filesystem; never unlink old checkpoint. */
    public static function writeJson(string $directory, string $name, array $data): void
    {
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            | JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION) . "\n";
        if (strlen($json) > self::MAX_JSON_BYTES) {
            throw new RuntimeException('JSON-opslag is te groot.');
        }
        $target = self::file($directory, $name, false);
        $temporary = self::file($directory, '.tmp-' . bin2hex(random_bytes(12)), false);
        $handle = @fopen($temporary, 'x+b');
        if ($handle === false) {
            throw new RuntimeException('Tijdelijk checkpoint kon niet worden gemaakt.');
        }
        try {
            try {
                self::writeAll($handle, $json);
                self::flush($handle);
            } finally {
                fclose($handle);
            }
            if (!@rename($temporary, $target)) {
                throw new RuntimeException('Checkpoint kon niet atomair worden vervangen; het vorige blijft geldig.');
            }
        } finally {
            if (is_file($temporary)) {
                @unlink($temporary);
            }
        }
    }

    /** @param resource $handle */
    public static function writeAll($handle, string $text): void
    {
        $length = strlen($text);
        $offset = 0;
        while ($offset < $length) {
            $written = @fwrite($handle, substr($text, $offset));
            if ($written === false || $written === 0) {
                throw new RuntimeException('Opslag kon niet volledig worden geschreven.');
            }
            $offset += $written;
        }
    }

    /** @param resource $handle */
    public static function flush($handle): void
    {
        if (!fflush($handle)) {
            throw new RuntimeException('Opslag kon niet worden geflusht.');
        }
    }

    public static function jsonLine(array $row, int $maxBytes): string
    {
        $line = json_encode($row, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION) . "\n";
        if (strlen($line) > $maxBytes) {
            throw new RuntimeException('JSONL-record overschrijdt de veilige leesgrens.');
        }
        return $line;
    }

    /** @param resource $handle */
    public static function readLine($handle, int $maxBytes): ?array
    {
        $line = fgets($handle, $maxBytes + 1);
        if ($line === false) {
            if (!feof($handle)) {
                throw new RuntimeException('JSONL-leesfout.');
            }
            return null;
        }
        if (!str_ends_with($line, "\n") || strlen($line) > $maxBytes) {
            throw new RuntimeException('Onvolledig of te groot JSONL-record.');
        }
        $row = json_decode($line, true, 64, JSON_THROW_ON_ERROR);
        if (!is_array($row) || array_is_list($row)) {
            throw new RuntimeException('JSONL-record is geen object.');
        }
        return $row;
    }
}
