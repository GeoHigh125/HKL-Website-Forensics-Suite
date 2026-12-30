<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\PathGuard;

/** Read-only platform recognition; no PHP from the target is executed. */
final class TNGDetector
{
    private const MAX_VERSION_BYTES = 131072;

    private const REQUIRED_FILES = [
        'begin.php',
        'genlib.php',
        'getperson.php',
        'pedigree.php',
    ];

    private const OPTIONAL_FILES = [
        'tng_begin.php',
        'globallib.php',
        'familygroup.php',
        'showmedia.php',
        'admin_setup.php',
        'config.php',
        'version.php',
        'tng_version.php',
    ];

    private const OPTIONAL_DIRECTORIES = [
        'templates',
        'languages',
        'photos',
        'documents',
        'media',
        'mods',
    ];

    // Fixed candidates only: configuration files are never opened.
    // Candidate names and literal syntax are provisional until checked on TNG 15.0.5.
    private const VERSION_FILES = [
        'version.php',
        'tng_version.php',
        'begin.php',
        'tng_begin.php',
        'genlib.php',
        'globallib.php',
    ];

    /**
     * Same result structure as MediaWikiDetector, with optional version_source.
     * Recognition identifies a file layout, not the authenticity of its content.
     *
     * @return array{
     *     platform: string,
     *     recognized: bool,
     *     version: string|null,
     *     root_path: string,
     *     required_checks: array<string, bool>,
     *     optional_checks: array<string, bool>,
     *     missing_required: list<string>,
     *     warnings: list<string>,
     *     version_source: string|null
     * }
     */
    public function detect(string $targetPath): array
    {
        $root = PathGuard::requireReadableDirectory($targetPath);
        $required = [];
        $optional = [];
        $missing = [];
        $warnings = [];

        foreach (self::REQUIRED_FILES as $name) {
            $required[$name] = $this->localEntry($root, $name, false) !== null;
            if (!$required[$name]) {
                $missing[] = $name;
            }
        }

        foreach (self::OPTIONAL_FILES as $name) {
            $optional[$name] = $this->localEntry($root, $name, false) !== null;
        }
        foreach (self::OPTIONAL_DIRECTORIES as $name) {
            $optional[$name] = $this->localEntry($root, $name, true) !== null;
        }

        $recognized = $missing === [];
        $version = null;
        $source = null;
        if (!$recognized) {
            $warnings[] = 'De map bevat niet alle vereiste TNG-structuurkenmerken.';
        } else {
            [$version, $source] = $this->detectVersion($root, $warnings);
            if (!$optional['config.php']) {
                $warnings[] = 'config.php ontbreekt of is geen regulier lokaal bestand. Dit kan bij een onvolledige kopie voorkomen.';
            }
        }

        return [
            'platform' => 'TNG',
            'recognized' => $recognized,
            'version' => $version,
            'root_path' => $root,
            'required_checks' => $required,
            'optional_checks' => $optional,
            'missing_required' => $missing,
            'warnings' => $warnings,
            'version_source' => $source,
        ];
    }

    /** Only entries immediately inside the resolved scan root are eligible. */
    private function localEntry(string $root, string $name, bool $directory): ?string
    {
        $path = rtrim($root, '/\\') . DIRECTORY_SEPARATOR . $name;
        clearstatcache(true, $path);
        if (is_link($path)) {
            return null;
        }
        if ($directory ? !is_dir($path) : !is_file($path)) {
            return null;
        }

        $resolved = realpath($path);
        if ($resolved === false) {
            return null;
        }

        // Also reject aliases/junctions that resolve outside the scan root.
        $samePath = DIRECTORY_SEPARATOR === '\\'
            ? strcasecmp($resolved, $path) === 0
            : $resolved === $path;

        return $samePath ? $path : null;
    }

    /** @param list<string> $warnings @return array{?string, ?string} */
    private function detectVersion(string $root, array &$warnings): array
    {
        $found = [];
        foreach (self::VERSION_FILES as $name) {
            $path = $this->localEntry($root, $name, false);
            if ($path === null || !is_readable($path)) {
                continue;
            }
            // Read no more than the limit plus one, even if the file grows.
            $source = @file_get_contents($path, false, null, 0, self::MAX_VERSION_BYTES + 1);
            if ($source === false || strlen($source) > self::MAX_VERSION_BYTES) {
                continue;
            }
            foreach ($this->extractVersions($source) as $version) {
                $found[$version] ??= $name;
            }
        }

        if (count($found) !== 1) {
            $warnings[] = $found === []
                ? 'Geen eenduidige letterlijke TNG-versievermelding gevonden.'
                : 'Tegenstrijdige TNG-versievermeldingen gevonden; versie blijft onbekend.';
            return [null, null];
        }

        $version = (string) array_key_first($found);
        return [$version, $found[$version]];
    }

    /** Extract literal direct assignments to $tng_version, never evaluate code. */
    private function extractVersions(string $source): array
    {
        $tokens = array_values(array_filter(
            token_get_all($source),
            static fn ($token): bool => !is_array($token)
                || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)
        ));
        $versions = [];
        $count = count($tokens);
        for ($i = 1; $i + 3 < $count; $i++) {
            $token = $tokens[$i];
            if (!is_array($token) || $token[0] !== T_VARIABLE || $token[1] !== '$tng_version') {
                continue;
            }
            // Require a direct statement, not an object member or string interpolation.
            $previous = $tokens[$i - 1];
            if (!(is_array($previous) && $previous[0] === T_OPEN_TAG)
                && !in_array($previous, [';', '{', '}'], true)) {
                continue;
            }
            $literal = $tokens[$i + 2];
            if ($tokens[$i + 1] !== '=' || !is_array($literal)
                || $literal[0] !== T_CONSTANT_ENCAPSED_STRING) {
                continue;
            }
            $end = $tokens[$i + 3];
            if ($end !== ';' && !(is_array($end) && $end[0] === T_CLOSE_TAG)) {
                continue;
            }
            $value = substr($literal[1], 1, -1);
            if (preg_match('/\A[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:[-.](?:dev|alpha|beta|rc)[0-9]{0,3})?\z/i', $value) === 1) {
                $versions[] = $value;
            }
        }

        return array_values(array_unique($versions));
    }
}
