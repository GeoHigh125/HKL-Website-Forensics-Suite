<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use FilesystemIterator;
use HKL\Forensics\Core\PathGuard;
use InvalidArgumentException;
use UnexpectedValueException;

/**
 * Classifies the function suggested by a TNG directory path.
 *
 * The result is context for inventory and later analysis, NOT an allowlist.
 * No target PHP, configuration, database or media content is read or executed.
 */
final class TNGDirectoryClassifier
{
    /** @var array<string, array{string, string, string, string}> */
    private const DEFAULT_DIRECTORIES = [
        // category, location, origin, explanation
        'admin' => ['core', 'source', 'tng-layout', 'Map voor beheeronderdelen; inhoud en herkomst niet geverifieerd.'],
        'classes' => ['core', 'source', 'tng-layout', 'Map voor PHP-klassen en bibliotheken.'],
        'languages' => ['languages', 'source', 'tng-layout', 'Taalbestanden; PHP blijft analyseplichtig.'],
        'templates' => ['template', 'source', 'tng-layout', 'Presentatietemplates; kunnen aangepaste code bevatten.'],
        'mods' => ['extension', 'mixed', 'tng-layout', 'Modbestanden en uitbreidingsmateriaal.'],
        'extensions' => ['extension', 'mixed', 'generic-layout', 'Mapnaam wijst op uitbreidingen; verpakking en herkomst onbekend.'],
        'css' => ['resources', 'source', 'tng-layout', 'Stylesheets en verwante resources.'],
        'js' => ['resources', 'source', 'tng-layout', 'JavaScript en verwante resources.'],
        'img' => ['resources', 'mixed', 'tng-layout', 'Afbeeldingen voor de presentatie; niet automatisch een uploadmap of vertrouwde bron.'],
        'font' => ['resources', 'mixed', 'tng-layout', 'Lettertypen en bijbehorende resources.'],
        'photos' => ['images', 'upload', 'tng-layout', 'Opslag voor genealogische foto’s.'],
        'documents' => ['images', 'upload', 'tng-layout', 'Opslag voor genealogische documenten.'],
        'headstones' => ['images', 'upload', 'tng-layout', 'Opslag voor grafsteenmateriaal.'],
        'media' => ['images', 'upload', 'tng-layout', 'Algemene mediaopslag.'],
        'histories' => ['history', 'mixed', 'tng-layout', 'Historieverhalen; kan zowel documenten als eigen PHP-pagina’s bevatten.'],
        'gendex' => ['export', 'data', 'tng-layout', 'Mapnaam wijst op genealogische indexexport.'],
        'gedcom' => ['gedcom', 'sensitive', 'tng-layout', 'Mogelijke GEDCOM-opslag; kan persoonsgegevens bevatten.'],
        'private' => ['private', 'sensitive', 'generic-layout', 'Mogelijk afgeschermde gegevens of code; naam bewijst geen toegangsbeveiliging.'],
        'cgi-bin' => ['cgi', 'mixed', 'generic-layout', 'Mogelijke CGI-map van de hostingomgeving; geen bewijs van TNG-core.'],
        'backups' => ['backup', 'sensitive', 'generic-layout', 'Mogelijke back-upbestanden; niet automatisch veilig of afgeschermd.'],
        'backup' => ['backup', 'sensitive', 'generic-layout', 'Mogelijke back-upbestanden; niet automatisch veilig of afgeschermd.'],
        'uploads' => ['images', 'upload', 'generic-layout', 'Mogelijke algemene uploadopslag.'],
        'upload' => ['images', 'upload', 'generic-layout', 'Mogelijke algemene uploadopslag.'],
        'cache' => ['cache', 'runtime', 'generic-layout', 'Mogelijke cacheopslag.'],
        'tmp' => ['cache', 'runtime', 'generic-layout', 'Mogelijke tijdelijke opslag.'],
        'temp' => ['cache', 'runtime', 'generic-layout', 'Mogelijke tijdelijke opslag.'],
        'sessions' => ['cache', 'runtime', 'generic-layout', 'Mogelijke sessieopslag; inhoud kan gevoelig zijn.'],
        'vendor' => ['vendor', 'source', 'generic-layout', 'Mogelijke externe bibliotheken; inhoud niet geverifieerd.'],
        'tests' => ['tests', 'source', 'generic-layout', 'Mogelijke testcode; nooit uitgesloten van detectie.'],
    ];

    /** Site-specific profile based on the directory names supplied by HKL. */
    private const HKL_DIRECTORIES = [
        'bidprentjes' => ['category' => 'images', 'location' => 'upload', 'reason' => 'HKL-collectiemap; aard van alle bestanden nog te controleren.'],
        'bot-trap' => ['category' => 'security', 'location' => 'mixed', 'reason' => 'Naam wijst op lokale botwering; werking en herkomst nog te controleren.'],
        'timeline_2.3.1' => ['category' => 'extension', 'location' => 'mixed', 'reason' => 'Naam wijst op een tijdlijnuitbreiding; herkomst nog te controleren.'],
        'hkl_gedcom' => ['category' => 'gedcom', 'location' => 'sensitive', 'reason' => 'Naam wijst op lokale GEDCOM-opslag; kan persoonsgegevens bevatten.'],
        'hkl_gena_backup' => ['category' => 'backup', 'location' => 'sensitive', 'reason' => 'Naam wijst op lokale genealogieback-ups; niet automatisch veilig of afgeschermd.'],
    ];

    private const CATEGORIES = [
        'core', 'languages', 'template', 'extension', 'resources', 'images',
        'history', 'export', 'gedcom', 'private', 'cgi', 'backup', 'cache',
        'vendor', 'tests', 'security', 'custom',
    ];

    private const LOCATIONS = [
        'source', 'mixed', 'upload', 'data', 'sensitive', 'runtime', 'unknown',
    ];

    /** @var array<string, array{string, string, string, string}> */
    private array $directories = self::DEFAULT_DIRECTORIES;

    /**
     * Custom mappings must be explicit, root-relative directory names.
     * They extend (not silently replace) the default layout.
     *
     * @param array<string, array{category: string, location: string, reason: string}> $customDirectories
     */
    public function __construct(array $customDirectories = [])
    {
        foreach ($customDirectories as $name => $definition) {
            if (!is_string($name) || !is_array($definition)
                || $name === '' || $name === '.' || $name === '..'
                || strpbrk($name, "/\\:\0") !== false || trim($name) !== $name
                || preg_match('/[\x00-\x1f\x7f]/', $name) === 1) {
                throw new InvalidArgumentException('Ongeldige naam voor een aanvullende TNG-hoofdmap.');
            }
            $key = strtolower($name);
            if (isset($this->directories[$key])) {
                throw new InvalidArgumentException('Mapnaam komt dubbel voor in de TNG-classificatie.');
            }
            $category = $definition['category'] ?? null;
            $location = $definition['location'] ?? null;
            $reason = $definition['reason'] ?? null;
            if (!in_array($category, self::CATEGORIES, true)
                || !in_array($location, self::LOCATIONS, true)
                || !is_string($reason) || trim($reason) === '') {
                throw new InvalidArgumentException('Ongeldige aanvullende TNG-mapclassificatie.');
            }
            $this->directories[$key] = [$category, $location, 'custom-profile', $reason];
        }
    }

    /** Explicit opt-in; installations elsewhere do not inherit HKL names. */
    public static function forHKL(): self
    {
        return new self(self::HKL_DIRECTORIES);
    }

    /**
     * Classify an existing, readable directory within the resolved scan root.
     * As in the existing inventory API, absolute_path is the canonical path.
     * @return array<string, mixed>
     */
    public function classify(string $rootPath, string $directoryPath): array
    {
        $root = PathGuard::requireReadableDirectory($rootPath);
        if (is_link($directoryPath)) {
            throw new InvalidArgumentException('Symbolische mappen worden niet direct geclassificeerd.');
        }
        $directory = PathGuard::requireReadableDirectory($directoryPath);
        $relative = $this->relativePath($root, $directory);

        return ['absolute_path' => $directory] + $this->classifyPhysicalRelative($relative);
    }

    /**
     * Classify an already root-relative directory path, without filesystem I/O.
     * The first whole segment determines the category, including descendants.
     * No implicit source exception is made for embedded names like "tests".
     * @return array<string, mixed>
     */
    public function classifyRelative(string $relativePath): array
    {
        $path = str_replace('\\', '/', $relativePath);
        if (str_starts_with($path, '/') || preg_match('/^[a-z]:/i', $path) === 1
            || preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            throw new InvalidArgumentException('Verwacht een geldig pad relatief aan de TNG-hoofdmap.');
        }
        $path = rtrim($path, '/');
        if ($path === '') {
            return $this->result('', 'root', 'unknown', 'tng-layout', null, true,
                'Hoofdmap van de onderzochte TNG-installatie.');
        }
        $segments = explode('/', $path);
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..' || str_contains($segment, ':')) {
                throw new InvalidArgumentException('Ongeldige segmenten in het relatieve TNG-pad.');
            }
        }

        $key = strtolower($segments[0]);
        if (!isset($this->directories[$key])) {
            return $this->result($path, 'unknown', 'unknown', 'unclassified', $segments[0], false,
                'Geen geconfigureerde classificatie voor deze hoofdmap; nader onderzoek kan nodig zijn.');
        }

        [$category, $location, $origin, $reason] = $this->directories[$key];
        $component = in_array($category, ['extension', 'template', 'languages', 'vendor'], true)
            ? ($segments[1] ?? $segments[0])
            : $segments[0];

        return $this->result($path, $category, $location, $origin, $component, true, $reason);
    }

    /**
     * Directory inventory only; no file reading. With recursive=false the
     * root and its immediate directories are returned. Aliases/junctions
     * and inaccessible directories are reported as skipped, never entered.
     * @return list<array<string, mixed>>
     */
    public function classifyTree(string $rootPath, bool $recursive = true): array
    {
        $root = PathGuard::requireReadableDirectory($rootPath);
        $results = [['absolute_path' => $root] + $this->classifyRelative('')];
        $pending = [$root];
        while ($pending !== []) {
            $parent = array_pop($pending);
            try {
                $iterator = new FilesystemIterator($parent, FilesystemIterator::SKIP_DOTS);
                foreach ($iterator as $entry) {
                    if (!$entry->isDir()) {
                        continue;
                    }
                    $path = $entry->getPathname();
                    $relative = $this->relativePath($root, $path);
                    clearstatcache(true, $path);
                    $resolved = realpath($path);
                    if ($entry->isLink() || $resolved === false
                        || !$this->samePath($path, $resolved) || !is_readable($path)) {
                        $results[] = $this->skipped($path, $relative, 'Maplink, alias of onleesbare map: niet doorlopen.');
                        continue;
                    }
                    try {
                        $results[] = ['absolute_path' => $resolved] + $this->classifyPhysicalRelative($relative);
                    } catch (InvalidArgumentException $exception) {
                        $results[] = $this->skipped($path, $relative, 'Mapnaam kan niet betrouwbaar worden geclassificeerd; niet doorlopen.');
                        continue;
                    }
                    if ($recursive) {
                        $pending[] = $resolved;
                    }
                }
            } catch (UnexpectedValueException $exception) {
                // A directory can disappear or become unreadable during traversal.
                // Keep one explicit record; do not silently discard its subtree.
                $relative = $this->relativePath($root, $parent);
                foreach ($results as $index => $record) {
                    if ($record['relative_path'] === $relative) {
                        $results[$index] = $this->skipped($parent, $relative, 'Mapinhoud niet toegankelijk tijdens inventarisatie.');
                        break;
                    }
                }
            }
        }

        usort($results, static fn (array $a, array $b): int => strcmp($a['relative_path'], $b['relative_path']));
        return $results;
    }

    /** Physical paths use the native separator; on Unix a backslash is literal. */
    private function normalizePhysical(string $path): string
    {
        return DIRECTORY_SEPARATOR === '\\' ? str_replace('\\', '/', $path) : $path;
    }

    private function samePath(string $first, string $second): bool
    {
        $first = $this->normalizePhysical($first);
        $second = $this->normalizePhysical($second);
        return DIRECTORY_SEPARATOR === '\\' ? strcasecmp($first, $second) === 0 : $first === $second;
    }

    private function relativePath(string $root, string $directory): string
    {
        $root = rtrim($this->normalizePhysical($root), '/');
        $directory = rtrim($this->normalizePhysical($directory), '/');
        if ($this->samePath($root, $directory)) {
            return '';
        }
        $prefix = $root . '/';
        if (!$this->samePath($prefix, substr($directory, 0, strlen($prefix)))) {
            throw new InvalidArgumentException('De map ligt niet binnen de TNG-hoofdmap.');
        }
        return substr($directory, strlen($prefix));
    }

    /** Do not mistake a literal Unix backslash for a directory separator. */
    private function classifyPhysicalRelative(string $relative): array
    {
        if (DIRECTORY_SEPARATOR === '/' && str_contains($relative, '\\')) {
            throw new InvalidArgumentException('Een letterlijk backslash-teken in een Unix-mapnaam is niet ondersteund.');
        }
        return $this->classifyRelative($relative);
    }

    private function result(
        string $path, string $category, string $location, string $origin,
        ?string $component, bool $known, string $reason
    ): array {
        return [
            'relative_path' => $path,
            'category' => $category,
            'component' => $component,
            'known' => $known,
            'reason' => $reason,
            'location' => $location,
            'origin' => $origin,
            'skipped' => false,
        ];
    }

    private function skipped(string $absolute, string $relative, string $reason): array
    {
        $record = ['absolute_path' => $absolute] + $this->result(
            $relative, 'unknown', 'unknown', 'unclassified', null, false, $reason
        );
        $record['skipped'] = true;
        return $record;
    }
}
