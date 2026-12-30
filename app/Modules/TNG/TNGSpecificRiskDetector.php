<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\Detection\FindingConsolidator;
use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\PathGuard;
use InvalidArgumentException;

/**
 * TNG-specific metadata and bounded Apache configuration checks.
 *
 * Findings indicate review priority, never proof of malware.
 * No target code is executed. PHP/content analysis is a separate layer.
 */
final class TNGSpecificRiskDetector
{
    public const MAX_HTACCESS_BYTES = 65536;

    private const SERVER_EXTENSIONS = [
        'phtml', 'pht', 'phtm', 'phar', 'cgi', 'fcgi', 'pl', 'py',
        'sh', 'bash', 'asp', 'aspx', 'jsp', 'exe', 'bat', 'cmd', 'ps1',
    ];

    private const DATA_EXTENSIONS = [
        'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'svg', 'tif', 'tiff',
        'pdf', 'doc', 'docx', 'odt', 'rtf', 'xls', 'xlsx', 'txt', 'log',
        'html', 'htm', 'xml', 'json', 'csv', 'ged', 'gedcom', 'zip', 'gz',
        'mp3', 'mp4', 'wav', 'mov',
    ];

    private const GENERIC_SHELL_NAMES = [
        'wso.php', 'c99.php', 'r57.php', 'webshell.php',
        'backdoor.php', 'filesman.php',
    ];

    private const CONFIG_BACKUP_NAMES = [
        'config.php', 'customconfig.php', 'mmconfig.php', 'database.php',
        'dbconfig.php', 'localsettings.php', 'wp-config.php',
    ];

    public function __construct(
        private readonly TNGDirectoryClassifier $classifier = new TNGDirectoryClassifier(),
        private readonly bool $includeHklIncidentIndicators = false,
    ) {
    }

    /** The layout and the incident-name profile are independently selectable. */
    public static function forHKL(bool $includeIncidentIndicators = false): self
    {
        return new self(TNGDirectoryClassifier::forHKL(), $includeIncidentIndicators);
    }

    /**
     * Produce one consolidated finding per processed inventory record.
     * For the future PHP integration use collectRecordFindings, then consolidate
     * those raw findings together with the independent content analyzer.
     *
     * @param array<string,mixed> $record
     * @param array<string,mixed>|null $htaccessInspection Optional bounded read result.
     * @return list<array<string,mixed>>
     */
    public function scanRecord(array $record, ?array $htaccessInspection = null): array
    {
        return FindingConsolidator::consolidate(
            $this->collectRecordFindings($record, $htaccessInspection)
        );
    }

    /**
     * Metadata-only rules (except for explicitly supplied .htaccess text).
     * Relative path, not untrusted supplied directory or extension metadata,
     * is the authority for classification. Preserve the exact reporting path.
     *
     * @param array<string,mixed> $record
     * @param array<string,mixed>|null $htaccessInspection
     * @return list<array<string,mixed>>
     */
    public function collectRecordFindings(array $record, ?array $htaccessInspection = null): array
    {
        if (($record['status'] ?? null) !== 'processed') {
            return [];
        }
        $relative = $record['relative_path'] ?? null;
        if (!is_string($relative)) {
            throw new InvalidArgumentException('Een relatief bestandspad is verplicht.');
        }
        $segments = $this->pathSegments($relative);
        $filename = array_pop($segments);
        $name = strtolower(rtrim($filename, ". "));
        $description = $this->describeLocation($segments);
        $location = $description['location'];
        $category = $description['category'];
        $lowerDirectories = $description['lower_directories'];
        $nestedUploads = $description['nested_uploads'];
        $nestedRuntime = $description['nested_runtime'];
        $findings = [];

        $extensionParts = explode('.', $name);
        array_shift($extensionParts);
        $extension = $extensionParts === [] ? '' : (string) end($extensionParts);
        $executable = $this->isExecutableExtension($extension);
        $hasExecutablePart = false;
        $hasDataPart = false;
        foreach ($extensionParts as $part) {
            $hasExecutablePart = $hasExecutablePart || $this->isExecutableExtension($part);
            $hasDataPart = $hasDataPart || in_array($part, self::DATA_EXTENSIONS, true);
        }
        $context = [
            'directory=' . $category,
            'location=' . $location,
            'extension=' . $extension,
        ];

        if ($executable) {
            if ($location === 'upload') {
                $findings[] = $this->finding($relative, 'high', 'tng-executable-upload',
                    'Uitvoerbare extensie in een als media- of uploadopslag ingedeelde hoofdmap.', $context);
            } elseif ($location === 'sensitive' || $location === 'data') {
                $findings[] = $this->finding($relative, 'medium', 'tng-executable-data',
                    'Uitvoerbare extensie in mogelijke gegevens-, privé- of back-upopslag; kan ook een legitieme kopie zijn.', $context);
            } elseif ($location === 'runtime' || $nestedRuntime) {
                $findings[] = $this->finding($relative, 'medium', 'tng-executable-runtime',
                    'Uitvoerbare extensie in mogelijke cache-, sessie- of tijdelijke opslag.', $context);
            } elseif ($nestedUploads) {
                $findings[] = $this->finding($relative, 'medium', 'tng-executable-nested-upload',
                    'Uitvoerbare extensie in een geneste map met een mogelijke uploadfunctie.', $context);
            } elseif ($category === 'unknown') {
                $findings[] = $this->finding($relative, 'medium', 'tng-executable-unknown',
                    'Uitvoerbare extensie in een onbekende hoofdmap; de functie van de map moet worden vastgesteld.', $context);
            } elseif ($category === 'resources') {
                $findings[] = $this->finding($relative, 'low', 'tng-executable-resources',
                    'Uitvoerbare extensie tussen presentatieresources; kan een legitieme generator zijn.', $context);
            }
        }

        // Check both filename orders (e.g. data extension plus script extension).
        // Different server configurations may interpret multiple extensions differently.
        if ($hasExecutablePart && $hasDataPart) {
            // Textual code samples in known source/mixed trees may be legitimate.
            // A final executable suffix or data-storage location keeps high priority.
            $textExample = !$executable && in_array($location, ['source', 'mixed'], true)
                && in_array($extension, ['txt', 'log', 'json', 'xml', 'csv', 'html', 'htm'], true)
                && !$nestedUploads && !$nestedRuntime;
            $findings[] = $this->finding($relative, $textExample ? 'medium' : 'high', 'tng-double-executable-extension',
                'Bestandsnaam combineert een uitvoerbare extensie met een media- of documentextensie; controleer werkelijke inhoud en serverconfiguratie.', $context);
        }

        // Ordinary dotfiles are not malware merely because their names begin with a dot.
        if (str_starts_with($name, '.') && $hasExecutablePart) {
            $findings[] = $this->finding($relative, 'medium', 'tng-hidden-executable',
                'Verborgen bestandsnaam met een mogelijke uitvoerbare extensie.', $context);
        }

        if (in_array($name, self::GENERIC_SHELL_NAMES, true)) {
            $findings[] = $this->finding($relative, 'high', 'tng-webshell-name',
                'Bestandsnaam komt overeen met een bekende webshellnaam; inhoudscontrole is noodzakelijk.',
                ['name_indicator=generic-shell-name']);
        }

        if ($this->isSensitiveBackupName($name)) {
            $findings[] = $this->finding($relative, 'medium', 'tng-sensitive-config-copy',
                'Mogelijke kopie van een configuratiebestand; controleer of gevoelige gegevens buiten de webroot of afgeschermd zijn.',
                ['name_indicator=configuration-copy']);
        }

        if ($name === '.env') {
            $findings[] = $this->finding($relative, 'medium', 'tng-sensitive-environment-file',
                'Mogelijk gevoelig omgevingsbestand. Alleen aanwezigheid onderzocht, niet de inhoud of bereikbaarheid.',
                ['name_indicator=environment-file']);
        }

        if ($name === '.user.ini' && (in_array($location, ['upload', 'runtime', 'sensitive', 'data'], true)
            || $nestedUploads || $nestedRuntime)) {
            $findings[] = $this->finding($relative, 'medium', 'tng-user-ini-in-storage',
                'PHP-configuratiebestand in mogelijke opslaglocatie; controleer de instellingen lokaal.', $context);
        }

        if ($this->includeHklIncidentIndicators) {
            $incident = $this->incidentIndicator($name, $lowerDirectories);
            if ($incident !== null) {
                $severity = $incident === 'hkl-stage-name' && $location !== 'upload'
                    ? 'medium' : 'high';
                $findings[] = $this->finding($relative, $severity, 'tng-hkl-incident-name',
                    'Naam of mapsegment komt overeen met een optioneel HKL-incidentkenmerk; geen bevestiging van besmetting.',
                    ['incident_indicator=' . $incident, 'indicator_profile=HKL']);
            }
        }

        // .htaccess is not an executable extension. Ordinary protective files
        // should be quiet; analyze only an explicitly bounded read of directives.
        if ($name === '.htaccess') {
            array_push($findings, ...$this->configurationFindings(
                $relative, $htaccessInspection,
                $location === 'upload' || $location === 'runtime' || $nestedUploads || $nestedRuntime
            ));
        }

        return $findings;
    }

    /**
     * The same directory context is used by metadata and PHP source analysis.
     * TNG initially uses no path-based score reductions; no MediaWiki
     * source exceptions or test-context reductions leak into this profile.
     */
    public function phpAnalysisContext(string $relativePath): PhpAnalysisContext
    {
        $segments = $this->pathSegments($relativePath);
        array_pop($segments);
        $description = $this->describeLocation($segments);
        $riskLocation = in_array($description['location'], ['upload', 'runtime'], true)
            || $description['nested_uploads'] || $description['nested_runtime'];

        return new PhpAnalysisContext($riskLocation, 0, $this->includeHklIncidentIndicators, true);
    }

    /**
     * Only a marker-priority context, never a skip or an exemption from
     * PHP detection. A stock-looking name says nothing about integrity.
     */
    public function isExpectedPhpFragment(string $relativePath): bool
    {
        $segments = $this->pathSegments($relativePath);
        $name = strtolower(rtrim((string) array_pop($segments), ". "));
        $description = $this->describeLocation($segments);
        if ($this->phpAnalysisContext($relativePath)->riskLocation) {
            return false;
        }
        $extension = pathinfo($name, PATHINFO_EXTENSION);
        return ($extension === 'inc' && $description['location'] === 'source')
            || ($extension === 'cfg' && ($description['lower_directories'][0] ?? null) === 'mods');
    }

    /** @param list<string> $segments Directory segments only. */
    private function describeLocation(array $segments): array
    {
        $classification = $this->classifier->classifyRelative(implode('/', $segments));
        $location = $classification['location'];
        $lowerDirectories = array_map('strtolower', $segments);
        $nested = array_slice($lowerDirectories, 1);
        return [
            'category' => $classification['category'],
            'location' => $location,
            'lower_directories' => $lowerDirectories,
            'nested_uploads' => in_array('uploads', $nested, true)
                || ($location !== 'source' && in_array('upload', $nested, true)),
            'nested_runtime' => array_intersect($nested, ['cache', 'tmp', 'temp', 'sessions']) !== [],
        ];
    }

    /**
     * A future content layer can use this hint even when a PHP-like component
     * is not the final extension. Does not determine actual file contents.
     */
    public function isPhpCandidate(string $relativePath): bool
    {
        $segments = $this->pathSegments($relativePath);
        $name = strtolower(rtrim((string) end($segments), ". "));
        $parts = explode('.', $name);
        array_shift($parts);
        foreach ($parts as $part) {
            if ($this->isPhpExtension($part)) {
                return true;
            }
        }
        return false;
    }

    /** @return list<string> */
    private function pathSegments(string $relativePath): array
    {
        $path = str_replace('\\', '/', $relativePath);
        if ($path === '' || str_starts_with($path, '/')
            || preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            throw new InvalidArgumentException('Verwacht een geldig bestandspad relatief aan de TNG-root.');
        }
        $segments = explode('/', $path);
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..'
                || str_contains($segment, ':') || rtrim($segment, ". ") === '') {
                throw new InvalidArgumentException('Ongeldig padsegment in TNG-bestandspad.');
            }
        }
        return $segments;
    }

    private function isPhpExtension(string $extension): bool
    {
        return preg_match('/\Aphp[0-9]*\z/i', $extension) === 1
            || in_array($extension, ['phtml', 'pht', 'phtm', 'phar'], true);
    }

    private function isExecutableExtension(string $extension): bool
    {
        return $this->isPhpExtension($extension)
            || in_array($extension, self::SERVER_EXTENSIONS, true);
    }

    private function isSensitiveBackupName(string $name): bool
    {
        foreach (self::CONFIG_BACKUP_NAMES as $base) {
            foreach (['.bak', '.backup', '.old', '.orig', '.save', '.swp', '.txt', '~'] as $suffix) {
                if ($name === $base . $suffix) {
                    return true;
                }
            }
        }
        return false;
    }

    /** @param list<string> $directories */
    private function incidentIndicator(string $filename, array $directories): ?string
    {
        // This profile is intentionally not used by default.
        if ($filename === 'stage.php') {
            return 'hkl-stage-name';
        }
        if ($filename === 'p6-hold.php') {
            return 'hkl-p6-hold-name';
        }
        if (preg_match('/\Aeins6_[a-z0-9_.-]+\.php\z/i', $filename) === 1) {
            return 'hkl-eins6-name';
        }
        if (in_array($filename, ['basedir.alfa', 'getdir.alfa', 'getheader.alfa', 'alfa.php'], true)) {
            return 'hkl-alfa-filename';
        }
        foreach ($directories as $directory) {
            if (in_array($directory, ['alfa_data', 'alfacgiapi'], true)) {
                return 'hkl-alfa-directory';
            }
            if (preg_match('/\Ap5run_[a-z0-9_.-]+\z/i', $directory) === 1) {
                return 'hkl-p5run-directory';
            }
        }
        return null;
    }

    /**
     * Read a small regular .htaccess file within a stable local backup.
     * Rejected names, links/out-of-root aliases and incomplete reads are explicit.
     * This is not a sandbox for a concurrently modified hostile filesystem.
     *
     * @return array{status:string,text?:string,reason_code?:string}
     */
    public function inspectHtaccessFile(string $rootPath, string $relativePath): array
    {
        try {
            $segments = $this->pathSegments($relativePath);
        } catch (InvalidArgumentException $exception) {
            return ['status' => 'incomplete', 'reason_code' => 'invalid-path'];
        }
        $name = strtolower((string) end($segments));
        if ($name !== '.htaccess') {
            return ['status' => 'incomplete', 'reason_code' => 'not-htaccess'];
        }
        $root = PathGuard::requireReadableDirectory($rootPath);
        $path = rtrim($root, "/\\") . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $segments);
        clearstatcache(true, $path);
        $resolved = realpath($path);
        if ($resolved === false || is_link($path) || !$this->samePhysicalPath($path, $resolved)
            || !is_file($path) || !is_readable($path)) {
            return ['status' => 'incomplete', 'reason_code' => 'unreadable-or-alias'];
        }
        $text = @file_get_contents($path, false, null, 0, self::MAX_HTACCESS_BYTES + 1);
        if ($text === false) {
            return ['status' => 'incomplete', 'reason_code' => 'read-failed'];
        }
        if (strlen($text) > self::MAX_HTACCESS_BYTES) {
            return ['status' => 'incomplete', 'reason_code' => 'size-limit'];
        }
        return ['status' => 'complete', 'text' => $text];
    }

    private function samePhysicalPath(string $first, string $second): bool
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            return strcasecmp(str_replace('\\', '/', $first), str_replace('\\', '/', $second)) === 0;
        }
        return $first === $second;
    }

    /**
     * Bounded, deliberately conservative static directive inspection.
     * No raw configuration lines, values, secrets, or contents are returned.
     * No Apache runtime evaluation or reachability inference.
     *
     * @return list<array<string,mixed>>
     */
    private function configurationFindings(string $relative, ?array $inspection, bool $storage): array
    {
        $text = $inspection['text'] ?? null;
        if (($inspection['status'] ?? null) !== 'complete' || !is_string($text)
            || strlen($text) > self::MAX_HTACCESS_BYTES || str_contains($text, "\0")) {
            $reasonCode = $inspection['reason_code'] ?? 'not-inspected';
            if (!in_array($reasonCode, [
                'invalid-path', 'not-htaccess', 'unreadable-or-alias', 'read-failed',
                'size-limit', 'not-inspected',
            ], true)) {
                $reasonCode = 'not-inspected';
            }
            if (is_string($text) && strlen($text) > self::MAX_HTACCESS_BYTES) {
                $reasonCode = 'size-limit';
            } elseif (is_string($text) && str_contains($text, "\0")) {
                $reasonCode = 'non-text';
            }
            // No invented numeric score for a coverage failure.
            return [[
                'path' => $relative,
                'severity' => 'medium',
                'category' => 'tng-htaccess-inspection-incomplete',
                'reason' => 'Begrensde .htaccess-inspectie niet afgerond; handmatige controle vereist.',
                'indicators' => ['configuration_status=incomplete', 'reason_code=' . $reasonCode],
                'configuration_status' => 'incomplete',
                'reason_code' => $reasonCode,
            ]];
        }

        // Join ordinary Apache continuation lines; skip comment lines first.
        $text = preg_replace('/^\s*#[^\r\n]*/m', '', $text) ?? $text;
        $text = preg_replace('/\\\\\r?\n/', ' ', $text) ?? $text;
        $lines = preg_split('/\r\n|\n|\r/', $text) ?: [];
        $mapping = false;
        $mappingHigh = false;
        $storageHandler = false;
        $autoInclude = false;
        $execCgi = false;

        foreach ($lines as $line) {
            $line = ltrim($line, "\xEF\xBB\xBF \t");
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            $parts = preg_split('/\s+/', strtolower(trim($line))) ?: [];
            $directive = $parts[0] ?? '';
            $argument = trim($parts[1] ?? '', "\"'");
            if (in_array($directive, ['addhandler', 'addtype'], true)
                && $this->isScriptHandler($argument)) {
                foreach (array_slice($parts, 2) as $extension) {
                    if (str_starts_with($extension, '#')) {
                        break;
                    }
                    $extension = ltrim(trim($extension, "\"'"), '.');
                    if (preg_match('/\A[a-z0-9][a-z0-9_-]*\z/i', $extension) === 1
                        && !$this->isExecutableExtension($extension)) {
                        $mapping = true;
                        $mappingHigh = $mappingHigh || $storage
                            || in_array($extension, self::DATA_EXTENSIONS, true);
                    }
                }
                $storageHandler = $storageHandler || $storage;
            } elseif ($directive === 'sethandler' && $storage && $this->isScriptHandler($argument)) {
                $storageHandler = true;
            } elseif (in_array($directive, ['php_value', 'php_admin_value'], true)
                && in_array($argument, ['auto_prepend_file', 'auto_append_file'], true)) {
                $value = trim($parts[2] ?? '', "\"'");
                if ($value !== '' && $value !== 'none') {
                    $autoInclude = true;
                }
            } elseif ($directive === 'options' && $storage) {
                foreach (array_slice($parts, 1) as $option) {
                    if (in_array($option, ['execcgi', '+execcgi'], true)) {
                        $execCgi = true;
                    }
                }
            }
        }

        $findings = [];
        if ($mapping) {
            $findings[] = $this->finding($relative, $mappingHigh ? 'high' : 'medium', 'tng-htaccess-script-mapping',
                'Configuratie bevat een mogelijke koppeling van een scripthandler aan een niet-script-extensie; werking afhankelijk van de server.',
                ['directive_group=script-extension-mapping']);
        }
        if ($storageHandler) {
            $findings[] = $this->finding($relative, 'medium', 'tng-htaccess-storage-handler',
                'Configuratie in mogelijke opslaglocatie bevat een scripthandler; controleer de effectieve serverinstellingen.',
                ['directive_group=storage-handler']);
        }
        if ($autoInclude) {
            $findings[] = $this->finding($relative, 'medium', 'tng-htaccess-automatic-include',
                'Configuratie bevat een automatische PHP-bestandsinclusie; kan legitiem zijn, controleer de herkomst.',
                ['directive_group=automatic-php-include']);
        }
        if ($execCgi) {
            $findings[] = $this->finding($relative, 'medium', 'tng-htaccess-exec-cgi',
                'Configuratie bevat een mogelijke CGI-activering in opslag; controleer de effectieve instellingen.',
                ['directive_group=exec-cgi']);
        }
        return $findings;
    }

    private function isScriptHandler(string $value): bool
    {
        return $value !== '' && (str_contains($value, 'php')
            || in_array($value, ['cgi-script', 'fcgid-script', 'fastcgi-script'], true));
    }

    /** @param list<string> $indicators */
    private function finding(string $path, string $severity, string $category, string $reason, array $indicators): array
    {
        return FindingConsolidator::scoreMetadata([
            'path' => $path,
            'severity' => $severity,
            'category' => $category,
            'reason' => $reason,
            'indicators' => $indicators,
        ]);
    }
}
