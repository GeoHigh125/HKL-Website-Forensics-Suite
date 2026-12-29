<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\MediaWiki;

use RuntimeException;
use HKL\Forensics\Core\Detection\FindingConsolidator;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\SafeContext;


final class MediaWikiRiskScanner
{
    private readonly PhpFileAnalyzer $fileAnalyzer;

    public function __construct(
        private readonly PhpPatternAnalyzer $phpAnalyzer =
            new PhpPatternAnalyzer(),

        private readonly SafeContext $safeContext =
            new SafeContext(),

        ?PhpFileAnalyzer $fileAnalyzer = null,
    ) {
        $this->fileAnalyzer = $fileAnalyzer ?? new PhpFileAnalyzer($phpAnalyzer);
    }

/**
     * @return array{
     *     scanned_files: int,
     *     findings: list<array{
     *         path: string,
     *         severity: string,
     *         category: string,
     *         reason: string,
     *         indicators: list<string>
     *     }>,
     *     statistics: array<string, int>
     * }
     */
    public function scanInventory(string $inventoryPath): array
    {
        if (!is_file($inventoryPath)) {
            throw new RuntimeException(
                'Inventarisbestand bestaat niet: ' . $inventoryPath
            );
        }

        if (!is_readable($inventoryPath)) {
            throw new RuntimeException(
                'Inventarisbestand is niet leesbaar.'
            );
        }

        $handle = fopen($inventoryPath, 'rb');

        if ($handle === false) {
            throw new RuntimeException(
                'Inventarisbestand kon niet worden geopend.'
            );
        }

        $findings = [];
        $scannedFiles = 0;

        try {
            while (($line = fgets($handle)) !== false) {
                $line = trim($line);

                if ($line === '') {
                    continue;
                }

                $record = json_decode(
                    $line,
                    true,
                    512,
                    JSON_THROW_ON_ERROR
                );

                if (!is_array($record)) {
                    continue;
                }

                $scannedFiles++;

                foreach ($this->analyzeRecord($record) as $finding) {
                    $findings[] = $finding;
                }
            }
        } finally {
            fclose($handle);
        }

        usort(
            $findings,
            static fn (array $left, array $right): int =>
                self::severityWeight($right['severity'])
                <=> self::severityWeight($left['severity'])
        );

        return [
            'scanned_files' => $scannedFiles,
            'findings' => $findings,
            'statistics' => $this->buildStatistics($findings),
        ];
    }

    /**
     * Analyseert één inventarisrecord.
     *
     * @param array<string, mixed> $record
     *
     * @return list<array{
     *     path: string,
     *     severity: string,
     *     category: string,
     *     reason: string,
     *     indicators: list<string>
     * }>
     */
    public function scanRecord(array $record): array
    {
        return $this->analyzeRecord($record);
    }

    /**
     * @param array<string, mixed> $record
     *
     * @return list<array{
     *     path: string,
     *     severity: string,
     *     category: string,
     *     reason: string,
     *     indicators: list<string>
     * }>
     */
    private function analyzeRecord(array $record): array
    {
        if (($record['status'] ?? null) !== 'processed') {
            return [];
        }

        $relativePath = (string) (
            $record['relative_path'] ?? ''
        );

        $absolutePath = (string) (
            $record['absolute_path'] ?? ''
        );

        $directoryCategory = (string) (
            $record['directory']['category'] ?? 'unknown'
        );

        $fileType = (string) (
            $record['file']['type'] ?? 'unknown'
        );

        $extension = strtolower(
            (string) ($record['file']['extension'] ?? '')
        );

        $normalizedPath = strtolower(str_replace('\\', '/', $relativePath));
        $filename = basename($normalizedPath);
        // Eén centrale locatieclassificatie. Een bekende programma-
        // namespace als includes/Upload is geen feitelijke uploadopslag.
        $locationType = $this->safeContext->classifyLocation(
            $relativePath,
            $directoryCategory
        );
        $isUploadLocation = $locationType === 'upload';
        $isRiskLocation = $isUploadLocation || $locationType === 'runtime';

        $findings = [];

        if ($this->isExecutableExtension($extension)) {
            if ($isUploadLocation) {
                $findings[] = $this->finding(
                    $relativePath,
                    'high',
                    'executable-in-images',
                    'Bestand met uitvoerbare extensie in een afbeeldingen- of uploadmap.',
                    ['directory=' . $directoryCategory, 'extension=' . $extension, 'type=' . $fileType]
                );
            } elseif ($isRiskLocation) {
                $findings[] = $this->finding(
                    $relativePath,
                    'medium',
                    'executable-in-risk-location',
                    'Bestand met uitvoerbare extensie in een mogelijke risicolocatie.',
                    ['directory=' . $directoryCategory, 'extension=' . $extension]
                );
            }
        }

        if ($this->hasSuspiciousFilename($filename)) {
            $specific = in_array($filename, [
                'wso.php', 'c99.php', 'r57.php', 'alfa.php',
                'filesman.php', 'backdoor.php', 'webshell.php',
                'wp-vcd.php', 'wp-tmp.php',
            ], true);

            $severity = $specific ? 'high' : ($isRiskLocation ? 'medium' : 'low');

            $findings[] = $this->finding(
                $relativePath,
                $severity,
                'suspicious-filename',
                $specific
                    ? 'Bestandsnaam komt overeen met een bekende malware- of webshellnaam.'
                    : 'Bestandsnaam verdient controle, maar kan ook legitiem zijn.',
                ['filename=' . $filename, 'risk_location=' . ($isRiskLocation ? 'yes' : 'no')]
            );
        }

        if ($this->hasDoubleExecutableExtension($filename)) {
            $findings[] = $this->finding(
                $relativePath,
                'high',
                'double-extension',
                'Bestand heeft een verdachte dubbele extensie.',
                [
                    'filename=' . $filename,
                ]
            );
        }

        if ($fileType === 'php') {
            $contentFinding = $this->scanPhpContent(
                $absolutePath,
                $relativePath
            );

            if ($contentFinding !== null) {
                $findings[] = $contentFinding;
            }
        }

        return FindingConsolidator::consolidate($findings);
    }

    /**
     * @return array{
     *     path: string,
     *     severity: string,
     *     category: string,
     *     reason: string,
     *     indicators: list<string>
     * }|null
     */
    private function scanPhpContent(
    string $absolutePath,
    string $relativePath
): ?array {
    $result = $this->fileAnalyzer->analyse(
        $absolutePath,
        $relativePath
    );

    if (($result['status'] ?? null) !== 'complete') {
        $textual = $result['textual_indicators'] ?? [];
        $indicators = [
            'analysis_status=incomplete',
            'reason_code=' . ($result['reason_code'] ?? 'unknown'),
            'source_bytes=' . ($result['source_bytes'] ?? 'unknown'),
            'textual_bytes_scanned=' . ($result['textual_bytes_scanned'] ?? 0),
        ];

        foreach ($textual as $indicator) {
            $indicators[] = $indicator;
        }

        return [
            'path' => $relativePath,
            'severity' => $textual === [] ? 'medium' : 'critical',
            'category' => 'analysis-incomplete',
            'reason' => $result['reason'] ?? 'Volledige PHP-bronanalyse niet afgerond.',
            'indicators' => $indicators,
            // Geen score/zekerheid: de geadviseerde controleprioriteit is
            // geen inhoudelijk berekende malwarescore.
            'analysis_status' => 'incomplete',
            'analysis_mode' => $result['mode'] ?? 'textual-fallback',
            'reason_code' => $result['reason_code'] ?? 'unknown',
            'source_bytes' => $result['source_bytes'] ?? null,
            'textual_bytes_scanned' => $result['textual_bytes_scanned'] ?? 0,
        ];
    }

    $analysis = $result['analysis'];

    if (($analysis['reportable'] ?? false) !== true) {
        return null;
    }

    return [
        'path' => $relativePath,
        'severity' => (string) (
            $analysis['severity'] ?? 'low'
        ),
        'category' => 'php-patterns',
        'reason' => 'PHP-bestand bevat een contextueel relevante combinatie van risicopatronen.',
        'indicators' => array_values(
            array_map(
                static fn (mixed $indicator): string =>
                    (string) $indicator,
                $analysis['indicators'] ?? []
            )
        ),
        'score' => (int) (
            $analysis['score'] ?? 0
        ),
        'confidence' => (int) (
            $analysis['confidence'] ?? 0
        ),
        'reductions' => array_values(
            array_map(
                static fn (mixed $reduction): string =>
                    (string) $reduction,
                $analysis['reductions'] ?? []
            )
        ),
        'adjustments' => $analysis['adjustments'] ?? [],
        'score_basis' => 'php-patterns',
        'analysis_status' => 'complete',
        'analysis_mode' => $result['mode'],
        'source_bytes' => $result['source_bytes'],
    ];
}


    private function isExecutableExtension(string $extension): bool
    {
        return in_array(
            $extension,
            [
                'php',
                'php5',
                'php7',
                'php8',
                'phtml',
                'phar',
                'cgi',
                'pl',
                'py',
                'sh',
            ],
            true
        );
    }

    private function hasSuspiciousFilename(string $filename): bool
    {
        return in_array(
            $filename,
            [
                'shell.php',
                'wso.php',
                'c99.php',
                'r57.php',
                'alfa.php',
                'filesman.php',
                'cmd.php',
                'mailer.php',
                'upload.php',
                'uploader.php',
                'backdoor.php',
                'webshell.php',
                'adminer.php',
                'license.php',
                'about.php',
                'cache.php',
                'wp-vcd.php',
                'wp-tmp.php',
            ],
            true
        );
    }

    private function hasDoubleExecutableExtension(
        string $filename
    ): bool {
        return preg_match(
            '/\.(jpg|jpeg|png|gif|svg|txt|log|ico)\.'
            . '(php|php5|php7|php8|phtml|phar)$/i',
            $filename
        ) === 1;
    }

    /**
     * @param list<string> $indicators
     *
     * @return array{
     *     path: string,
     *     severity: string,
     *     category: string,
     *     reason: string,
     *     indicators: list<string>
     * }
     */
    private function finding(
        string $path,
        string $severity,
        string $category,
        string $reason,
        array $indicators
    ): array {
        return FindingConsolidator::scoreMetadata([
            'path' => $path,
            'severity' => $severity,
            'category' => $category,
            'reason' => $reason,
            'indicators' => $indicators,
        ]);
    }

    /**
     * @param list<array<string, mixed>> $findings
     *
     * @return array<string, int>
     */
    private function buildStatistics(array $findings): array
    {
        $statistics = [
            'total' => count($findings),
            'critical' => 0,
            'high' => 0,
            'medium' => 0,
            'low' => 0,
        ];

        foreach ($findings as $finding) {
            $severity = (string) (
                $finding['severity'] ?? 'low'
            );

            if (isset($statistics[$severity])) {
                $statistics[$severity]++;
            }
        }

        return $statistics;
    }

    private static function severityWeight(
        string $severity
    ): int {
        return match ($severity) {
            'critical' => 4,
            'high' => 3,
            'medium' => 2,
            'low' => 1,
            default => 0,
        };
    }
}