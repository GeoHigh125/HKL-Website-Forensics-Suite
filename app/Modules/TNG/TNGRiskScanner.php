<?php

declare(strict_types=1);

namespace HKL\Forensics\Modules\TNG;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Core\Detection\FindingConsolidator;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\PathGuard;
use InvalidArgumentException;
use Throwable;

/**
 * Combines TNG metadata, bounded non-PHP probing and the existing PHP engine.
 * Scan only a stable local backup. Never execute, modify or include target code.
 *
 * One record gives zero or one consolidated report row plus coverage information,
 * including when no finding is produced. All original evidence is retained.
 */
final class TNGRiskScanner
{
    private readonly string $root;
    private readonly TNGSpecificRiskDetector $metadata;
    private readonly PhpFileAnalyzer $fileAnalyzer;
    private readonly TNGContentProbe $probe;

    public function __construct(
        string $rootPath,
        ?TNGSpecificRiskDetector $metadata = null,
        ?PhpFileAnalyzer $fileAnalyzer = null,
        ?TNGContentProbe $probe = null
    ) {
        TNGDistributionPolicy::requireLocalSource($rootPath);
        $this->root = PathGuard::requireReadableDirectory($rootPath);
        $this->metadata = $metadata ?? new TNGSpecificRiskDetector();
        $this->fileAnalyzer = $fileAnalyzer ?? new PhpFileAnalyzer();
        $this->probe = $probe ?? new TNGContentProbe();
    }

    /** @param array<string,mixed> $record @return list<array<string,mixed>> */
    public function scanRecord(array $record): array
    {
        return $this->analyseRecord($record)['findings'];
    }

    /**
     * @param array<string,mixed> $record
     * @return array<string,mixed> Independent coverage and consolidated findings.
     */
    public function analyseRecord(array $record): array
    {
        $relative = $record['relative_path'] ?? null;
        if (!is_string($relative)) {
            throw new InvalidArgumentException('Een relatief bestandspad is verplicht.');
        }
        $path = $this->normalizeRelative($relative);
        $name = strtolower(rtrim(basename($path), ". "));
        $isHtaccess = $name === '.htaccess';
        $phpContext = $this->metadata->phpAnalysisContext($path);
        $namedCandidate = $this->metadata->isPhpCandidate($path);

        $coverage = [
            'path' => $relative,
            'file_status' => 'processed',
            'php_status' => $namedCandidate ? 'incomplete' : 'not-candidate',
            'php_mode' => null,
            'php_candidate_reason' => $namedCandidate ? 'extension' : null,
            'php_score' => null,
            'probe_status' => $namedCandidate ? 'not-needed' : 'incomplete',
            'probe_bytes' => 0,
            'probe_marker_quality' => null,
            'image_signature' => null,
            'binary_format' => null,
            'binary_structure' => null,
            'binary_marker_offset' => null,
            'binary_marker_region' => null,
            'binary_marker_quality' => null,
            'marker_context' => null,
            'htaccess_status' => $isHtaccess ? 'incomplete' : 'not-applicable',
            'script_hint' => false,
            'findings' => [],
        ];

        // Never trust absolute_path or paths in other inventory fields.
        // Derive the path from the guarded root and relative record only.
        $absolute = ($record['status'] ?? null) === 'processed'
            ? $this->localRegularFile($path)
            : null;

        if ($absolute === null) {
            $coverage['file_status'] = 'unavailable';
            $raw = $this->metadata->collectRecordFindings($record);
            $raw[] = $this->incompleteFinding($relative, 'tng-file-inspection-incomplete',
                'Bestand is niet verwerkt, onleesbaar, verdwenen of een niet-toegestane alias.',
                'file-unavailable');
            if ($namedCandidate) {
                $raw[] = $this->phpIncompleteFinding($relative, [
                    'reason_code' => 'file-unavailable',
                    'reason' => 'PHP-kandidaat kon niet veilig worden geopend.',
                ]);
            }
            return $this->finish($coverage, $raw);
        }

        $htaccess = $isHtaccess ? $this->metadata->inspectHtaccessFile($this->root, $path) : null;
        if ($isHtaccess) {
            $coverage['htaccess_status'] = ($htaccess['status'] ?? null) === 'complete'
                && !str_contains($htaccess['text'] ?? '', "\0") ? 'complete' : 'incomplete';
        }

        $raw = $this->metadata->collectRecordFindings($record, $htaccess);
        unset($htaccess);

        $candidate = $namedCandidate;
        if (!$namedCandidate) {
            try {
                $probe = $this->probe->inspect($absolute);
            } catch (Throwable $exception) {
                $probe = ['status' => 'incomplete', 'bytes' => 0, 'reason_code' => 'probe-error',
                    'php_marker' => false, 'shebang' => false,
                    'marker_quality' => 'unknown', 'image_signature' => null, 'binary_format' => null];
            }
            $coverage['probe_status'] = $probe['status'];
            $coverage['probe_bytes'] = $probe['bytes'];
            $coverage['probe_marker_quality'] = $probe['marker_quality'];
            $coverage['image_signature'] = $probe['image_signature'];
            $coverage['binary_format'] = $probe['binary_format'] ?? null;
            if ($probe['status'] === 'incomplete') {
                $raw[] = $this->incompleteFinding($relative, 'tng-content-probe-incomplete',
                    'Begrensde controle op mogelijke scriptmarkers is niet afgerond.',
                    $probe['reason_code'] ?? 'probe-error');
            }
            if ($probe['php_marker']) {
                $candidate = true;
                $coverage['php_candidate_reason'] = 'marker';
                // Always analyse the whole candidate with the existing
                // limits. A header or sampled byte sequence never suffices
                // to downgrade a potentially executable fragment.
                if (($probe['binary_format'] ?? null) !== null) {
                    $phpContext = new PhpAnalysisContext(
                        $phpContext->riskLocation, $phpContext->pathReduction,
                        $phpContext->includeHistoricalHklIocs, $phpContext->calibrateUpload, true
                    );
                }
            }

            if ($probe['shebang']) {
                $coverage['script_hint'] = true;
                $extension = strtolower(pathinfo($name, PATHINFO_EXTENSION));
                // Ordinary named scripts outside risk locations are not
                // automatically findings. No shell code is analyzed here.
                if ($phpContext->riskLocation
                    || !in_array($extension, ['sh', 'bash', 'cgi', 'fcgi', 'pl', 'py', 'rb', 'js'], true)) {
                    $raw[] = FindingConsolidator::scoreMetadata([
                        'path' => $relative,
                        'severity' => $phpContext->riskLocation ? 'high' : 'medium',
                        'category' => 'tng-script-header',
                        'reason' => 'Mogelijke scriptinterpreter-aanduiding in opslag of onder een ongebruikelijke extensie. Geen volledige shell-analyse uitgevoerd.',
                        'indicators' => ['marker=script-header'],
                    ]);
                }
            }
        }

        if ($candidate) {
            // The exact same explicit context reaches direct analysis,
            // the isolated worker and a possible bounded fallback.
            try {
                $result = $this->fileAnalyzer->analyse($absolute, $relative, $phpContext);
            } catch (Throwable $exception) {
                $result = ['status' => 'incomplete', 'reason_code' => 'analysis-error',
                    'reason' => 'Volledige PHP-analyse is niet afgerond.'];
            }
            $analysis = $result['analysis'] ?? null;
            if (($result['status'] ?? null) === 'complete' && is_array($analysis)) {
                $coverage['php_status'] = 'complete';
                $coverage['php_mode'] = $result['mode'] ?? 'unknown';
                $coverage['php_score'] = $analysis['score'] ?? null;
                $coverage['binary_marker_quality'] = $analysis['binary_marker_quality'] ?? null;
                $coverage['binary_structure'] = $analysis['binary_structure'] ?? null;
                $coverage['binary_marker_offset'] = $analysis['binary_marker_offset'] ?? null;
                $coverage['binary_marker_region'] = $analysis['binary_marker_region'] ?? null;
                // Probe and full analysis must agree about the format before
                // structural context may lower a marker priority.
                if (($analysis['binary_format'] ?? null) !== $coverage['binary_format']
                    && $coverage['php_candidate_reason'] === 'marker') {
                    $coverage['binary_structure'] = 'unconfirmed';
                }
                if (($analysis['reportable'] ?? false) === true) {
                    $raw[] = $this->phpFinding($relative, $result);
                }
            } else {
                $coverage['php_status'] = 'incomplete';
                $coverage['php_mode'] = $result['mode'] ?? 'not-complete';
                $raw[] = $this->phpIncompleteFinding($relative, $result);
            }
        }

        if ($coverage['php_candidate_reason'] === 'marker') {
            $raw[] = $this->markerFinding($coverage, $path, $phpContext);
        }

        return $this->finish($coverage, $raw);
    }

    /** Independent marker evidence is calibrated only after analysis. */
    private function markerFinding(array &$coverage, string $path, PhpAnalysisContext $context): array
    {
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        $priority = ($context->riskLocation || $coverage['binary_format'] !== null) ? 'high'
            : (in_array($extension, ['txt', 'md', 'html', 'htm', 'xml'], true) ? 'low' : 'medium');
        $reason = 'Mogelijke PHP-openingstag onder afwijkende extensie; inhoud en functie controleren.';
        $markerContext = 'unexpected';
        $complete = $coverage['php_status'] === 'complete';
        if ($complete && $coverage['binary_format'] !== null
            && $coverage['binary_structure'] === 'bounded-structure'
            && $coverage['binary_marker_quality'] === 'ambiguous'
            && $coverage['php_score'] !== null && $coverage['php_score'] < 50) {
            $priority = 'low';
            $markerContext = $coverage['binary_format'] === 'pdf'
                ? 'ambiguous-pdf-stream' : 'ambiguous-image-bytes';
            $reason = 'Onbevestigde korte PHP- of echo-marker binnen begrensde gecomprimeerde gegevens; geen bewijs van uitvoerbare code, wel controlepunt.';
        } elseif ($complete && $coverage['binary_format'] === null
            && $coverage['php_score'] !== null && $coverage['php_score'] < 25
            && $this->metadata->isExpectedPhpFragment($path)) {
            $priority = 'low';
            $markerContext = 'expected-fragment';
            $reason = 'PHP-fragment in een gebruikelijke TNG-bron- of modcontext; inhoud geanalyseerd, herkomst niet geverifieerd.';
        }
        $coverage['marker_context'] = $markerContext;
        $indicators = ['marker=php-opening-tag', 'probe_status=' . $coverage['probe_status'],
            'marker_context=' . $markerContext,
            'marker_quality=' . ($coverage['binary_marker_quality'] ?? $coverage['probe_marker_quality'] ?? 'unknown')];
        if ($coverage['image_signature'] !== null) {
            $indicators[] = 'image_signature=' . $coverage['image_signature'];
        }
        foreach (['binary_format', 'binary_structure', 'binary_marker_region', 'binary_marker_offset'] as $field) {
            if ($coverage[$field] !== null) {
                $indicators[] = $field . '=' . $coverage[$field];
            }
        }
        return FindingConsolidator::scoreMetadata([
            'path' => $coverage['path'],
            'severity' => $priority,
            'category' => 'tng-php-marker-nonphp-name',
            'reason' => $reason,
            'indicators' => $indicators,
        ]);
    }

    private function normalizeRelative(string $relative): string
    {
        // A literal Unix backslash may not be reinterpreted as a path separator.
        if (DIRECTORY_SEPARATOR === '/' && str_contains($relative, '\\')) {
            throw new InvalidArgumentException('Niet-ondersteund Unix-bestandspad.');
        }
        $path = str_replace('\\', '/', $relative);
        if ($path === '' || str_starts_with($path, '/')
            || preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            throw new InvalidArgumentException('Ongeldig relatief bestandspad.');
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..'
                || str_contains($segment, ':') || rtrim($segment, ". ") === '') {
                throw new InvalidArgumentException('Ongeldig segment in relatief bestandspad.');
            }
        }
        return $path;
    }

    /** Root is resolved at construction; aliases and path escapes are refused. */
    private function localRegularFile(string $relative): ?string
    {
        $absolute = rtrim($this->root, "/\\") . DIRECTORY_SEPARATOR
            . str_replace('/', DIRECTORY_SEPARATOR, $relative);
        clearstatcache(true, $absolute);
        $resolved = realpath($absolute);
        if ($resolved === false || is_link($absolute) || !$this->samePhysicalPath($absolute, $resolved)
            || !is_file($resolved) || !is_readable($resolved)) {
            return null;
        }
        return $resolved;
    }

    private function samePhysicalPath(string $first, string $second): bool
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            return strcasecmp(str_replace('\\', '/', $first), str_replace('\\', '/', $second)) === 0;
        }
        return $first === $second;
    }

    private function phpFinding(string $path, array $result): array
    {
        $analysis = $result['analysis'];
        return [
            'path' => $path,
            'severity' => $analysis['severity'],
            'category' => 'php-patterns',
            'reason' => 'PHP-bron bevat een contextueel relevante combinatie van risico-indicatoren.',
            'indicators' => $analysis['indicators'] ?? [],
            'score' => $analysis['score'],
            'confidence' => $analysis['confidence'],
            'reductions' => $analysis['reductions'] ?? [],
            'adjustments' => $analysis['adjustments'] ?? [],
            'score_basis' => 'php-patterns',
            'analysis_status' => 'complete',
            'analysis_mode' => $result['mode'] ?? 'unknown',
            'source_bytes' => $result['source_bytes'] ?? null,
        ];
    }

    private function phpIncompleteFinding(string $path, array $result): array
    {
        $textual = $result['textual_indicators'] ?? [];
        return [
            'path' => $path,
            'severity' => $textual === [] ? 'medium' : 'critical',
            'category' => 'analysis-incomplete',
            'reason' => $result['reason'] ?? 'Volledige PHP-analyse niet afgerond.',
            'indicators' => array_merge([
                'analysis_status=incomplete',
                'reason_code=' . ($result['reason_code'] ?? 'unknown'),
            ], $textual),
            'analysis_status' => 'incomplete',
            'analysis_mode' => $result['mode'] ?? 'not-complete',
            'reason_code' => $result['reason_code'] ?? 'unknown',
            'source_bytes' => $result['source_bytes'] ?? null,
            'textual_bytes_scanned' => $result['textual_bytes_scanned'] ?? 0,
        ];
    }

    private function incompleteFinding(string $path, string $category, string $reason, string $code): array
    {
        return [
            'path' => $path,
            'severity' => 'medium',
            'category' => $category,
            'reason' => $reason,
            'indicators' => ['coverage_status=incomplete', 'reason_code=' . $code],
            'coverage_status' => 'incomplete',
            'reason_code' => $code,
        ];
    }

    private function finish(array $coverage, array $raw): array
    {
        $findings = FindingConsolidator::consolidate($raw);
        if ($findings !== []) {
            // Keep coverage even if metadata (not PHP analysis) is the
            // primary finding, or if the PHP result was below threshold.
            $findings[0]['php_status'] = $coverage['php_status'];
            $findings[0]['php_candidate_reason'] = $coverage['php_candidate_reason'];
            $findings[0]['probe_status'] = $coverage['probe_status'];
            $findings[0]['probe_bytes'] = $coverage['probe_bytes'];
            $findings[0]['marker_context'] = $coverage['marker_context'];
            $findings[0]['probe_marker_quality'] = $coverage['probe_marker_quality'];
            $findings[0]['binary_marker_quality'] = $coverage['binary_marker_quality'];
            $findings[0]['image_signature'] = $coverage['image_signature'];
            foreach (['binary_format', 'binary_structure', 'binary_marker_offset', 'binary_marker_region'] as $field) {
                $findings[0][$field] = $coverage[$field];
            }
            $findings[0]['htaccess_status'] = $coverage['htaccess_status'];
            if ($coverage['php_status'] === 'complete') {
                $findings[0]['analysis_status'] = 'complete';
                $findings[0]['analysis_mode'] = $coverage['php_mode'];
                $findings[0]['php_content_score'] = $coverage['php_score'];
            }
        }
        $coverage['findings'] = $findings;
        return $coverage;
    }
}
