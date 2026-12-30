<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use HKL\Forensics\Internal\HklInternalProfile;
use Throwable;

/**
 * Bestandsniveau: begrensde bronlezing, geheugenbudget, afzonderlijke
 * PHP-worker voor grote bestanden en een expliciete onvolledige uitkomst.
 *
 * Dit is statische analyse. Er wordt nooit een gescand bestand als PHP
 * ingeladen of uitgevoerd. Alleen de eigen HKL-worker wordt gestart.
 */
final class PhpFileAnalyzer
{
    /** @param bool $allowWorker Alleen voor lokale CLI/cli-server. */
    public function __construct(
        private readonly PhpPatternAnalyzer $analyzer = new PhpPatternAnalyzer(),
        private readonly bool $allowWorker = true
    ) {
    }

    /**
     * @return array<string, mixed>
     * status=complete: analysis bevat de normale 6b-uitkomst.
     * status=incomplete: reason_code en beperkte tekstcontrole,
     * nooit een kunstmatige score nul of een stilzwijgende goedkeuring.
     */
    public function analyse(
        string $absolutePath,
        string $relativePath,
        ?PhpAnalysisContext $analysisContext = null
    ): array
    {
        PhpAnalysisContext::assertForRuntime($analysisContext);
        if ($absolutePath === '') {
            return $this->incomplete($absolutePath, 'unreadable', null, $analysisContext);
        }

        TNGDistributionPolicy::requireLocalSource($absolutePath);
        clearstatcache(true, $absolutePath);
        if (!is_file($absolutePath) || !is_readable($absolutePath)) {
            return $this->incomplete($absolutePath, 'unreadable', null, $analysisContext);
        }

        $bytes = @filesize($absolutePath);
        if ($bytes === false || $bytes < 0) {
            return $this->incomplete($absolutePath, 'unknown-size', null, $analysisContext);
        }

        if ($bytes > PhpAnalysisLimits::MAX_SOURCE_BYTES) {
            return $this->incomplete($absolutePath, 'size-limit', $bytes, $analysisContext);
        }

        if (PhpAnalysisLimits::canAnalyseInProcess($bytes)) {
            try {
                // Niet langer lezen dan de eerder vastgestelde grootte.
                $source = PhpAnalysisLimits::readSource($absolutePath, $bytes);
                if (strlen($source) !== $bytes) {
                    unset($source);
                    return $this->incomplete($absolutePath, 'read-failed', $bytes, $analysisContext);
                }

                // Herbereken het budget wanneer de bron al in het geheugen zit.
                if (PhpAnalysisLimits::canAnalyseInProcess(strlen($source))) {
                    $analysis = $this->analyzer->analyse($relativePath, $source, $analysisContext);
                    unset($source);
                    return [
                        'status' => 'complete',
                        'mode' => 'direct',
                        'source_bytes' => $bytes,
                        'analysis' => $analysis,
                    ];
                }

                unset($source);
            } catch (Throwable $exception) {
                unset($source);

                // Een gewone uitzondering is geen bewijs dat een bestand schoon
                // is. Probeer desgewenst de afzonderlijke analyseworker.
                if (!$this->canStartWorker()) {
                    return $this->incomplete($absolutePath, 'analysis-error', $bytes, $analysisContext);
                }
            }
        }

        if (!$this->canStartWorker()) {
            return $this->incomplete($absolutePath, 'worker-unavailable', $bytes, $analysisContext);
        }

        return $this->runWorker($absolutePath, $relativePath, $bytes, $analysisContext);
    }

    private function canStartWorker(): bool
    {
        // Op een live webhosting-SAPI nooit automatisch processen starten.
        return $this->allowWorker
            && PhpAnalysisLimits::hasMemoryHeadroom(4 * 1024 * 1024)
            && in_array(PHP_SAPI, ['cli', 'cli-server'], true)
            && is_file(PHP_BINARY)
            && is_file(__DIR__ . '/PhpAnalysisWorker.php')
            && function_exists('proc_open')
            && function_exists('proc_get_status')
            && function_exists('proc_terminate')
            && function_exists('proc_close');
    }

    /** @return array<string, mixed> */
    private function runWorker(
        string $absolutePath,
        string $relativePath,
        int $expectedBytes,
        ?PhpAnalysisContext $analysisContext
    ): array {
        // Tijdelijke uitvoerbestanden in plaats van onbeperkt opgevulde
        // pipes. Dit voorkomt een pipe-deadlock op Windows.
        $stdout = @tmpfile();
        $stderr = @tmpfile();
        $process = null;
        $pipes = [];

        try {
            if ($stdout === false || $stderr === false) {
                return $this->incomplete($absolutePath, 'worker-output', $expectedBytes, $analysisContext);
            }

            // In de lokale browser-API mag een batch meer tijd nodig hebben
            // door meerdere grote bestanden. Elke worker heeft apart een
            // eindige wall-clock-timeout, ook bij memory-fatal errors.
            if (PHP_SAPI === 'cli-server'
                && function_exists('set_time_limit')
                && (int) ini_get('max_execution_time') > 0
            ) {
                @set_time_limit(max(30, (int) ini_get('max_execution_time')));
            }

            // PHP_BINARY wijst naar de huidige PHP CLI-installatie.
            // Bestandsnamen zijn afzonderlijke argumenten, geen shellcode.
            $command = [
                PHP_BINARY,
                '-d', 'memory_limit=' . PhpAnalysisLimits::WORKER_MEMORY_MB . 'M',
                '-d', 'display_errors=stderr',
                '-d', 'log_errors=0',
                '-d', 'html_errors=0',
                '-d', 'auto_prepend_file=',
                '-d', 'auto_append_file=',
                '-f', __DIR__ . '/PhpAnalysisWorker.php',
                '--', $absolutePath, $relativePath,
            ];
            if ($analysisContext !== null) {
                $command[] = $analysisContext->toWorkerArgument();
            }

            $process = @proc_open(
                $command,
                [0 => ['pipe', 'r'], 1 => $stdout, 2 => $stderr],
                $pipes,
                null,
                null,
                ['bypass_shell' => true, 'suppress_errors' => true]
            );

            if (!is_resource($process)) {
                return $this->incomplete($absolutePath, 'worker-start', $expectedBytes, $analysisContext);
            }

            if (isset($pipes[0]) && is_resource($pipes[0])) {
                fclose($pipes[0]);
                unset($pipes[0]);
            }

            $deadline = hrtime(true) + (int) (PhpAnalysisLimits::WORKER_TIMEOUT_SECONDS * 1_000_000_000);
            $exitCode = -1;
            $timedOut = false;

            while (true) {
                $status = proc_get_status($process);
                if (!$status['running']) {
                    $exitCode = (int) $status['exitcode'];
                    break;
                }

                if (hrtime(true) >= $deadline) {
                    $timedOut = true;
                    @proc_terminate($process, 9);
                    break;
                }

                usleep(25_000);
            }

            $closeCode = proc_close($process);
            $process = null;
            if ($exitCode === -1) {
                $exitCode = $closeCode;
            }

            if ($timedOut) {
                return $this->incomplete($absolutePath, 'worker-timeout', $expectedBytes, $analysisContext);
            }

            // Uitvoer bevat uitsluitend het normale analyseresultaat (JSON).
            rewind($stdout);
            rewind($stderr);
            $output = stream_get_contents($stdout, 65_537);
            $errors = stream_get_contents($stderr, 65_537);

            if ($exitCode !== 0 || !is_string($output) || strlen($output) > 65_536) {
                $diagnostics = (is_string($errors) ? $errors : '')
                    . (is_string($output) ? $output : '');
                $memoryError =
                    stripos($diagnostics, 'Allowed memory size') !== false
                    || stripos($diagnostics, 'Out of memory') !== false;

                return $this->incomplete(
                    $absolutePath,
                    $memoryError ? 'worker-memory-limit' : 'worker-failed',
                    $expectedBytes,
                    $analysisContext
                );
            }

            if (!is_string($errors) || trim($errors) !== '') {
                return $this->incomplete($absolutePath, 'worker-diagnostic', $expectedBytes, $analysisContext);
            }

            $data = json_decode($output, true, 32, JSON_THROW_ON_ERROR);

            if (!is_array($data)
                || ($data['status'] ?? null) !== 'complete'
                || ($data['source_bytes'] ?? null) !== $expectedBytes
                || !is_array($data['analysis'] ?? null)
                || !$this->isValidAnalysis($data['analysis'])
            ) {
                return $this->incomplete($absolutePath, 'worker-result-invalid', $expectedBytes, $analysisContext);
            }

            return [
                'status' => 'complete',
                'mode' => 'worker',
                'source_bytes' => $expectedBytes,
                'analysis' => $data['analysis'],
            ];
        } catch (Throwable $exception) {
            return $this->incomplete($absolutePath, 'worker-error', $expectedBytes, $analysisContext);
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            if (is_resource($process)) {
                @proc_terminate($process, 9);
                @proc_close($process);
            }
            if (is_resource($stdout)) {
                fclose($stdout);
            }
            if (is_resource($stderr)) {
                fclose($stderr);
            }
        }
    }

    /** @param array<string, mixed> $analysis */
    private function isValidAnalysis(array $analysis): bool
    {
        return is_bool($analysis['reportable'] ?? null)
            && is_int($analysis['score'] ?? null)
            && is_int($analysis['confidence'] ?? null)
            && is_string($analysis['severity'] ?? null)
            && (!$analysis['reportable']
                || in_array($analysis['severity'], ['low', 'medium', 'high', 'critical'], true))
            && is_array($analysis['indicators'] ?? null)
            && is_array($analysis['reductions'] ?? null)
            && is_array($analysis['adjustments'] ?? null);
    }

    /** @return array<string, mixed> */
    private function incomplete(
        string $path,
        string $reasonCode,
        ?int $bytes,
        ?PhpAnalysisContext $analysisContext
    ): array
    {
        $reason = match ($reasonCode) {
            'unreadable' => 'PHP-bestand ontbreekt of is niet leesbaar.',
            'unknown-size' => 'Bestandsgrootte kon niet betrouwbaar worden bepaald.',
            'size-limit' => 'PHP-bestand overschrijdt de harde analysegrens van 8 MiB.',
            'read-failed' => 'PHP-bestand kon niet volledig of stabiel worden gelezen.',
            'analysis-error' => 'PHP-bronanalyse is met een fout onderbroken.',
            'worker-unavailable' => 'Niet genoeg veilig geheugen voor directe analyse; afzonderlijke worker is niet beschikbaar.',
            'worker-output' => 'Tijdelijke uitvoer van de afzonderlijke worker is niet beschikbaar.',
            'worker-start' => 'Afzonderlijke PHP-worker kon niet worden gestart.',
            'worker-timeout' => 'Afzonderlijke PHP-worker overschreed de tijdslimiet.',
            'worker-memory-limit' => 'Afzonderlijke PHP-worker overschreed de geheugenlimiet.',
            'worker-diagnostic' => 'Afzonderlijke PHP-worker meldde een uitvoeringswaarschuwing.',
            'worker-result-invalid' => 'Afzonderlijke PHP-worker gaf geen geldig, volledig analyseresultaat.',
            default => 'Afzonderlijke PHP-bronanalyse is niet volledig afgerond.',
        };

        // Beperkte tekstcontrole op bekende IOC's en webshellnamen.
        // Ook als deze niets vindt, blijft de inhoudsanalyse onvolledig.
        $text = $this->scanTextualIndicators($path, $analysisContext?->includeHistoricalHklIocs ?? true);

        return [
            'status' => 'incomplete',
            'mode' => 'textual-fallback',
            'source_bytes' => $bytes,
            'reason_code' => $reasonCode,
            'reason' => $reason . ' Volledige inhoudsanalyse vereist handmatige of aanvullende controle.',
            'textual_bytes_scanned' => $text['bytes'],
            'textual_indicators' => $text['indicators'],
        ];
    }

    /** @return array{bytes:int,indicators:list<string>} */
    private function scanTextualIndicators(string $path, bool $includeHistoricalHklIocs): array
    {
        $total = 0;
        $indicators = [];
        if (!PhpAnalysisLimits::hasMemoryHeadroom(2 * 1024 * 1024)
            || $path === '' || !is_file($path) || !is_readable($path)
        ) {
            return ['bytes' => 0, 'indicators' => []];
        }

        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            return ['bytes' => 0, 'indicators' => []];
        }

        $tail = '';
        try {
            while ($total < PhpAnalysisLimits::MAX_FALLBACK_BYTES && !feof($handle)) {
                $part = @fread($handle, min(
                    PhpAnalysisLimits::CHUNK_BYTES,
                    PhpAnalysisLimits::MAX_FALLBACK_BYTES - $total
                ));
                if (!is_string($part) || $part === '') {
                    break;
                }

                $total += strlen($part);
                $window = $tail . $part;

                if ($includeHistoricalHklIocs && HklInternalProfile::matchesHistoricalContent($window, false)) {
                    $indicators['ioc'] = HklInternalProfile::fallbackLabel();
                }

                if (preg_match(
                    '/\b(?:FilesMan|IndoXploit|AnonymousFox|b374k)\b'
                    . '|(?:\bWSO\b.{0,80}\bShell\b)'
                    . '|(?:\bC99\b.{0,80}\bShell\b)'
                    . '|(?:\bR57\b.{0,80}\bShell\b)'
                    . '|(?:Alfa\s*Shell)/is',
                    $window
                ) === 1) {
                    $indicators['webshell'] = 'Bekende webshellnaam aangetroffen in beperkte tekstcontrole';
                }

                // IOC's die over twee leesblokken heen lopen blijven herkenbaar.
                $tail = substr($window, -256);
            }
        } finally {
            fclose($handle);
        }

        return ['bytes' => $total, 'indicators' => array_values($indicators)];
    }
}
