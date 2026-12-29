<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use InvalidArgumentException;

/**
 * Combineert de onafhankelijke controles van één inventarisrecord.
 *
 * Eén rij per bestand, met alle oorspronkelijke bevindingen als evidence.
 * Punten van verschillende controles worden nooit opgeteld: de PHP-analyzer
 * kan bijvoorbeeld reeds locatiepunten hebben toegekend.
 */
final class FindingConsolidator
{
    /**
     * Kalibreer alleen metadata-indicatoren volgens de bestaande scoreschaal.
     * De ernst is een controleprioriteit, niet een bevestiging van malware.
     *
     * @param array<string, mixed> $finding
     * @return array<string, mixed>
     */
    public static function scoreMetadata(array $finding): array
    {
        $points = match ($finding['severity'] ?? null) {
            'low' => 25,
            'medium' => 60,
            'high' => 100,
            'critical' => 130,
            default => throw new InvalidArgumentException('Onbekend risiconiveau.'),
        };

        $score = new DetectionScore();
        $score->add($points, (string) $finding['reason']);
        $score->clamp();

        $finding['score'] = $score->score();
        $finding['severity'] = $score->severity();
        $finding['confidence'] = $score->confidence();
        $finding['score_basis'] = 'metadata';
        $finding['reductions'] = $score->reductions();
        $finding['adjustments'] = $score->adjustments();

        return $finding;
    }

    /**
     * @param list<array<string,mixed>> $findings Bevindingen van één bestand.
     * @return list<array<string,mixed>> Nul of één samengevoegde bevinding.
     */
    public static function consolidate(array $findings): array
    {
        if ($findings === []) {
            return [];
        }

        $path = (string) ($findings[0]['path'] ?? '');
        $evidence = [];
        $seen = [];
        $primary = null;
        $analysis = null;
        $categories = [];
        $reasons = [];
        $indicators = [];

        foreach ($findings as $finding) {
            // Vergelijk exacte relatieve paden. Linux kan bestanden hebben
            // die uitsluitend in hoofdletters verschillen.
            if (($finding['path'] ?? null) !== $path) {
                throw new InvalidArgumentException('Bevindingen van verschillende bestanden mogen niet worden samengevoegd.');
            }
            $signature = serialize($finding);
            if (isset($seen[$signature])) {
                continue;
            }
            $seen[$signature] = true;
            $evidence[] = $finding;

            $categories[] = (string) ($finding['category'] ?? '');
            $reasons[] = (string) ($finding['reason'] ?? '');
            foreach ($finding['indicators'] ?? [] as $indicator) {
                $indicators[] = (string) $indicator;
            }

            // Hoogste ernst eerst. Alleen bij gelijke ernst beslissen
            // de reeds berekende score en vervolgens de inhoudelijke bron.
            if ($primary === null || self::comparePriority($finding, $primary) > 0) {
                $primary = $finding;
            }

            // Onvolledigheid moet ook zichtbaar blijven als een andere
            // controle een hogere ernst heeft dan de analysewaarschuwing.
            if (($finding['analysis_status'] ?? null) === 'incomplete'
                || (($finding['analysis_status'] ?? null) === 'complete' && $analysis === null)
            ) {
                $analysis = $finding;
            }
        }

        $merged = $primary;
        $merged['categories'] = array_values(array_unique($categories));
        $merged['reason'] = implode(' | ', array_values(array_unique($reasons)));
        $merged['indicators'] = array_values(array_unique($indicators));
        $merged['finding_count'] = count($evidence);
        $merged['evidence'] = $evidence;

        // Neem score en zekerheid uitsluitend over van de primaire
        // bevinding. Een onvolledige analyse krijgt geen verzonnen score.
        if (!isset($merged['score'])) {
            unset($merged['score'], $merged['confidence'], $merged['score_basis']);
        }

        if ($analysis !== null) {
            foreach (['analysis_status', 'analysis_mode', 'reason_code', 'source_bytes', 'textual_bytes_scanned'] as $field) {
                if (array_key_exists($field, $analysis)) {
                    $merged[$field] = $analysis[$field];
                }
            }
        }

        return [$merged];
    }

    /** @param array<string,mixed> $left @param array<string,mixed> $right */
    private static function comparePriority(array $left, array $right): int
    {
        $severity = self::weight((string) ($left['severity'] ?? ''))
            <=> self::weight((string) ($right['severity'] ?? ''));

        if ($severity !== 0) {
            return $severity;
        }

        $score = (int) ($left['score'] ?? -1) <=> (int) ($right['score'] ?? -1);
        if ($score !== 0) {
            return $score;
        }

        return (($left['score_basis'] ?? null) === 'php-patterns' ? 1 : 0)
            <=> (($right['score_basis'] ?? null) === 'php-patterns' ? 1 : 0);
    }

    private static function weight(string $severity): int
    {
        return match ($severity) {
            'critical' => 4,
            'high' => 3,
            'medium' => 2,
            'low' => 1,
            default => 0,
        };
    }
}
