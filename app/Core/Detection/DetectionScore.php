<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

final class DetectionScore
{
    private int $score = 0;

    /**
     * @var list<array{
     *     type: string,
     *     points: int,
     *     label: string
     * }>
     */
    private array $adjustments = [];

    public function add(
        int $points,
        string $label
    ): self {
        if ($points <= 0) {
            return $this;
        }

        $this->score += $points;

        $this->adjustments[] = [
            'type' => 'increase',
            'points' => $points,
            'label' => $label,
        ];

        return $this;
    }

    public function reduce(
        int $points,
        string $label
    ): self {
        if ($points <= 0) {
            return $this;
        }

        $this->score -= $points;

        $this->adjustments[] = [
            'type' => 'reduction',
            'points' => -$points,
            'label' => $label,
        ];

        return $this;
    }

    public function clamp(): self
    {
        $this->score = max(
            0,
            min(200, $this->score)
        );

        return $this;
    }

    public function score(): int
    {
        return max(
            0,
            min(200, $this->score)
        );
    }

    public function severity(): string
    {
        return match (true) {
            $this->score() >= 120 => 'critical',
            $this->score() >= 80 => 'high',
            $this->score() >= 50 => 'medium',
            $this->score() >= 25 => 'low',
            default => 'none',
        };
    }

    public function confidence(): int
    {
        $score = $this->score();

        return match (true) {
            $score >= 150 => 98,
            $score >= 120 => 92,
            $score >= 100 => 85,
            $score >= 80 => 75,
            $score >= 60 => 60,
            $score >= 40 => 45,
            $score >= 25 => 30,
            default => 10,
        };
    }

    public function isReportable(): bool
    {
        return $this->severity() !== 'none';
    }

    /**
     * @return list<array{
     *     type: string,
     *     points: int,
     *     label: string
     * }>
     */
    public function adjustments(): array
    {
        return $this->adjustments;
    }

    /**
     * @return list<string>
     */
    public function positiveIndicators(): array
    {
        return array_values(
            array_map(
                static fn (array $adjustment): string =>
                    $adjustment['label'],
                array_filter(
                    $this->adjustments,
                    static fn (array $adjustment): bool =>
                        $adjustment['type'] === 'increase'
                )
            )
        );
    }

    /**
     * @return list<string>
     */
    public function reductions(): array
    {
        return array_values(
            array_map(
                static fn (array $adjustment): string =>
                    $adjustment['label'],
                array_filter(
                    $this->adjustments,
                    static fn (array $adjustment): bool =>
                        $adjustment['type'] === 'reduction'
                )
            )
        );
    }

    /**
     * @return array{
     *     score: int,
     *     severity: string,
     *     confidence: int,
     *     reportable: bool,
     *     positive_indicators: list<string>,
     *     reductions: list<string>,
     *     adjustments: list<array{
     *         type: string,
     *         points: int,
     *         label: string
     *     }>
     * }
     */
    public function toArray(): array
    {
        return [
            'score' => $this->score(),
            'severity' => $this->severity(),
            'confidence' => $this->confidence(),
            'reportable' => $this->isReportable(),
            'positive_indicators' =>
                $this->positiveIndicators(),
            'reductions' =>
                $this->reductions(),
            'adjustments' =>
                $this->adjustments(),
        ];
    }
}