<?php

declare(strict_types=1);

namespace HKL\Forensics\Core\Detection;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;
use InvalidArgumentException;

/**
 * Explicit platform policy for one source analysis.
 * Null in the existing analyzer API preserves the legacy SafeContext behavior.
 * Only these bounded scalar values are passed to the trusted analysis worker.
 */
final class PhpAnalysisContext
{
    public function __construct(
        public readonly bool $riskLocation,
        public readonly int $pathReduction = 0,
        public readonly bool $includeHistoricalHklIocs = true,
        public readonly bool $calibrateUpload = false,
        public readonly bool $calibrateBinaryMarker = false,
    ) {
        if ($pathReduction < 0 || $pathReduction > 49) {
            throw new InvalidArgumentException('Ongeldige contextuele scoreverlaging.');
        }
        self::assertForRuntime($this);
    }

    /** The standard build accepts only an explicit TNG analysis context. */
    public static function assertForRuntime(?self $context): void
    {
        if (TNGDistributionPolicy::STANDARD_ONLY
            && ($context === null || $context->includeHistoricalHklIocs
                || $context->pathReduction !== 0 || !$context->calibrateUpload)) {
            throw new InvalidArgumentException('Expliciete standaard-TNG-analysecontext vereist.');
        }
    }

    public function toWorkerArgument(): string
    {
        return json_encode([
            'risk_location' => $this->riskLocation,
            'path_reduction' => $this->pathReduction,
            'historical_hkl_iocs' => $this->includeHistoricalHklIocs,
            'calibrate_upload' => $this->calibrateUpload,
            'calibrate_binary_marker' => $this->calibrateBinaryMarker,
        ], JSON_THROW_ON_ERROR);
    }

    public static function fromWorkerArgument(string $argument): self
    {
        if (strlen($argument) > 256) {
            throw new InvalidArgumentException('Ongeldige PHP-analysecontext.');
        }
        $data = json_decode($argument, true, 4, JSON_THROW_ON_ERROR);
        if (!is_array($data) || !in_array(count($data), [3, 5], true)
            || !is_bool($data['risk_location'] ?? null)
            || !is_int($data['path_reduction'] ?? null)
            || !is_bool($data['historical_hkl_iocs'] ?? null)
            || (count($data) === 5 && (!is_bool($data['calibrate_upload'] ?? null)
                || !is_bool($data['calibrate_binary_marker'] ?? null)))) {
            throw new InvalidArgumentException('Ongeldige PHP-analysecontext.');
        }
        return new self($data['risk_location'], $data['path_reduction'], $data['historical_hkl_iocs'],
            $data['calibrate_upload'] ?? false, $data['calibrate_binary_marker'] ?? false);
    }
}
