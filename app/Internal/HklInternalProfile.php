<?php

declare(strict_types=1);

namespace HKL\Forensics\Internal;

use HKL\Forensics\Core\Distribution\TNGDistributionPolicy;

/** Internal HKL settings; never copy this class to a standard distribution. */
final class HklInternalProfile
{
    /** Site-specific profile based on the directory names supplied by HKL. */
    private const HKL_DIRECTORIES = [
        'bidprentjes' => ['category' => 'images', 'location' => 'upload', 'reason' => 'HKL-collectiemap; aard van alle bestanden nog te controleren.'],
        'bot-trap' => ['category' => 'security', 'location' => 'mixed', 'reason' => 'Naam wijst op lokale botwering; werking en herkomst nog te controleren.'],
        'timeline_2.3.1' => ['category' => 'extension', 'location' => 'mixed', 'reason' => 'Naam wijst op een tijdlijnuitbreiding; herkomst nog te controleren.'],
        'hkl_gedcom' => ['category' => 'gedcom', 'location' => 'sensitive', 'reason' => 'Naam wijst op lokale GEDCOM-opslag; kan persoonsgegevens bevatten.'],
        'hkl_gena_backup' => ['category' => 'backup', 'location' => 'sensitive', 'reason' => 'Naam wijst op lokale genealogieback-ups; niet automatisch veilig of afgeschermd.'],
    ];

    public static function directories(): array
    {
        TNGDistributionPolicy::requireInternal();
        return self::HKL_DIRECTORIES;
    }

    public static function matchesHistoricalContent(string $text, bool $strict = true): bool
    {
        TNGDistributionPolicy::requireInternal();
        $result = preg_match('/pemudaterang\.site|\/slogc2\/?/i', $text);
        if ($result === false && $strict) {
            throw new \RuntimeException('HKL: patrooncontrole niet volledig uitgevoerd: ' . preg_last_error_msg());
        }
        return $result === 1;
    }

    public static function historicalLabel(): string
    {
        TNGDistributionPolicy::requireInternal();
        return 'Bekende IOC pemudaterang.site/slogc2 aangetroffen (tekstueel signaal)';
    }

    public static function fallbackLabel(): string
    {
        TNGDistributionPolicy::requireInternal();
        return 'Bekende HKL-malware-IOC aangetroffen in beperkte tekstcontrole';
    }

    public static function incidentFinding(string $name, array $directories, string $location): ?array
    {
        TNGDistributionPolicy::requireInternal();
        $incident = self::incidentIndicator($name, $directories);
        if ($incident === null) {
            return null;
        }
        return [
            'severity' => $incident === 'hkl-stage-name' && $location !== 'upload' ? 'medium' : 'high',
            'category' => 'tng-hkl-incident-name',
            'reason' => 'Naam of mapsegment komt overeen met een optioneel HKL-incidentkenmerk; geen bevestiging van besmetting.',
            'indicators' => ['incident_indicator=' . $incident, 'indicator_profile=HKL'],
        ];
    }

    /** @param list<string> $directories */
    private static function incidentIndicator(string $filename, array $directories): ?string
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

}
