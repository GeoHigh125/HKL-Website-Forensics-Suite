<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\PathGuard;
use HKL\Forensics\Modules\TNG\TNGContentProbe;
use HKL\Forensics\Modules\TNG\TNGDetector;
use HKL\Forensics\Modules\TNG\TNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGSpecificRiskDetector;

require dirname(__DIR__) . '/vendor/autoload.php';

final class TNGIntegrationTestSkipped extends RuntimeException {}

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function rejects(callable $action): void
{
    try {
        $action();
    } catch (InvalidArgumentException $expected) {
        return;
    }
    throw new RuntimeException('Ongeldige invoer werd niet afgewezen.');
}

function record(string $path): array
{
    return ['status' => 'processed', 'relative_path' => $path];
}

function fixture(string $root, string $relative, string $text): string
{
    $path = $root . '/' . $relative;
    if (!is_dir(dirname($path))) {
        mkdir(dirname($path), 0777, true);
    }
    if (file_put_contents($path, $text) === false) {
        throw new RuntimeException('Testbestand kon niet worden gemaakt.');
    }
    return $path;
}

function category(array $result, string $category): bool
{
    foreach ($result['findings'] as $finding) {
        if (in_array($category, $finding['categories'] ?? [$finding['category']], true)) {
            return true;
        }
    }
    return false;
}

function removeFixture(string $path): void
{
    if (is_link($path)) {
        if (DIRECTORY_SEPARATOR === '\\' && is_dir($path)) {
            rmdir($path);
        } else {
            unlink($path);
        }
        return;
    }
    if (is_file($path)) {
        unlink($path);
        return;
    }
    if (is_dir($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($path);
    }
}

function samePhysicalPath(string $first, string $second): bool
{
    if (DIRECTORY_SEPARATOR === '\\') {
        return strcasecmp(str_replace('\\', '/', $first), str_replace('\\', '/', $second)) === 0;
    }
    return $first === $second;
}

/**
 * Read-only local preview with bounded output and explicit coverage counts.
 * No raw source, configuration values or database contents are printed.
 */
function scanTree(string $rootPath, TNGRiskScanner $scanner, bool $progress = false): array
{
    $root = PathGuard::requireReadableDirectory($rootPath);
    $started = hrtime(true);
    $summary = [
        'processed_records' => 0,
        'available_files' => 0,
        'unavailable_files' => 0,
        'files_with_findings' => 0,
        'skipped_links_or_aliases' => 0,
        'skipped_directories' => 0,
        'skipped_entries' => 0,
        'php_candidates' => 0,
        'php_complete' => 0,
        'php_incomplete' => 0,
        'php_not_candidate' => 0,
        'php_candidate_by_extension' => 0,
        'php_candidate_by_marker' => 0,
        'php_modes' => [],
        'probe_full' => 0,
        'probe_sampled' => 0,
        'probe_incomplete' => 0,
        'probe_not_needed' => 0,
        'probe_bytes' => 0,
        'htaccess_complete' => 0,
        'htaccess_incomplete' => 0,
        'script_header_hints' => 0,
        'image_signatures' => 0,
        'marker_contexts' => [],
        'binary_marker_quality' => [],
        'by_severity' => ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0],
        'by_category' => [],
        'samples' => ['critical' => [], 'high' => [], 'medium' => [], 'low' => []],
    ];
    $pending = [[$root, '']];
    while ($pending !== []) {
        [$directory, $relativeDirectory] = array_pop($pending);
        try {
            $entries = new FilesystemIterator($directory, FilesystemIterator::SKIP_DOTS);
            foreach ($entries as $entry) {
                $name = $entry->getFilename();
                if (preg_match('/[\x00-\x1f\x7f:]/', $name) === 1
                    || (DIRECTORY_SEPARATOR === '/' && str_contains($name, '\\'))
                    || rtrim($name, ". ") === '') {
                    $summary['skipped_entries']++;
                    continue;
                }
                $relative = $relativeDirectory === '' ? $name : $relativeDirectory . '/' . $name;
                $absolute = $entry->getPathname();
                clearstatcache(true, $absolute);
                if ($entry->isLink()) {
                    $summary['skipped_links_or_aliases']++;
                    continue;
                }
                $resolved = realpath($absolute);
                if ($resolved === false) {
                    $summary['skipped_entries']++;
                    continue;
                }
                if (!samePhysicalPath($absolute, $resolved)) {
                    $summary['skipped_links_or_aliases']++;
                    continue;
                }
                if ($entry->isDir()) {
                    if (!is_readable($absolute)) {
                        $summary['skipped_directories']++;
                        continue;
                    }
                    $pending[] = [$resolved, $relative];
                    continue;
                }
                if (!$entry->isFile()) {
                    $summary['skipped_entries']++;
                    continue;
                }

                try {
                    $result = $scanner->analyseRecord(record($relative));
                } catch (InvalidArgumentException $exception) {
                    $summary['skipped_entries']++;
                    continue;
                }

                $summary['processed_records']++;
                $summary[$result['file_status'] === 'processed' ? 'available_files' : 'unavailable_files']++;
                $phpStatus = str_replace('-', '_', $result['php_status']);
                $summary['php_' . $phpStatus]++;
                if ($result['php_candidate_reason'] !== null) {
                    $summary['php_candidates']++;
                    $summary['php_candidate_by_' . $result['php_candidate_reason']]++;
                }
                if ($result['php_mode'] !== null) {
                    $mode = $result['php_mode'];
                    $summary['php_modes'][$mode] = ($summary['php_modes'][$mode] ?? 0) + 1;
                }
                $summary['probe_' . str_replace('-', '_', $result['probe_status'])]++;
                $summary['probe_bytes'] += $result['probe_bytes'];
                if ($result['htaccess_status'] !== 'not-applicable') {
                    $summary['htaccess_' . $result['htaccess_status']]++;
                }
                if ($result['image_signature'] !== null) {
                    $summary['image_signatures']++;
                }
                if ($result['marker_context'] !== null) {
                    $key = $result['marker_context'];
                    $summary['marker_contexts'][$key] = ($summary['marker_contexts'][$key] ?? 0) + 1;
                }
                if ($result['binary_marker_quality'] !== null) {
                    $key = $result['binary_marker_quality'];
                    $summary['binary_marker_quality'][$key] = ($summary['binary_marker_quality'][$key] ?? 0) + 1;
                }
                if ($result['script_hint']) {
                    $summary['script_header_hints']++;
                }

                if ($result['findings'] !== []) {
                    $summary['files_with_findings']++;
                    $finding = $result['findings'][0];
                    $severity = $finding['severity'];
                    $summary['by_severity'][$severity]++;
                    foreach ($finding['categories'] as $category) {
                        $summary['by_category'][$category] = ($summary['by_category'][$category] ?? 0) + 1;
                    }
                    if (count($summary['samples'][$severity]) < 15) {
                        $summary['samples'][$severity][] = [
                            'path' => $finding['path'],
                            'severity' => $severity,
                            'score' => $finding['score'] ?? null,
                            'score_basis' => $finding['score_basis'] ?? null,
                            'categories' => $finding['categories'],
                            'php_status' => $result['php_status'],
                            'php_content_score' => $result['php_score'],
                            'marker_context' => $result['marker_context'],
                            'image_signature' => $result['image_signature'],
                            'binary_marker_quality' => $result['binary_marker_quality'],
                            'indicators' => $finding['indicators'],
                        ];
                    }
                }
                if ($progress && $summary['processed_records'] % 250 === 0) {
                    fwrite(STDERR, sprintf(
                        "Voortgang: %d bestanden, %d PHP afgerond, %d PHP onvolledig, %d bevindingen (%d s).\n",
                        $summary['processed_records'], $summary['php_complete'], $summary['php_incomplete'],
                        $summary['files_with_findings'], (int) ((hrtime(true) - $started) / 1e9)
                    ));
                }
            }
        } catch (UnexpectedValueException $exception) {
            $summary['skipped_directories']++;
        }
    }
    ksort($summary['by_category']);
    ksort($summary['php_modes']);
    ksort($summary['marker_contexts']);
    ksort($summary['binary_marker_quality']);
    $summary['elapsed_seconds'] = round((hrtime(true) - $started) / 1e9, 2);
    return $summary;
}

// All code examples below are inert fixture strings, never executed.
$analyzer = new PhpPatternAnalyzer();
$metadata = new TNGSpecificRiskDetector();
$hkl = TNGSpecificRiskDetector::forHKL();
$incident = TNGSpecificRiskDetector::forHKL(true);
$neutral = new PhpAnalysisContext(false, 0, false);
$risk = new PhpAnalysisContext(true, 0, false);
$benign = '<?php $example = 1;';
$weak = '<?php assert("example");';
$strong = '<?php eval($_POST["fixture"]);';
$historical = '<?php // pemudaterang.site';
$cases = [];

$cases['Legacy PHP-context blijft identiek zonder optionele context'] = static function (string $root) use ($analyzer, $benign, $weak): void {
    check($analyzer->analyse('uploads/file.php', $benign)['score'] === 25, 'Legacy uploadcontext gewijzigd.');
    check($analyzer->analyse('tests/file.php', $weak)['score'] === 20, 'Legacy contextverlaging gewijzigd.');
};
$cases['Expliciete platformcontext kan MediaWiki-locatieheuristiek vervangen'] = static function (string $root) use ($analyzer, $neutral, $risk, $benign): void {
    check($analyzer->analyse('images/file.php', $benign, $neutral)['score'] === 0, 'Legacy locatie lekt door.');
    check($analyzer->analyse('photos/file.php', $benign, $risk)['score'] === 25, 'TNG-opslagcontext niet gebruikt.');
};
$cases['TNG gebruikt geen onbedoelde MediaWiki-testverlaging'] = static function (string $root) use ($analyzer, $neutral, $weak): void {
    $out = $analyzer->analyse('tests/file.php', $weak, $neutral);
    check($out['score'] === 35 && $out['reductions'] === [], 'MediaWiki-verlaging toegepast.');
};
$cases['Historische HKL-inhoudsindicator blijft legacy actief en TNG optioneel'] = static function (string $root) use ($analyzer, $neutral, $historical): void {
    check($analyzer->analyse('file.php', $historical)['score'] === 180, 'Legacy IOC verloren.');
    check($analyzer->analyse('file.php', $historical, $neutral)['score'] === 0, 'Uitgeschakelde IOC actief.');
    check($analyzer->analyse('file.php', $historical, new PhpAnalysisContext(false, 0, true))['score'] === 180, 'Optionele IOC gemist.');
};
$cases['Algemene webshell-indicator blijft actief bij uitgeschakelde historische IOC'] = static function (string $root) use ($analyzer, $neutral): void {
    check($analyzer->analyse('file.php', '<?php // FilesMan', $neutral)['score'] === 140, 'Algemene tekstindicator verloren.');
};
$cases['Platformcontext wordt eenduidig naar worker en terug overgedragen'] = static function (string $root) use ($risk): void {
    $copy = PhpAnalysisContext::fromWorkerArgument($risk->toWorkerArgument());
    check($copy->riskLocation && $copy->pathReduction === 0 && !$copy->includeHistoricalHklIocs, 'Workerpolicy onjuist.');
};
$cases['Ongeldige workercontext en scoreverlaging worden afgewezen'] = static function (string $root): void {
    rejects(static fn () => new PhpAnalysisContext(false, -1, false));
    rejects(static fn () => new PhpAnalysisContext(false, 50, false));
    rejects(static fn () => PhpAnalysisContext::fromWorkerArgument('{"risk_location":1,"path_reduction":0,"historical_hkl_iocs":false}'));
    rejects(static fn () => PhpAnalysisContext::fromWorkerArgument(str_repeat('x', 257)));
};
$cases['TNG-metadata en inhoudsanalyse delen uploadcontext'] = static function (string $root) use ($metadata, $hkl): void {
    foreach (['photos/photo.jpg', 'documents/x.php', 'media/album/x.php', 'headstones/x.php', 'classes/uploads/x.php', 'classes/tmp/x.php'] as $path) {
        check($metadata->phpAnalysisContext($path)->riskLocation, 'Context ontbreekt: ' . $path);
    }
    check($hkl->phpAnalysisContext('bidprentjes/x.php')->riskLocation, 'HKL-opslagcontext ontbreekt.');
    check(!$metadata->phpAnalysisContext('bidprentjes/x.php')->riskLocation, 'HKL-layout automatisch geactiveerd.');
};
$cases['Legitieme broncodemappen zijn geen automatische risicolocaties'] = static function (string $root) use ($metadata): void {
    foreach (['classes/test.php', 'histories/story.php', 'templates/template1/img/example.php', 'classes/upload/Handler.php'] as $path) {
        $context = $metadata->phpAnalysisContext($path);
        check(!$context->riskLocation && $context->pathReduction === 0, 'Onjuiste TNG-context: ' . $path);
    }
};
$cases['HKL-profiel voor inhoudsindicator is expliciet opt-in'] = static function (string $root) use ($hkl, $incident): void {
    check(!$hkl->phpAnalysisContext('file.php')->includeHistoricalHklIocs, 'Layout activeert inhouds-IOC.');
    check($incident->phpAnalysisContext('file.php')->includeHistoricalHklIocs, 'Optionele inhouds-IOC niet geactiveerd.');
};
$cases['Directe bestandsanalyse respecteert de opgegeven policy'] = static function (string $root) use ($risk, $historical): void {
    $path = fixture($root, 'file.php', $historical);
    $out = (new PhpFileAnalyzer())->analyse($path, 'photos/file.php', $risk);
    check($out['status'] === 'complete' && $out['mode'] === 'direct', 'Directe analyse niet afgerond.');
    check($out['analysis']['score'] === 25, 'Directe policy onjuist.');
};
$cases['Worker gebruikt dezelfde context als directe analyse'] = static function (string $root) use ($risk, $historical): void {
    foreach (['proc_open', 'proc_get_status', 'proc_terminate', 'proc_close'] as $function) {
        if (!function_exists($function)) {
            throw new TNGIntegrationTestSkipped('Processen niet beschikbaar voor worker.');
        }
    }
    $source = "<?php /* " . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES + 32) . " */\n// pemudaterang.site\n";
    $path = fixture($root, 'large.php', $source);
    $file = new PhpFileAnalyzer();
    $out = $file->analyse($path, 'photos/large.php', $risk);
    check($out['status'] === 'complete' && $out['mode'] === 'worker', 'Worker niet afgerond: ' . ($out['reason_code'] ?? '-'));
    check($out['analysis']['score'] === 25, 'Worker-policy wijkt af.');
    $on = $file->analyse($path, 'photos/large.php', new PhpAnalysisContext(true, 0, true));
    check($on['status'] === 'complete' && $on['analysis']['score'] === 200, 'Worker mist expliciete IOC-policy.');
};
$cases['Legacy worker zonder expliciete policy blijft ondersteund'] = static function (string $root): void {
    foreach (['proc_open', 'proc_get_status', 'proc_terminate', 'proc_close'] as $function) {
        if (!function_exists($function)) {
            throw new TNGIntegrationTestSkipped('Processen niet beschikbaar voor worker.');
        }
    }
    $path = fixture($root, 'large.php', "<?php /* " . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES + 32) . " */\n");
    $out = (new PhpFileAnalyzer())->analyse($path, 'uploads/large.php');
    check($out['status'] === 'complete' && $out['mode'] === 'worker', 'Legacy worker niet afgerond.');
    check($out['analysis']['score'] === 25, 'Legacy workercontext gewijzigd.');
};
$cases['Beperkte fallback respecteert uitgeschakelde historische IOC'] = static function (string $root) use ($neutral): void {
    $path = fixture($root, 'large.php', '<?php /* pemudaterang.site ' . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES + 32) . ' */');
    $file = new PhpFileAnalyzer(allowWorker: false);
    $off = $file->analyse($path, 'large.php', $neutral);
    check($off['status'] === 'incomplete' && $off['textual_indicators'] === [], 'Fallback-IOC onbedoeld actief.');
    $on = $file->analyse($path, 'large.php', new PhpAnalysisContext(false, 0, true));
    check($on['status'] === 'incomplete' && count($on['textual_indicators']) === 1, 'Optionele fallback-IOC gemist.');
};
$cases['Algemene tekstindicator blijft ook in beperkte fallback behouden'] = static function (string $root) use ($neutral): void {
    $path = fixture($root, 'large.php', '<?php /* FilesMan ' . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES + 32) . ' */');
    $out = (new PhpFileAnalyzer(allowWorker: false))->analyse($path, 'large.php', $neutral);
    check($out['status'] === 'incomplete' && count($out['textual_indicators']) === 1, 'Algemene fallbackindicator gemist.');
};
foreach (['classes/example.php', 'templates/template1/example.php', 'histories/example.php', 'private/settings.php', 'font/courier/courier.php', 'mods/example.php', 'languages/Dutch/text.php'] as $relative) {
    $cases['Ook gewone broncode wordt volledig geanalyseerd: ' . $relative] = static function (string $root) use ($relative, $strong): void {
        fixture($root, $relative, $strong);
        $r = (new TNGRiskScanner($root))->analyseRecord(record($relative));
        check($r['php_status'] === 'complete' && category($r, 'php-patterns'), 'Inhoudsanalyse ontbreekt.');
        check($r['php_score'] >= 110, 'Sterke indicator verlaagd.');
    };
}
$cases['Onschuldige PHP-code blijft zonder inhoudelijke bevinding'] = static function (string $root) use ($benign): void {
    fixture($root, 'classes/example.php', $benign);
    $r = (new TNGRiskScanner($root))->analyseRecord(record('classes/example.php'));
    check($r['php_status'] === 'complete' && $r['php_score'] === 0 && $r['findings'] === [], 'Veilige fixture onterecht gemeld.');
};
$cases['PHP-bestand met gewone naam in uploadopslag blijft gemeld'] = static function (string $root) use ($benign): void {
    fixture($root, 'photos/arbitrary.php', $benign);
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/arbitrary.php'));
    check($r['php_status'] === 'complete' && category($r, 'tng-executable-upload'), 'Metadata-indicator verloren.');
    check(count($r['findings']) === 1 && $r['findings'][0]['score'] === 100, 'Locatiescore opgeteld.');
};
$cases['Hoge inhouds- en metadatascores worden eenmaal geconsolideerd'] = static function (string $root) use ($strong): void {
    fixture($root, 'photos/arbitrary.php', $strong);
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/arbitrary.php'));
    check(count($r['findings']) === 1 && category($r, 'tng-executable-upload') && category($r, 'php-patterns'), 'Evidence verloren.');
    check($r['findings'][0]['score'] === max(100, $r['php_score'])
        && $r['findings'][0]['php_content_score'] === $r['php_score'], 'Scores opgeteld of onjuiste inhoudscore.');
};
foreach (['photos/arbitrary.jpg', 'documents/arbitrary.pdf', 'root-note.dat'] as $relative) {
    $cases['PHP-marker onder niet-PHP-naam: ' . $relative] = static function (string $root) use ($relative, $strong): void {
        fixture($root, $relative, 'example-prefix ' . $strong);
        $r = (new TNGRiskScanner($root))->analyseRecord(record($relative));
        check($r['php_candidate_reason'] === 'marker' && $r['php_status'] === 'complete', 'PHP-marker gemist.');
        check(category($r, 'tng-php-marker-nonphp-name') && category($r, 'php-patterns'), 'Verborgen PHP-indicator verloren.');
    };
}
$cases['PHP-achtige extensie in niet-laatste deel krijgt inhoudsanalyse'] = static function (string $root) use ($strong): void {
    fixture($root, 'photos/arbitrary.php.jpg', $strong);
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/arbitrary.php.jpg'));
    check($r['php_candidate_reason'] === 'extension' && $r['php_status'] === 'complete'
        && category($r, 'tng-double-executable-extension'), 'Dubbele extensie niet geanalyseerd.');
};
$cases['XML-declaratie is geen PHP-marker'] = static function (string $root): void {
    fixture($root, 'documents/example.xml', '<?xml version="1.0"?><root/>');
    $r = (new TNGRiskScanner($root))->analyseRecord(record('documents/example.xml'));
    check($r['php_status'] === 'not-candidate' && $r['probe_status'] === 'full' && $r['findings'] === [], 'XML als PHP herkend.');
};
$cases['PHP-korte tag en echo-tag leiden tot aanvullende analyse'] = static function (string $root): void {
    foreach (['a.dat' => '<?= "example" ?>', 'b.dat' => '<? echo "example"; ?>'] as $name => $source) {
        fixture($root, $name, $source);
        $r = (new TNGRiskScanner($root))->analyseRecord(record($name));
        check($r['php_candidate_reason'] === 'marker' && category($r, 'tng-php-marker-nonphp-name'), 'Korte tag gemist.');
    }
};
$cases['Groot niet-PHP-bestand krijgt begrensde begin- en eindcontrole'] = static function (string $root): void {
    $path = fixture($root, 'large.dat', str_repeat('x', TNGContentProbe::MAX_FULL_BYTES + 100) . '<?php $example = 1;');
    $probe = (new TNGContentProbe())->inspect($path);
    check($probe['status'] === 'sampled' && $probe['bytes'] === TNGContentProbe::MAX_FULL_BYTES, 'Probegrens onjuist.');
    check($probe['php_marker'], 'Marker in eindsample gemist.');
};
$cases['Groot bestand zonder marker blijft expliciet steekproefmatig gecontroleerd'] = static function (string $root): void {
    fixture($root, 'photos/large.dat', str_repeat('x', TNGContentProbe::MAX_FULL_BYTES + 100));
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/large.dat'));
    check($r['probe_status'] === 'sampled' && $r['php_status'] === 'not-candidate', 'Steekproef als volledige controle behandeld.');
};
$cases['Gescheiden samples worden niet aan elkaar geplakt als valse PHP-marker'] = static function (string $root): void {
    $text = str_repeat('x', TNGContentProbe::SAMPLE_BYTES - 2) . '<?'
        . str_repeat('x', 200) . 'php ' . str_repeat('x', TNGContentProbe::SAMPLE_BYTES - 4);
    $path = fixture($root, 'large.dat', $text);
    $probe = (new TNGContentProbe())->inspect($path);
    check($probe['status'] === 'sampled' && !$probe['php_marker'], 'Valse marker over samplegrens.');
};
$cases['Leeg bestand is een geldige volledige begrensde probe'] = static function (string $root): void {
    $path = fixture($root, 'empty.dat', '');
    $probe = (new TNGContentProbe())->inspect($path);
    check($probe['status'] === 'full' && $probe['bytes'] === 0 && !$probe['php_marker'], 'Leeg bestand onjuist.');
};
$cases['Scriptinterpreter onder willekeurige extensie wordt gemeld zonder shellanalyse'] = static function (string $root): void {
    fixture($root, 'photos/random.dat', "#!/bin/sh\n# inert fixture\n");
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/random.dat'));
    check($r['script_hint'] && category($r, 'tng-script-header') && $r['php_status'] === 'not-candidate', 'Scriptmarker gemist of als PHP uitgevoerd.');
};
$cases['Gewone CGI-scriptheader buiten mediamappen is geen automatische hoge melding'] = static function (string $root): void {
    fixture($root, 'cgi-bin/example.cgi', "#!/bin/sh\n# inert fixture\n");
    $r = (new TNGRiskScanner($root))->analyseRecord(record('cgi-bin/example.cgi'));
    check($r['script_hint'] && $r['findings'] === [], 'Gewoon CGI-script te breed gemeld.');
};
$cases['Normale .htaccess blijft zonder melding, controle telt mee'] = static function (string $root): void {
    fixture($root, 'photos/.htaccess', "Require all denied\nOptions -Indexes\n");
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/.htaccess'));
    check($r['htaccess_status'] === 'complete' && $r['findings'] === [], 'Normale .htaccess gemeld of overgeslagen.');
};
$cases['Begrensde .htaccess-indicator blijft in gecombineerde scan behouden'] = static function (string $root): void {
    fixture($root, 'photos/.htaccess', "SetHandler application/x-httpd-php\n");
    $r = (new TNGRiskScanner($root))->analyseRecord(record('photos/.htaccess'));
    check($r['htaccess_status'] === 'complete' && category($r, 'tng-htaccess-storage-handler'), 'Configuratie-indicator verloren.');
};
$cases['Onvolledige .htaccess is niet als schoon aangemerkt'] = static function (string $root): void {
    fixture($root, '.htaccess', str_repeat('x', TNGSpecificRiskDetector::MAX_HTACCESS_BYTES + 1));
    $r = (new TNGRiskScanner($root))->analyseRecord(record('.htaccess'));
    check($r['htaccess_status'] === 'incomplete' && category($r, 'tng-htaccess-inspection-incomplete'), 'Configuratie-onvolledigheid verloren.');
};
$cases['Groot PHP-bestand zonder worker bewaart metadata en onvolledigheid'] = static function (string $root) use ($hkl): void {
    fixture($root, 'photos/large.php', '<?php /* ' . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES + 32) . ' */');
    $scanner = new TNGRiskScanner($root, $hkl, new PhpFileAnalyzer(allowWorker: false));
    $r = $scanner->analyseRecord(record('photos/large.php'));
    check($r['php_status'] === 'incomplete' && $r['php_score'] === null, 'Onvolledige bron kreeg score.');
    check(count($r['findings']) === 1 && category($r, 'tng-executable-upload') && category($r, 'analysis-incomplete'), 'Evidence verloren.');
    check($r['findings'][0]['score'] === 100 && $r['findings'][0]['analysis_status'] === 'incomplete', 'Metadata of onvolledigheid verloren.');
};
$cases['Harde PHP-groottegrens blijft zichtbaar'] = static function (string $root): void {
    $path = fixture($root, 'large.php', '<?php /* test fixture */');
    $handle = fopen($path, 'c+b');
    if (!is_resource($handle)) {
        throw new RuntimeException('Testbestand niet geopend.');
    }
    try {
        check(ftruncate($handle, PhpAnalysisLimits::MAX_SOURCE_BYTES + 1), 'Testbestand niet vergroot.');
    } finally {
        fclose($handle);
    }
    $r = (new TNGRiskScanner($root))->analyseRecord(record('large.php'));
    check($r['php_status'] === 'incomplete' && category($r, 'analysis-incomplete'), 'Harde grens niet gerapporteerd.');
    check($r['findings'][0]['reason_code'] === 'size-limit' && !isset($r['findings'][0]['score']), 'Onjuiste grootte- of scorestatus.');
};
$cases['Ontbrekend en mislukt record wordt expliciet gemeld'] = static function (string $root): void {
    $scanner = new TNGRiskScanner($root);
    $r = $scanner->analyseRecord(record('missing.php'));
    check($r['file_status'] === 'unavailable' && $r['php_status'] === 'incomplete'
        && category($r, 'tng-file-inspection-incomplete'), 'Ontbrekend bestand verborgen.');
    $r = $scanner->analyseRecord(['status' => 'failed', 'relative_path' => 'missing.dat']);
    check($r['file_status'] === 'unavailable' && category($r, 'tng-file-inspection-incomplete'), 'Mislukt record verborgen.');
};
$cases['Aangeleverde absolute bestandsnaam wordt niet vertrouwd'] = static function (string $root) use ($benign, $strong): void {
    fixture($root, 'classes/local.php', $benign);
    $outside = fixture(dirname($root), basename($root) . '-outside.php', $strong);
    $r = (new TNGRiskScanner($root))->analyseRecord(record('classes/local.php') + ['absolute_path' => $outside]);
    check($r['php_status'] === 'complete' && $r['php_score'] === 0, 'Bestand buiten root gelezen.');
};
$cases['Absolute paden en padtraversal worden afgewezen vóór bronlezing'] = static function (string $root): void {
    $scanner = new TNGRiskScanner($root);
    foreach (['', '../outside.php', '/file.php', 'C:/file.php', 'a/../file.php', 'a//file.php', 'a/file.php:stream'] as $relative) {
        rejects(static fn () => $scanner->analyseRecord(record($relative)));
    }
};
$cases['Symbolisch bestand wordt niet geanalyseerd'] = static function (string $root) use ($strong): void {
    $outside = fixture(dirname($root), basename($root) . '-linktarget.php', $strong);
    if (!function_exists('symlink') || !@symlink($outside, $root . '/alias.php')) {
        throw new TNGIntegrationTestSkipped('Symbolische bestanden niet beschikbaar.');
    }
    $r = (new TNGRiskScanner($root))->analyseRecord(record('alias.php'));
    check($r['file_status'] === 'unavailable' && $r['php_score'] === null, 'Symbolisch bestand gelezen.');
};
$cases['Broncode wordt niet uitgevoerd en bronwaarden komen niet in rapport'] = static function (string $root): void {
    $source = '<?php $secret = "TEST-PRIVATE-VALUE-8391"; throw new RuntimeException("Never execute fixture");';
    fixture($root, 'classes/example.php', $source);
    $r = (new TNGRiskScanner($root))->analyseRecord(record('classes/example.php'));
    check($r['php_status'] === 'complete', 'Fixture niet statisch geanalyseerd.');
    check(!str_contains(json_encode($r, JSON_THROW_ON_ERROR), 'TEST-PRIVATE-VALUE-8391'), 'Bronwaarde in rapport.');
    check(file_get_contents($root . '/classes/example.php') === $source, 'Bronbestand gewijzigd.');
};
$cases['Gecombineerde preview telt bestanden en dekkingsstatussen afzonderlijk'] = static function (string $root) use ($benign, $strong): void {
    fixture($root, 'classes/good.php', $benign);
    fixture($root, 'photos/suspicious.php', $strong);
    fixture($root, 'photos/ordinary.jpg', 'inert fixture');
    fixture($root, 'photos/marker.jpg', '<?php $example = 1;');
    fixture($root, 'photos/.htaccess', "Require all denied\n");
    $summary = scanTree($root, new TNGRiskScanner($root));
    check($summary['processed_records'] === 5 && $summary['available_files'] === 5, 'Bestandstelling onjuist.');
    check($summary['php_candidates'] === 3 && $summary['php_complete'] === 3
        && $summary['php_candidate_by_marker'] === 1, 'PHP-dekking onjuist.');
    check($summary['probe_full'] === 3 && $summary['probe_not_needed'] === 2
        && $summary['htaccess_complete'] === 1, 'Probe-dekking onjuist.');
    check($summary['files_with_findings'] === 2 && array_sum($summary['by_severity']) === 2, 'Dubbele risicotelling.');
};

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-integration-' . bin2hex(random_bytes(8));
mkdir($base);
$passed = 0;
$failed = 0;
$skipped = 0;
try {
    foreach ($cases as $name => $case) {
        $root = $base . '/case-' . ($passed + $failed + $skipped);
        mkdir($root);
        try {
            $case($root);
            echo "[OK] {$name}\n";
            $passed++;
        } catch (TNGIntegrationTestSkipped $ex) {
            echo "[SKIP] {$name}: {$ex->getMessage()}\n";
            $skipped++;
        } catch (Throwable $ex) {
            echo "[FAIL] {$name}: {$ex->getMessage()}\n";
            $failed++;
        }
    }
} finally {
    removeFixture($base);
}
printf("\n%d/%d tests geslaagd; %d overgeslagen; %d mislukt.\n", $passed, count($cases), $skipped, $failed);
if ($failed > 0) {
    exit(1);
}

// Optional local integrated preview; no webserver or database required.
if (isset($argv[1])) {
    try {
        $options = array_slice($argv, 2);
        foreach ($options as $option) {
            if (!in_array($option, ['--hkl', '--hkl-iocs'], true)) {
                throw new InvalidArgumentException('Onbekende optie; gebruik --hkl en/of --hkl-iocs.');
            }
        }
        $useHkl = in_array('--hkl', $options, true);
        $useIocs = in_array('--hkl-iocs', $options, true);
        $meta = $useHkl
            ? TNGSpecificRiskDetector::forHKL($useIocs)
            : new TNGSpecificRiskDetector(includeHklIncidentIndicators: $useIocs);
        $platform = (new TNGDetector())->detect($argv[1]);
        if (!$platform['recognized']) {
            throw new RuntimeException('De lokale map is niet als TNG herkend.');
        }
        printf("\nTNG %s - geïntegreerde statische praktijkscan.\n", $platform['version'] ?? 'onbekend');
        printf("Mapprofiel: %s | Historische HKL-indicatoren: %s\n", $useHkl ? 'HKL' : 'standaard', $useIocs ? 'aan' : 'uit');
        $scanner = new TNGRiskScanner($platform['root_path'], $meta);
        $summary = scanTree($platform['root_path'], $scanner, true);
        $samples = $summary['samples'];
        unset($summary['samples']);
        echo json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), PHP_EOL;
        echo "\nVoorbeelden (maximaal 15 per ernst; geen ruwe broninhoud):\n";
        foreach ($samples as $group) {
            foreach ($group as $finding) {
                echo json_encode($finding, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), PHP_EOL;
            }
        }
        echo "\nStatische PHP-analyse en begrensde markerscan. Geen volledige analyse van archieven, shellcode, database of serversituatie.\n";
        if ($summary['probe_sampled'] > 0) {
            echo "Grotere niet-PHP-bestanden zijn steekproefmatig aan begin en einde gecontroleerd.\n";
        }
        if ($summary['skipped_links_or_aliases'] + $summary['skipped_directories']
            + $summary['skipped_entries'] + $summary['unavailable_files'] + $summary['php_incomplete']
            + $summary['probe_incomplete'] + $summary['htaccess_incomplete'] > 0) {
            echo "Dekking beperkt: zie de overgeslagen en onvolledige aantallen.\n";
            exit(2);
        }
    } catch (Throwable $ex) {
        fwrite(STDERR, $ex->getMessage() . PHP_EOL);
        exit(2);
    }
}
