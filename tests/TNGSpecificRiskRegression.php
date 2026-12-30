<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\FindingConsolidator;
use HKL\Forensics\Core\PathGuard;
use HKL\Forensics\Modules\TNG\TNGDetector;
use HKL\Forensics\Modules\TNG\TNGDirectoryClassifier;
use HKL\Forensics\Modules\TNG\TNGSpecificRiskDetector;

require dirname(__DIR__) . '/vendor/autoload.php';

final class TNGRiskTestSkipped extends RuntimeException {}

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

function configuration(string $text): array
{
    return ['status' => 'complete', 'text' => $text];
}

function hasCategory(array $findings, string $category): bool
{
    foreach ($findings as $finding) {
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
 * Standalone read-only metadata preview for a stable, local backup.
 * Stream records and retain bounded samples only, not an inventory in memory.
 * This is not the final integrated PHP/malware scanner.
 */
function scanLocalMetadata(string $rootPath, TNGSpecificRiskDetector $detector, bool $showProgress = false): array
{
    $root = PathGuard::requireReadableDirectory($rootPath);
    $counts = [
        'processed_files' => 0,
        'files_with_findings' => 0,
        'skipped_links_or_aliases' => 0,
        'skipped_directories' => 0,
        'skipped_entries' => 0,
        'unreadable_files' => 0,
        'htaccess_complete' => 0,
        'htaccess_incomplete' => 0,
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
                    $counts['skipped_entries']++;
                    continue;
                }
                $relative = $relativeDirectory === '' ? $name : $relativeDirectory . '/' . $name;
                $absolute = $entry->getPathname();
                clearstatcache(true, $absolute);
                if ($entry->isLink()) {
                    $counts['skipped_links_or_aliases']++;
                    continue;
                }
                $resolved = realpath($absolute);
                if ($resolved === false) {
                    $counts['skipped_entries']++;
                    continue;
                }
                if (!samePhysicalPath($absolute, $resolved)) {
                    $counts['skipped_links_or_aliases']++;
                    continue;
                }
                if ($entry->isDir()) {
                    if (!is_readable($absolute)) {
                        $counts['skipped_directories']++;
                        continue;
                    }
                    $pending[] = [$resolved, $relative];
                    continue;
                }
                if (!$entry->isFile()) {
                    $counts['skipped_entries']++;
                    continue;
                }
                if (!is_readable($absolute)) {
                    $counts['unreadable_files']++;
                }

                $inspection = null;
                if (strtolower(rtrim($name, ". ")) === '.htaccess') {
                    $inspection = $detector->inspectHtaccessFile($root, $relative);
                    $complete = ($inspection['status'] ?? '') === 'complete'
                        && !str_contains($inspection['text'] ?? '', "\0");
                    $counts[$complete ? 'htaccess_complete' : 'htaccess_incomplete']++;
                }
                try {
                    $findings = $detector->scanRecord(record($relative), $inspection);
                } catch (InvalidArgumentException $exception) {
                    $counts['skipped_entries']++;
                    continue;
                }
                $counts['processed_files']++;
                if ($findings !== []) {
                    $counts['files_with_findings']++;
                    $finding = $findings[0];
                    $severity = $finding['severity'];
                    $counts['by_severity'][$severity]++;
                    foreach ($finding['categories'] as $category) {
                        $counts['by_category'][$category] = ($counts['by_category'][$category] ?? 0) + 1;
                    }
                    if (count($counts['samples'][$severity]) < 15) {
                        $counts['samples'][$severity][] = [
                            'path' => $finding['path'],
                            'severity' => $severity,
                            'score' => $finding['score'] ?? null,
                            'categories' => $finding['categories'],
                        ];
                    }
                }
                if ($showProgress && $counts['processed_files'] % 10000 === 0) {
                    fwrite(STDERR, sprintf("Voortgang: %d bestanden, %d met indicatoren.\n",
                        $counts['processed_files'], $counts['files_with_findings']));
                }
            }
        } catch (UnexpectedValueException $exception) {
            $counts['skipped_directories']++;
        }
    }
    ksort($counts['by_category']);
    return $counts;
}

$default = new TNGSpecificRiskDetector();
$hkl = TNGSpecificRiskDetector::forHKL();
$incident = TNGSpecificRiskDetector::forHKL(true);
$cases = [];

// Generic contextual detections: filenames in these synthetic records are
// arbitrary; they need not resemble any historic attack or known webshell.
foreach (['photos', 'documents', 'media', 'headstones', 'uploads'] as $directory) {
    $cases['Willekeurige PHP-naam in opslag: ' . $directory] = static function (string $root) use ($default, $directory): void {
        $result = $default->scanRecord(record($directory . '/random-2026.php'));
        check(count($result) === 1 && $result[0]['severity'] === 'high', 'Uploadindicator ontbreekt.');
        check(hasCategory($result, 'tng-executable-upload'), 'Verkeerde categorie.');
        check($result[0]['score'] === 100 && $result[0]['score_basis'] === 'metadata', 'Score onjuist.');
    };
}
foreach (['php3', 'php4', 'php8', 'php84', 'phtml', 'pht', 'phtm', 'phar', 'cgi', 'sh'] as $extension) {
    $cases['Uitvoerbare extensie in media: ' . $extension] = static function (string $root) use ($default, $extension): void {
        check(hasCategory($default->scanRecord(record('media/ordinary-name.' . $extension)), 'tng-executable-upload'), 'Extensie gemist.');
    };
}
$cases['Hoofdlettervariatie en Windows-paden worden herkend'] = static function (string $root) use ($default): void {
    $path = 'PHOTOS\\Album\\NewFile.PHP';
    $result = $default->scanRecord(record($path));
    check($result[0]['path'] === $path && hasCategory($result, 'tng-executable-upload'), 'Pad verkeerd geclassificeerd.');
};
$cases['Geneste mediaopslag blijft risico-opslag'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('photos/tests/classes/ordinary.php')), 'tng-executable-upload'), 'Media-context verloren.');
};
$cases['Geneste mogelijke uploads en runtime worden gemeld'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('extensions/example/uploads/file.php')), 'tng-executable-nested-upload'), 'Geneste upload gemist.');
    check(hasCategory($default->scanRecord(record('classes/cache/file.php')), 'tng-executable-runtime'), 'Geneste cache gemist.');
    check($default->scanRecord(record('classes/upload/Handler.php')) === [], 'Enkelvoudige bronnaam te breed gemeld.');
};
$cases['Opslagprofiel is expliciet en onafhankelijk van incidentprofiel'] = static function (string $root) use ($default, $hkl): void {
    $path = 'bidprentjes/ordinary.php';
    check(hasCategory($hkl->scanRecord(record($path)), 'tng-executable-upload'), 'HKL-opslagcontext niet gebruikt.');
    check(hasCategory($default->scanRecord(record($path)), 'tng-executable-unknown'), 'Standaardprofiel kent HKL-map ten onrechte.');
    check(!hasCategory($hkl->scanRecord(record('stage.php')), 'tng-hkl-incident-name'), 'Incidentprofiel onbedoeld geactiveerd.');
};
$cases['Eigen opslagmap van andere installatie werkt ook'] = static function (string $root): void {
    $classifier = new TNGDirectoryClassifier([
        'collection' => ['category' => 'images', 'location' => 'upload', 'reason' => 'Testcollectie.'],
    ]);
    $custom = new TNGSpecificRiskDetector($classifier);
    check(hasCategory($custom->scanRecord(record('collection/sub/file.php')), 'tng-executable-upload'), 'Maatwerkopslag gemist.');
};
$cases['Gegevens- en back-upopslag krijgen gerichte controleprioriteit'] = static function (string $root) use ($hkl): void {
    foreach (['private', 'gendex', 'hkl_gedcom', 'hkl_gena_backup', 'backup'] as $directory) {
        $r = $hkl->scanRecord(record($directory . '/arbitrary.php'));
        check(hasCategory($r, 'tng-executable-data') && $r[0]['severity'] === 'medium', 'Gegevenscontext gemist.');
    }
};
$cases['Runtime en onbekende locatie krijgen middelhoge prioriteit'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('tmp/file.php')), 'tng-executable-runtime'), 'Runtime gemist.');
    check(hasCategory($default->scanRecord(record('newfolder/file.php')), 'tng-executable-unknown'), 'Onbekende locatie gemist.');
};
$cases['Presentatieresources zijn geen automatische uploadmap'] = static function (string $root) use ($default): void {
    $r = $default->scanRecord(record('img/generator.php'));
    check(hasCategory($r, 'tng-executable-resources') && $r[0]['severity'] === 'low', 'Resources te zwaar of te licht geclassificeerd.');
};
$cases['Legitiem ogende TNG PHP-layout geeft geen metadata-melding'] = static function (string $root) use ($default): void {
    foreach (['begin.php', 'getperson.php', 'config.php', 'admin/index.php', 'classes/Person.php',
        'templates/template1/index.php', 'mods/example.php', 'extensions/example.php', 'languages/Dutch/text.php',
        'histories/story.php', 'cgi-bin/worker.cgi'] as $path) {
        check($default->scanRecord(record($path)) === [], 'Onterechte metadata-melding bij ' . $path);
    }
};
$cases['Gewone media, GEDCOM, backups en dotfiles geven geen naamwaarschuwing'] = static function (string $root) use ($hkl): void {
    foreach (['photos/family.jpg', 'documents/record.pdf', 'headstones/stone.webp', 'hkl_gena_backup/archive.tar.gz',
        'hkl_gedcom/tree.ged', 'gendex/gendex.txt', 'css/site.css', 'js/script.js', '.gitignore',
        '.env.example', 'media/.DS_Store', 'media/.nomedia', 'histories/story.html'] as $path) {
        check($hkl->scanRecord(record($path)) === [], 'Onterechte metadata-melding bij ' . $path);
    }
};
$cases['Metadata uit aangeleverd record krijgt geen vertrouwensvoorrang'] = static function (string $root) use ($default): void {
    $r = record('photos/actual.php') + ['directory' => ['category' => 'core'], 'file' => ['extension' => 'jpg']];
    check(hasCategory($default->scanRecord($r), 'tng-executable-upload'), 'Aangeleverde onjuiste metadata overschrijft pad.');
};
foreach (['photos/photo.jpg.php', 'documents/report.pdf.phtml', 'photos/photo.php.jpg', 'templates/example.php.pdf', 'unknown/name.php7.txt'] as $path) {
    $cases['Dubbele extensie: ' . $path] = static function (string $root) use ($default, $path): void {
        $r = $default->scanRecord(record($path));
        check(hasCategory($r, 'tng-double-executable-extension') && $r[0]['severity'] === 'high', 'Dubbele extensie gemist.');
        check($default->isPhpCandidate($path), 'PHP-kandidaat voor latere inhoudsanalyse gemist.');
    };
}
$cases['Tekstueel codevoorbeeld in een mod krijgt gematigde prioriteit'] = static function (string $root) use ($default): void {
    $r = $default->scanRecord(record('mods/example.php.txt'));
    check(hasCategory($r, 'tng-double-executable-extension') && $r[0]['severity'] === 'medium', 'Codevoorbeeld te zwaar gemeld.');
    $r = $default->scanRecord(record('photos/example.php.txt'));
    check(hasCategory($r, 'tng-double-executable-extension') && $r[0]['severity'] === 'high', 'Uploadcontext verloren.');
};
$cases['Niet-uitvoerbare dubbele extensies geven geen melding'] = static function (string $root) use ($default): void {
    foreach (['photos/image.edit.jpg', 'documents/archive.tar.gz', 'photos/name.phptext.jpg'] as $path) {
        check($default->scanRecord(record($path)) === [], 'Gewone dubbele extensie onterecht gemeld.');
        check(!$default->isPhpCandidate($path), 'PHP-kandidaat onjuist.');
    }
};
$cases['Verborgen scriptnaam wordt onderscheiden van gewone dotfiles'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('classes/.hidden.php')), 'tng-hidden-executable'), 'Verborgen script gemist.');
    check($default->scanRecord(record('photos/.htpasswd')) === [], 'Dotfile als script geïnterpreteerd.');
};
$cases['Algemene shellnaam geeft indicator ook in een broncodemap'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('templates/template1/wso.php')), 'tng-webshell-name'), 'Naamindicator verloren.');
    check($default->scanRecord(record('templates/readme-wso.php')) === [], 'Naamdeel te breed gematcht.');
};
$cases['Configuratiekopie en omgevingsbestand worden gemeld zonder inhoud'] = static function (string $root) use ($default): void {
    foreach (['config.php.bak', 'backup/config.php.old', 'config.php~'] as $path) {
        check(hasCategory($default->scanRecord(record($path)), 'tng-sensitive-config-copy'), 'Configuratiekopie gemist.');
    }
    check(hasCategory($default->scanRecord(record('.env')), 'tng-sensitive-environment-file'), 'Omgevingsbestand gemist.');
};
$cases['PHP-configuratie in opslag vraagt controle, normale rootconfig niet'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('photos/.user.ini')), 'tng-user-ini-in-storage'), 'Opslagconfig gemist.');
    check($default->scanRecord(record('.user.ini')) === [], 'Rootconfig automatisch gemeld.');
};
foreach (['stage.php', 'p6-hold.php', 'classes/eins6_sample.php', 'download/ALFA_DATA/index.html',
    'examples/alfacgiapi/readme.txt', 'download/p5run_sample/notes.txt', 'basedir.alfa', 'getdir.alfa', 'getheader.alfa', 'alfa.php'] as $path) {
    $cases['Optionele incidentindicator: ' . $path] = static function (string $root) use ($default, $hkl, $incident, $path): void {
        check(!hasCategory($default->scanRecord(record($path)), 'tng-hkl-incident-name'), 'HKL-incident actief in standaardprofiel.');
        check(!hasCategory($hkl->scanRecord(record($path)), 'tng-hkl-incident-name'), 'Layout activeert incidentindicator.');
        check(hasCategory($incident->scanRecord(record($path)), 'tng-hkl-incident-name'), 'Optionele incidentindicator gemist.');
    };
}
$cases['Incidentnaam als substring geeft geen specifieke melding'] = static function (string $root) use ($incident): void {
    foreach (['prestage.php', 'my_alfa_data/index.html', 'classes/non-eins6_sample.php', 'p5runaway/notes.txt'] as $path) {
        check(!hasCategory($incident->scanRecord(record($path)), 'tng-hkl-incident-name'), 'Incidentnaam te breed gematcht.');
    }
};
$cases['Normale toegangsbescherming in .htaccess geeft geen melding'] = static function (string $root) use ($default): void {
    $text = "Require all denied\nOptions -Indexes -ExecCGI\nphp_flag engine off\n# example configuration\n";
    check($default->scanRecord(record('photos/.htaccess'), configuration($text)) === [], 'Beschermend bestand gemeld.');
};
$cases['Gewone PHP-handler in root is niet automatisch verdacht'] = static function (string $root) use ($default): void {
    $text = "AddHandler application/x-httpd-php .php .php8\n# comment\n";
    check($default->scanRecord(record('.htaccess'), configuration($text)) === [], 'Normale koppeling gemeld.');
};
$cases['Niet-script-extensie gekoppeld aan scripthandler wordt gemeld'] = static function (string $root) use ($default): void {
    $text = "AddHandler application/x-httpd-php .jpg\n";
    $r = $default->scanRecord(record('photos/.htaccess'), configuration($text));
    check(hasCategory($r, 'tng-htaccess-script-mapping') && $r[0]['severity'] === 'high', 'Koppeling gemist.');
};
$cases['AddType-koppeling met vervolgregel wordt herkend'] = static function (string $root) use ($default): void {
    $text = "AddType application/x-httpd-php \\\n .png\n";
    check(hasCategory($default->scanRecord(record('.htaccess'), configuration($text)), 'tng-htaccess-script-mapping'), 'Vervolgregel gemist.');
};
$cases['Commentaar, gewone MIME-types en normale redirect worden niet gemeld'] = static function (string $root) use ($default): void {
    $text = "# AddHandler application/x-httpd-php .jpg\nAddType image/jpeg .jpg\nRewriteRule ^old$ new [R=301,L]\n";
    check($default->scanRecord(record('photos/.htaccess'), configuration($text)) === [], 'Onterechte configuratiemelding.');
};
$cases['Scripthandler in opslag vraagt controle, SetHandler None niet'] = static function (string $root) use ($default): void {
    $r = $default->scanRecord(record('media/.htaccess'), configuration("SetHandler application/x-httpd-php\n"));
    check(hasCategory($r, 'tng-htaccess-storage-handler'), 'Opslaghandler gemist.');
    check($default->scanRecord(record('media/.htaccess'), configuration("SetHandler None\n")) === [], 'Handleruitschakeling gemeld.');
};
$cases['Automatische inclusiedirectief wordt gemeld zonder waarde te tonen'] = static function (string $root) use ($default): void {
    $r = $default->scanRecord(record('.htaccess'), configuration("php_value auto_prepend_file private-test-value\n"));
    check(hasCategory($r, 'tng-htaccess-automatic-include'), 'Inclusie gemist.');
    check(!str_contains(json_encode($r, JSON_THROW_ON_ERROR), 'private-test-value'), 'Configuratiewaarde gelekt.');
    check($default->scanRecord(record('.htaccess'), configuration("php_value auto_prepend_file none\n")) === [], 'Uitschakeling gemeld.');
};
$cases['CGI-activering in opslag wordt gemeld; uitschakeling niet'] = static function (string $root) use ($default): void {
    check(hasCategory($default->scanRecord(record('photos/.htaccess'), configuration("Options +ExecCGI\n")), 'tng-htaccess-exec-cgi'), 'CGI-activering gemist.');
    check($default->scanRecord(record('photos/.htaccess'), configuration("Options -ExecCGI\n")) === [], 'CGI-uitschakeling gemeld.');
};
$cases['Ontbrekende configuratie-inspectie wordt zichtbaar zonder verzonnen score'] = static function (string $root) use ($default): void {
    $r = $default->scanRecord(record('photos/.htaccess'));
    check(hasCategory($r, 'tng-htaccess-inspection-incomplete') && !isset($r[0]['score']), 'Onvolledigheid niet correct gerapporteerd.');
};
$cases['Te grote en niet-tekstuele configuratie krijgen onvolledige status'] = static function (string $root) use ($default): void {
    foreach ([str_repeat('x', TNGSpecificRiskDetector::MAX_HTACCESS_BYTES + 1), "x\0y"] as $text) {
        $r = $default->scanRecord(record('.htaccess'), configuration($text));
        check(hasCategory($r, 'tng-htaccess-inspection-incomplete') && !isset($r[0]['score']), 'Onvolledigheid gemist.');
    }
};
$cases['Lokale .htaccess wordt begrensd en uitsluitend statisch gelezen'] = static function (string $root) use ($default): void {
    mkdir($root . '/photos');
    file_put_contents($root . '/photos/.htaccess', "Require all denied\n");
    $inspection = $default->inspectHtaccessFile($root, 'photos/.htaccess');
    check($inspection['status'] === 'complete', 'Leesfout.');
    check($default->scanRecord(record('photos/.htaccess'), $inspection) === [], 'Beschermend bestand gemeld.');
    file_put_contents($root . '/photos/.htaccess', str_repeat('x', TNGSpecificRiskDetector::MAX_HTACCESS_BYTES + 1));
    $inspection = $default->inspectHtaccessFile($root, 'photos/.htaccess');
    check($inspection['status'] === 'incomplete' && $inspection['reason_code'] === 'size-limit', 'Leesbudget overschreden.');
};
$cases['Buiten-rootpaden en andere bestandsnamen worden niet gelezen'] = static function (string $root) use ($default): void {
    foreach (['../.htaccess', 'C:/other/.htaccess', '/.htaccess', 'secret.php'] as $path) {
        $inspection = $default->inspectHtaccessFile($root, $path);
        check($inspection['status'] === 'incomplete' && !isset($inspection['text']), 'Ongeldige bron gelezen.');
    }
};
$cases['Symbolische .htaccess wordt niet gelezen'] = static function (string $root) use ($default): void {
    $outside = dirname($root) . '/' . basename($root) . '-outside.txt';
    file_put_contents($outside, "inert fixture\n");
    if (!function_exists('symlink') || !@symlink($outside, $root . '/.htaccess')) {
        throw new TNGRiskTestSkipped('Symbolische bestanden niet beschikbaar.');
    }
    $inspection = $default->inspectHtaccessFile($root, '.htaccess');
    check($inspection['status'] === 'incomplete' && !isset($inspection['text']), 'Alias gelezen.');
};
$cases['Onverwerkte records worden niet geanalyseerd en ongeldige paden afgewezen'] = static function (string $root) use ($default): void {
    check($default->scanRecord(['status' => 'failed', 'relative_path' => 'photos/test.php']) === [], 'Onverwerkt record gemeld.');
    foreach (['', '../file.php', 'photos/../file.php', '/photos/file.php', 'C:\\photos\\file.php', 'photos//file.php', 'photos/', 'photos/.'] as $path) {
        rejects(static fn () => $default->scanRecord(record($path)));
    }
};
$cases['Meerdere indicatoren worden geconsolideerd zonder score-optelling'] = static function (string $root) use ($incident): void {
    $r = $incident->scanRecord(record('photos/ALFA_DATA/.sample.php.jpg'));
    check(count($r) === 1 && $r[0]['finding_count'] >= 3, 'Indicatoren niet geconsolideerd.');
    check($r[0]['score'] === 100 && $r[0]['severity'] === 'high', 'Score kunstmatig opgeteld.');
    check(hasCategory($r, 'tng-hkl-incident-name') && hasCategory($r, 'tng-double-executable-extension'), 'Evidence verloren.');
};
$cases['Metadata-evidence kan later met inhoudsanalyse worden samengevoegd'] = static function (string $root) use ($default): void {
    $path = 'photos/random.php';
    $raw = $default->collectRecordFindings(record($path));
    $raw[] = [
        'path' => $path, 'severity' => 'critical', 'category' => 'php-patterns',
        'reason' => 'Synthetische inhoudsbevinding.', 'indicators' => ['fixture'],
        'score' => 130, 'confidence' => 92, 'score_basis' => 'php-patterns',
        'analysis_status' => 'complete',
    ];
    $merged = FindingConsolidator::consolidate($raw);
    check(count($merged) === 1 && $merged[0]['score'] === 130, 'Verkeerde combinatie met inhoudsanalyse.');
    check(hasCategory($merged, 'tng-executable-upload') && hasCategory($merged, 'php-patterns'), 'Evidence verloren.');
};
$cases['Praktijkpreview leest geen PHP-inhoud en telt unieke bestanden'] = static function (string $root) use ($default): void {
    mkdir($root . '/photos');
    file_put_contents($root . '/photos/random.php', '<?php throw new RuntimeException("Never execute fixtures");');
    file_put_contents($root . '/photos/photo.jpg', 'inert fixture');
    file_put_contents($root . '/photos/.htaccess', "Require all denied\n");
    $summary = scanLocalMetadata($root, $default);
    check($summary['processed_files'] === 3 && $summary['files_with_findings'] === 1, 'Verkeerde telling.');
    check($summary['htaccess_complete'] === 1 && $summary['htaccess_incomplete'] === 0, 'Configuratietelling onjuist.');
    check($summary['by_severity']['high'] === 1 && $summary['by_category']['tng-executable-upload'] === 1, 'Risicotelling onjuist.');
    check(file_get_contents($root . '/photos/random.php') === '<?php throw new RuntimeException("Never execute fixtures");', 'Fixture gewijzigd.');
};

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-risk-' . bin2hex(random_bytes(8));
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
        } catch (TNGRiskTestSkipped $ex) {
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

// Optional local metadata preview. The incident profile is separate from
// directory classification and must be explicitly requested.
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
        $detector = new TNGSpecificRiskDetector(
            $useHkl ? TNGDirectoryClassifier::forHKL() : new TNGDirectoryClassifier(),
            $useIocs
        );
        $platform = (new TNGDetector())->detect($argv[1]);
        if (!$platform['recognized']) {
            throw new RuntimeException('De lokale map is niet als TNG herkend.');
        }
        printf("\nTNG %s - metadata-praktijkscan\n", $platform['version'] ?? 'onbekend');
        printf("Mapprofiel: %s | HKL-incidentindicatoren: %s\n", $useHkl ? 'HKL' : 'standaard', $useIocs ? 'aan' : 'uit');
        $summary = scanLocalMetadata($platform['root_path'], $detector, true);
        $samples = $summary['samples'];
        unset($summary['samples']);
        echo json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), PHP_EOL;
        echo "\nVoorbeelden (maximaal 15 per ernst; geen bestandsinhoud):\n";
        foreach ($samples as $group) {
            foreach ($group as $finding) {
                echo json_encode($finding, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), PHP_EOL;
            }
        }
        echo "\nMetadata-indicatoren en beperkte .htaccess-controle; nog geen volledige PHP- of malwareanalyse.\n";
        if ($summary['skipped_links_or_aliases'] + $summary['skipped_directories']
            + $summary['skipped_entries'] + $summary['unreadable_files'] + $summary['htaccess_incomplete'] > 0) {
            echo "Dekking beperkt: zie de overgeslagen/onleesbare aantallen.\n";
            exit(2);
        }
    } catch (Throwable $ex) {
        fwrite(STDERR, $ex->getMessage() . PHP_EOL);
        exit(2);
    }
}
