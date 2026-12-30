<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\Detection\PhpBinaryMarker;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Modules\TNG\TNGContentProbe;
use HKL\Forensics\Modules\TNG\TNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGSpecificRiskDetector;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/fixtures/BinaryContainerFixtures.php';

final class CalibrationSkip extends RuntimeException {}

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function fixture(string $root, string $relative, string $source): string
{
    $path = $root . '/' . $relative;
    if (!is_dir(dirname($path))) {
        mkdir(dirname($path), 0777, true);
    }
    if (file_put_contents($path, $source) === false) {
        throw new RuntimeException('Fixture kon niet worden geschreven.');
    }
    return $path;
}

function inspect(string $root, string $relative, string $source, ?PhpFileAnalyzer $fileAnalyzer = null): array
{
    fixture($root, $relative, $source);
    return (new TNGRiskScanner($root, null, $fileAnalyzer))->analyseRecord([
        'status' => 'processed', 'relative_path' => $relative,
    ]);
}

function finding(array $result): array
{
    check(count($result['findings']) === 1, 'Verwacht precies één geconsolideerde bevinding.');
    return $result['findings'][0];
}

function removeFixture(string $path): void
{
    if (is_dir($path) && !is_link($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($path);
    } else {
        unlink($path);
    }
}

// Synthetic binary headers and inert source strings only: never load or
// execute scanned source, nor open these fixtures in an image renderer.
$png = "\x89PNG\r\n\x1a\n\x00\x80\xff";
$jpeg = "\xff\xd8\xff\xe0\x00\x80";
$weak = "<?=\x00\x01\x80`\x00\xff?>\x00";
$short = "<?\$\x00\xff\x90";
$harmless = '<?php $example = 1;';
$strong = '<?php eval($_POST["fixture"]); ?>';
$upload = '<?php $extension = ".php"; move_uploaded_file($temporary, $destination);';
$direct = '<?php move_uploaded_file($temporary, "fixture.php");';
$assigned = '<?php $destination = $folder . ".php"; move_uploaded_file($temporary, $destination);';
$analyzer = new PhpPatternAnalyzer();
$policy = (new TNGSpecificRiskDetector())->phpAnalysisContext('admin.php');
$cases = [];

$cases['Legacy uploadscore blijft behouden'] = static function (string $root) use ($analyzer, $upload): void {
    check($analyzer->analyse('admin.php', $upload)['score'] === 80, 'Legacy uploadscore gewijzigd.');
};
$cases['TNG: losse uploadcombinatie blijft middelmatig gemeld'] = static function (string $root) use ($upload): void {
    $r = inspect($root, 'admin.php', $upload);
    check($r['php_score'] === 60 && finding($r)['severity'] === 'medium', 'Losse combinatie ten onrechte hoog of onderdrukt.');
};
$cases['PHP-bestemming in dezelfde aanroep blijft hoog'] = static function (string $root) use ($direct): void {
    check(inspect($root, 'admin.php', $direct)['php_score'] >= 80, 'Direct uitvoerbaar doelpad verlaagd.');
};
$cases['PHP-bestemming via eenvoudige variabele blijft hoog'] = static function (string $root) use ($assigned): void {
    check(inspect($root, 'admin.php', $assigned)['php_score'] >= 80, 'Vooraf toegewezen uitvoerbaar doelpad verlaagd.');
};
$cases['Gebruikersinvoer als bestemming blijft hoog bij uitvoerbare extensietekst'] = static function (string $root): void {
    $src = '<?php $extension = ".php"; move_uploaded_file($temporary, $_POST["example"]);';
    check(inspect($root, 'admin.php', $src)['php_score'] >= 80, 'Directe gebruikersinvoer verlaagd.');
};
$cases['Directe toewijzing van gebruikersinvoer aan doel blijft hoog'] = static function (string $root): void {
    $src = '<?php $extension = ".php"; $destination = $_POST["example"]; move_uploaded_file($temporary, $destination);';
    check(inspect($root, 'admin.php', $src)['php_score'] >= 80, 'Eenvoudige gegevensstroom verloren.');
};
$cases['Geneste argumenten worden niet bij de verkeerde komma gesplitst'] = static function (string $root): void {
    $src = '<?php move_uploaded_file(pick($a, $b), $folder . ".php");';
    check(inspect($root, 'admin.php', $src)['php_score'] >= 80, 'Geneste eerste argument verkeerd behandeld.');
};
$cases['Benoemde bestemming in omgekeerde volgorde blijft hoog'] = static function (string $root): void {
    $src = '<?php move_uploaded_file(to: "fixture.php", from: $temporary);';
    check(inspect($root, 'admin.php', $src)['php_score'] >= 80, 'Benoemde bestemming verloren.');
};
$cases['Uploadcombinatie in opslag behoudt oude hoge score'] = static function (string $root) use ($upload): void {
    $r = inspect($root, 'photos/example.php', $upload);
    check($r['php_score'] >= 105 && finding($r)['severity'] !== 'low', 'Risicolocatie verlaagd.');
};
$cases['Onafhankelijke sterke indicator in bron blijft hoog of kritiek'] = static function (string $root) use ($upload): void {
    $r = inspect($root, 'admin.php', $upload . ' eval($_POST["fixture"]);');
    check($r['php_score'] >= 170, 'Sterke afzonderlijke indicator verloren.');
};
$cases['Afbeeldingsheader op zichzelf is geen risicobewijs'] = static function (string $root) use ($png): void {
    $r = inspect($root, 'photos/ordinary.dat', $png . "\x00\xff\x01");
    check($r['image_signature'] === 'png' && $r['findings'] === [] && $r['php_status'] === 'not-candidate', 'Onschuldige header onterecht gemeld.');
};
$cases['Zwakke echo-marker in binaire data blijft een laag controlepunt'] = static function (string $root) use ($png, $weak): void {
    $r = inspect($root, 'photos/random.png', BinaryContainerFixtures::png($weak));
    check($r['php_status'] === 'complete' && $r['binary_marker_quality'] === 'ambiguous'
        && $r['marker_context'] === 'ambiguous-image-bytes', 'Onbevestigde marker niet apart gerapporteerd.');
    check(finding($r)['severity'] === 'low', 'Onbevestigde binaire bytes ten onrechte hoog.');
};
$cases['Zwakke korte tag in JPEG behoudt controlepunt'] = static function (string $root) use ($jpeg, $short): void {
    $r = inspect($root, 'media/random.jpg', BinaryContainerFixtures::jpeg("<?\$\x00\x90"));
    check($r['binary_marker_quality'] === 'ambiguous' && finding($r)['severity'] === 'low', 'Korte byte-marker verkeerd gekalibreerd.');
};
$cases['Extensie alleen activeert geen binaire scoreverlaging'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/not-an-image.jpg', 'text-prefix' . $weak);
    check($r['image_signature'] === null && finding($r)['severity'] === 'high', 'Bestandsnaam als betrouwbare beeldsignatuur gebruikt.');
};
$cases['PHP-naam deelt nooit binaire markerverlaging'] = static function (string $root) use ($png, $weak): void {
    $r = inspect($root, 'photos/arbitrary.php', $png . $weak);
    check($r['php_candidate_reason'] === 'extension' && $r['binary_marker_quality'] === null
        && in_array('tng-executable-upload', finding($r)['categories'], true), 'Uitvoerbare extensie verlaagd.');
};
$cases['Echte volledige PHP-tag achter beeldheader blijft hoog'] = static function (string $root) use ($png, $harmless): void {
    $r = inspect($root, 'photos/hybrid.png', $png . $harmless);
    check($r['binary_marker_quality'] === 'credible' && finding($r)['severity'] === 'high', 'Volledige PHP-openingstag verlaagd.');
};
$cases['Werkelijke sterke code achter een beeldheader blijft kritiek'] = static function (string $root) use ($jpeg, $strong): void {
    $r = inspect($root, 'media/hybrid.jpg', $jpeg . $strong);
    check($r['binary_marker_quality'] === 'credible' && $r['php_score'] >= 135
        && finding($r)['severity'] === 'critical', 'Sterke broncode verlaagd.');
};
$cases['Volledige PHP-tag in templateafbeelding blijft eveneens hoog'] = static function (string $root) use ($png, $harmless): void {
    $r = inspect($root, 'templates/template1/img/hybrid.png', $png . $harmless);
    check($r['binary_marker_quality'] === 'credible' && finding($r)['severity'] === 'high', 'Beeldhybride buiten uploadmap verlaagd.');
};
$cases['Geloofwaardige korte tekstuele PHP-tag in afbeelding blijft hoog'] = static function (string $root) use ($png): void {
    $r = inspect($root, 'photos/hybrid.png', $png . '<? echo "fixture"; ?>');
    check($r['binary_marker_quality'] === 'credible' && finding($r)['severity'] === 'high', 'Geloofwaardige korte tag verlaagd.');
};
$cases['Geloofwaardige echo-tag blijft hoog'] = static function (string $root) use ($png): void {
    $r = inspect($root, 'photos/hybrid.png', $png . '<?= $example ?>');
    check($r['binary_marker_quality'] === 'credible' && finding($r)['severity'] === 'high', 'Geloofwaardige echo-tag verlaagd.');
};
$cases['Volledige tag buiten de probe kan een zwakke marker opwaarderen'] = static function (string $root) use ($png, $short, $strong): void {
    $src = $png . $short . str_repeat("\x00", 40000) . $strong . str_repeat("\x00", 40000);
    $r = inspect($root, 'photos/large.png', $src);
    check($r['probe_status'] === 'sampled' && $r['probe_marker_quality'] === 'ambiguous'
        && $r['binary_marker_quality'] === 'credible' && $r['php_score'] >= 135, 'Sterke code in midden niet behouden.');
};
$cases['Algemene IOC blijft sterk, ook bij dubbelzinnige beeldmarker'] = static function (string $root) use ($png, $short): void {
    $r = inspect($root, 'media/random.png', $png . $short . "\x00 FilesMan \x00");
    check(finding($r)['severity'] === 'critical' && $r['php_score'] >= 140, 'Algemene IOC onderdrukt.');
};
$cases['Incompleet onderzocht beeldbestand wordt niet afgewaardeerd'] = static function (string $root) use ($png, $short): void {
    $r = inspect($root, 'photos/large.png', $png . $short . str_repeat("\x00", PhpAnalysisLimits::MAX_DIRECT_BYTES + 32), new PhpFileAnalyzer(allowWorker: false));
    check($r['php_status'] === 'incomplete' && $r['php_score'] === null
        && $r['marker_context'] === 'unexpected' && finding($r)['severity'] === 'high', 'Onvolledig beeldbestand lage prioriteit gekregen.');
};
foreach (['classes/example.inc', 'mods/example.cfg'] as $name) {
    $cases['Gebruikelijke fragmentcontext blijft als laag controlepunt: ' . $name] = static function (string $root) use ($name, $harmless): void {
        $r = inspect($root, $name, $harmless);
        check($r['php_status'] === 'complete' && $r['php_score'] === 0
            && $r['marker_context'] === 'expected-fragment' && finding($r)['severity'] === 'low', 'Fragmentcontext verkeerd gekalibreerd.');
    };
    $cases['Sterke inhoud in gebruikelijke fragmentcontext blijft hoog: ' . $name] = static function (string $root) use ($name, $strong): void {
        $r = inspect($root, $name, $strong);
        check($r['php_score'] >= 110 && $r['marker_context'] === 'unexpected'
            && in_array('php-patterns', finding($r)['categories'], true), 'Sterke code in verwacht fragment onderdrukt.');
    };
}
$cases['Dezelfde cfg in uploads krijgt geen fragmentverlaging'] = static function (string $root) use ($harmless): void {
    $r = inspect($root, 'photos/example.cfg', $harmless);
    check($r['marker_context'] === 'unexpected' && finding($r)['severity'] === 'high', 'Opslagcontext ten onrechte verlaagd.');
};
$cases['Geneste tijdelijke map in mods krijgt geen fragmentverlaging'] = static function (string $root) use ($harmless): void {
    $r = inspect($root, 'mods/tmp/example.cfg', $harmless);
    check($r['marker_context'] === 'unexpected' && finding($r)['severity'] === 'high', 'Runtimecontext ten onrechte verlaagd.');
};
$cases['Directe policy en workerbeleid worden volledig geserialiseerd'] = static function (string $root): void {
    $policy = new PhpAnalysisContext(true, 0, false, true, true);
    $out = PhpAnalysisContext::fromWorkerArgument($policy->toWorkerArgument());
    check($out->riskLocation && $out->calibrateUpload && $out->calibrateBinaryMarker && !$out->includeHistoricalHklIocs, 'Workerbeleid verloren.');
    $legacy = PhpAnalysisContext::fromWorkerArgument('{"risk_location":true,"path_reduction":0,"historical_hkl_iocs":true}');
    check(!$legacy->calibrateUpload && !$legacy->calibrateBinaryMarker, 'Historische workerpolicy onbedoeld gewijzigd.');
};
$cases['Onvolledige nieuwe workerpolicy wordt afgewezen'] = static function (string $root): void {
    try {
        PhpAnalysisContext::fromWorkerArgument('{"risk_location":false,"path_reduction":0,"historical_hkl_iocs":false,"calibrate_upload":true}');
    } catch (InvalidArgumentException $expected) {
        return;
    }
    throw new RuntimeException('Onvolledige policy geaccepteerd.');
};
$cases['Worker behoudt lagere cooccurrence-score en binaire context'] = static function (string $root) use ($png, $short, $upload): void {
    foreach (['proc_open', 'proc_get_status', 'proc_terminate', 'proc_close'] as $method) {
        if (!function_exists($method)) {
            throw new CalibrationSkip('Processen niet beschikbaar.');
        }
    }
    $r = inspect($root, 'admin.php', $upload . ' /* ' . str_repeat('x', PhpAnalysisLimits::MAX_DIRECT_BYTES + 32) . ' */');
    check($r['php_mode'] === 'worker' && $r['php_score'] === 60, 'Uploadbeleid niet in worker toegepast.');
    $r = inspect($root, 'photos/large.png', BinaryContainerFixtures::png($short . str_repeat("\x00", PhpAnalysisLimits::MAX_DIRECT_BYTES + 32)));
    check($r['php_mode'] === 'worker' && $r['binary_marker_quality'] === 'ambiguous'
        && finding($r)['severity'] === 'low', 'Binaire context niet in worker toegepast.');
};
$cases['XML-declaratie blijft geen PHP-marker'] = static function (string $root): void {
    check(PhpBinaryMarker::quality('<?xml version="1.0"?><root/>') === 'none', 'XML ten onrechte als PHP behandeld.');
};
$cases['Losse marker in een onbekend binair formaat wordt niet verlaagd'] = static function (string $root) use ($short): void {
    $r = inspect($root, 'photos/unknown.dat', "\x00\xfe\xff" . $short);
    check($r['image_signature'] === null && finding($r)['severity'] === 'high', 'Onbekend formaat zonder bewijs verlaagd.');
};
$cases['Bronbestand blijft onveranderd en bronwaarden worden niet gerapporteerd'] = static function (string $root) use ($png): void {
    $source = $png . '<?php $example = "PRIVATE-TEST-VALUE-491"; ?>';
    $r = inspect($root, 'photos/example.png', $source);
    check(file_get_contents($root . '/photos/example.png') === $source, 'Bronbestand gewijzigd.');
    check(!str_contains(json_encode($r, JSON_THROW_ON_ERROR), 'PRIVATE-TEST-VALUE-491'), 'Ruwe bronwaarde in rapport.');
};

$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-tng-calibration-' . bin2hex(random_bytes(8));
mkdir($base);
$passed = $skipped = $failed = 0;
try {
    foreach ($cases as $name => $case) {
        $directory = $base . '/case-' . ($passed + $skipped + $failed);
        mkdir($directory);
        try {
            $case($directory);
            ++$passed;
            echo "[OK] {$name}\n";
        } catch (CalibrationSkip $exception) {
            ++$skipped;
            echo "[SKIP] {$name}: {$exception->getMessage()}\n";
        } catch (Throwable $exception) {
            ++$failed;
            echo "[FAIL] {$name}: {$exception->getMessage()}\n";
        }
    }
} finally {
    removeFixture($base);
}
printf("\n%d/%d tests geslaagd; %d overgeslagen; %d mislukt.\n", $passed, count($cases), $skipped, $failed);
exit($failed === 0 ? 0 : 1);
