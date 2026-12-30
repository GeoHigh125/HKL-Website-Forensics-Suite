<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\Detection\PhpBinaryMarker;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Modules\TNG\TNGContentProbe;
use HKL\Forensics\Modules\TNG\TNGRiskScanner;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/fixtures/BinaryContainerFixtures.php';

final class BinarySkip extends RuntimeException {}

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

function inspect(string $root, string $name, string $source, ?PhpFileAnalyzer $analyzer = null): array
{
    $path = $root . '/' . $name;
    if (!is_dir(dirname($path))) {
        mkdir(dirname($path), 0700, true);
    }
    file_put_contents($path, $source);
    return (new TNGRiskScanner($root, null, $analyzer))->analyseRecord([
        'relative_path' => $name, 'status' => 'processed',
    ]);
}

function severity(array $result): string
{
    check(count($result['findings']) === 1, 'Verwacht één samengevoegde bevinding.');
    return $result['findings'][0]['severity'];
}

function removeFixture(string $path): void
{
    if (is_dir($path) && !is_link($path)) {
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($path);
    } elseif (is_file($path) || is_link($path)) {
        unlink($path);
    }
}

// Byte sequences only; these tests never evaluate any scanned string.
$weak = "\x00<?\$! (\x00\x90";
$echo = "\x00<?=\x00\x90";
$code = '<?php $example = 1; ?>';
$shortCode = '<? echo "fixture"; ?>';
$strong = '<?php eval($_POST["fixture"]); ?>';
$cases = [];

$cases['Oude brede probe ziet zwakke leestekens als geloofwaardig'] = static function (string $root) use ($weak): void {
    check(PhpBinaryMarker::quality($weak) === 'credible', 'Fixture test de oude fout niet.');
};

foreach (['png' => 'png-idat', 'jpeg' => 'jpeg-scan', 'pdf' => 'pdf-filtered-stream'] as $format => $region) {
    $cases[strtoupper($format) . ': korte onderbroken marker krijgt structurele context'] =
        static function (string $root) use ($format, $region, $weak): void {
            $source = BinaryContainerFixtures::$format($weak);
            $result = PhpBinaryMarker::structuredEvidence($source);
            check($result['format'] === $format && $result['structure'] === 'bounded-structure'
                && $result['quality'] === 'ambiguous' && $result['region'] === $region
                && $result['offset'] === strpos($source, '<?'), 'Markerlocatie/context niet herkend.');
        };
    $cases[strtoupper($format) . ': volledige scanner verlaagt uitsluitend zwakke marker'] =
        static function (string $root) use ($format, $region, $weak): void {
            $source = BinaryContainerFixtures::$format($weak);
            $r = inspect($root, 'media/example.' . $format, $source);
            check($r['php_status'] === 'complete' && $r['probe_marker_quality'] === 'credible'
                && $r['binary_marker_quality'] === 'ambiguous' && $r['binary_marker_region'] === $region
                && severity($r) === 'low', 'Zwakke marker niet gekalibreerd.');
            check($r['findings'][0]['binary_marker_offset'] === strpos($source, '<?'), 'Offset niet overgedragen.');
        };
    $cases[strtoupper($format) . ': volledige PHP-tag in dezelfde gegevens blijft hoog'] =
        static function (string $root) use ($format, $code): void {
            $r = inspect($root, 'photos/example.' . $format, BinaryContainerFixtures::$format($code));
            check($r['binary_marker_quality'] === 'credible' && severity($r) === 'high', 'Volledige PHP-tag verlaagd.');
        };
    $cases[strtoupper($format) . ': plausibele korte PHP-tag blijft hoog'] =
        static function (string $root) use ($format, $shortCode): void {
            $r = inspect($root, 'photos/example.' . $format, BinaryContainerFixtures::$format($shortCode));
            check($r['binary_marker_quality'] === 'credible' && severity($r) === 'high', 'Plausibele korte tag verlaagd.');
        };
}
$cases['PNG-CRC-fout kan nooit nieuwe verlaging geven'] = static function (string $root) use ($weak): void {
    $source = BinaryContainerFixtures::png($weak);
    $at = strpos($source, 'IDAT') + 4 + strlen($weak);
    $source[$at] = chr(ord($source[$at]) ^ 1);
    $r = inspect($root, 'photos/broken.png', $source);
    check($r['binary_structure'] === 'unconfirmed' && severity($r) === 'high', 'CRC-fout verlaagd.');
};
$cases['PNG-header zonder chunks is niet voldoende'] = static function (string $root) use ($echo): void {
    $r = inspect($root, 'photos/header.png', "\x89PNG\r\n\x1a\n" . $echo);
    check($r['binary_structure'] === 'unconfirmed' && severity($r) === 'high', 'Koptekst als veilige context beschouwd.');
};
$cases['PNG-bestand zonder IEND wordt niet verlaagd'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/truncated.png', substr(BinaryContainerFixtures::png($weak), 0, -12));
    check($r['binary_structure'] === 'unconfirmed' && severity($r) === 'high', 'Onvolledig PNG verlaagd.');
};
$cases['PNG-marker in metadata blijft hoog'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/metadata.png', BinaryContainerFixtures::png("\x00\x90", 'Title' . $weak));
    check($r['binary_marker_region'] === 'other-data' && severity($r) === 'high', 'Metadata verlaagd.');
};
$cases['PNG-marker na IEND blijft hoog'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/trailing.png', BinaryContainerFixtures::png("\x00\x90", '', $weak));
    check($r['binary_structure'] === 'trailing-data' && $r['binary_marker_region'] === 'trailing-data'
        && severity($r) === 'high', 'Toegevoegde data verlaagd.');
};
$cases['JPEG-marker in commentaarsegment blijft hoog'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/metadata.jpg', BinaryContainerFixtures::jpeg("\x00\x90", $weak));
    check($r['binary_marker_region'] === 'other-data' && severity($r) === 'high', 'JPEG-commentaar verlaagd.');
};
$cases['JPEG-byte-stuffing en restart behouden juiste regio'] = static function (string $root) use ($weak): void {
    $source = BinaryContainerFixtures::jpeg("\xff\x00\xff\xd0" . $weak);
    check(PhpBinaryMarker::structuredEvidence($source)['quality'] === 'ambiguous', 'JPEG-scanstructuur verloren.');
};
$cases['JPEG zonder EOI wordt niet verlaagd'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/truncated.jpg', substr(BinaryContainerFixtures::jpeg($weak), 0, -2));
    check($r['binary_structure'] === 'unconfirmed' && severity($r) === 'high', 'Onvolledig JPEG verlaagd.');
};
$cases['JPEG-marker na EOI blijft hoog'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/trailing.jpg', BinaryContainerFixtures::jpeg("\x00\x90", '', $weak));
    check($r['binary_structure'] === 'trailing-data' && severity($r) === 'high', 'JPEG-trailer verlaagd.');
};
$cases['PDF zonder filter of met indirecte lengte blijft hoog'] = static function (string $root) use ($weak): void {
    foreach ([BinaryContainerFixtures::pdf($weak, false), BinaryContainerFixtures::pdf($weak, true, true)] as $i => $source) {
        $r = inspect($root, 'documents/complex' . $i . '.pdf', $source);
        check($r['binary_structure'] === 'unconfirmed' && severity($r) === 'high', 'Onbevestigde PDF-stream verlaagd.');
    }
};
$cases['PDF-marker buiten gefilterde stream blijft hoog'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'documents/outside.pdf', BinaryContainerFixtures::pdf("\x00\x90", true, false, $weak . "\n"));
    check($r['binary_marker_region'] === 'other-data' && severity($r) === 'high', 'PDF-tekstgebied verlaagd.');
};
$cases['PDF met toegevoegd materiaal na EOF wordt niet verlaagd'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'documents/trailing.pdf', BinaryContainerFixtures::pdf($weak, true, false, '', 'extra'));
    check($r['binary_structure'] === 'unconfirmed' && severity($r) === 'high', 'PDF-trailer verlaagd.');
};
$cases['Sterke indicator blijft kritiek ondanks binaire omhulling'] = static function (string $root) use ($strong): void {
    $r = inspect($root, 'media/payload.jpg', BinaryContainerFixtures::jpeg($strong));
    check($r['php_status'] === 'complete' && $r['php_score'] >= 135 && severity($r) === 'critical', 'Sterke code verlaagd.');
};
$cases['Bekende algemene webshellindicator in ambigue gegevens blijft kritiek'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'media/hint.png', BinaryContainerFixtures::png($weak . "\x00 FilesMan \x00"));
    check($r['binary_marker_quality'] === 'ambiguous' && severity($r) === 'critical', 'Algemene IOC verlaagd.');
};
$cases['Geloofwaardige marker elders wint van zwakke marker'] = static function (string $root) use ($weak, $code): void {
    $r = inspect($root, 'media/mixed.png', BinaryContainerFixtures::png($weak . "\x00" . $code));
    check($r['binary_marker_quality'] === 'credible' && in_array(severity($r), ['high', 'critical'], true), 'Sterke tweede marker verdwenen.');
};
$cases['Extensie en onbekend formaat geven geen verlaging'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/fake.jpg', "unrecognized\x00" . $weak);
    check($r['binary_format'] === null && severity($r) === 'high', 'Extensie als formatbewijs gebruikt.');
};
$cases['PHP-bestandsnaam krijgt geen binaire markerverlaging'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'photos/real.php', BinaryContainerFixtures::png($weak));
    check($r['php_candidate_reason'] === 'extension' && $r['binary_marker_quality'] === null
        && in_array('tng-executable-upload', $r['findings'][0]['categories'], true), 'PHP-bestandsnaam verlaagd.');
};
$cases['PNG zonder marker blijft zonder bevinding'] = static function (string $root): void {
    $r = inspect($root, 'photos/ordinary.png', BinaryContainerFixtures::png("\x00\x90"));
    check($r['findings'] === [] && $r['php_status'] === 'not-candidate', 'Onschuldige data gemeld.');
};
$cases['Steekproeven blijven gescheiden en dekking blijft zichtbaar'] = static function (string $root): void {
    $r = inspect($root, 'media/large.png', BinaryContainerFixtures::png(str_repeat("\x00", 70000)));
    check($r['probe_status'] === 'sampled' && $r['probe_bytes'] === 65536 && $r['php_status'] === 'not-candidate', 'Dekking onjuist.');
};
$cases['Onvolledige workeranalyse kan geen structurele verlaging krijgen'] = static function (string $root) use ($weak): void {
    $r = inspect($root, 'media/large.jpg', BinaryContainerFixtures::jpeg($weak . str_repeat("\x00", PhpAnalysisLimits::MAX_DIRECT_BYTES + 32)),
        new PhpFileAnalyzer(allowWorker: false));
    check($r['php_status'] === 'incomplete' && $r['binary_structure'] === null
        && $r['marker_context'] === 'unexpected' && severity($r) === 'high', 'Onvolledige analyse afgewaardeerd.');
};
$cases['Worker draagt structurele context en offset over'] = static function (string $root) use ($weak): void {
    if (!function_exists('proc_open') || !function_exists('proc_get_status')
        || !function_exists('proc_terminate') || !function_exists('proc_close')) {
        throw new BinarySkip('Afzonderlijke worker niet beschikbaar.');
    }
    $source = BinaryContainerFixtures::png($weak . str_repeat("\x00", PhpAnalysisLimits::MAX_DIRECT_BYTES + 32));
    $r = inspect($root, 'media/large.png', $source);
    check($r['php_mode'] === 'worker' && $r['binary_structure'] === 'bounded-structure'
        && $r['binary_marker_offset'] === strpos($source, '<?') && severity($r) === 'low', 'Workercontext verloren.');
};
$cases['Codevorm na binaire onderbreking verhindert verlaging'] = static function (string $root) use ($echo): void {
    $source = BinaryContainerFixtures::png($echo . 'echo "fixture";');
    $r = inspect($root, 'media/after-break.png', $source);
    check($r['binary_marker_quality'] === 'credible' && in_array(severity($r), ['high', 'critical'], true),
        'Codevorm na binaire onderbreking verlaagd.');
};
$cases['Markerbudget stopt conservatief'] = static function (string $root) use ($echo): void {
    $source = BinaryContainerFixtures::png(str_repeat($echo, 257));
    check(PhpBinaryMarker::structuredEvidence($source)['quality'] === 'credible', 'Markerbudget verlaagd.');
};
$cases['Geen inhoud of bestandswijziging door de analyse'] = static function (string $root): void {
    $source = BinaryContainerFixtures::png('<?php $example = "PRIVATE-FIXTURE-VALUE"; ?>');
    $r = inspect($root, 'media/source.png', $source);
    check(file_get_contents($root . '/media/source.png') === $source
        && !str_contains(json_encode($r, JSON_THROW_ON_ERROR), 'PRIVATE-FIXTURE-VALUE'), 'Bron gelezen als uitvoer of gewijzigd.');
};

$base = sys_get_temp_dir() . '/hkl-binary-regression-' . bin2hex(random_bytes(8));
mkdir($base, 0700);
$pass = $skip = $fail = 0;
try {
    foreach ($cases as $label => $case) {
        $root = $base . '/' . ($pass + $skip + $fail);
        mkdir($root, 0700);
        try {
            $case($root);
            ++$pass;
            echo "[OK] ", $label, PHP_EOL;
        } catch (BinarySkip $e) {
            ++$skip;
            echo "[SKIP] ", $label, ': ', $e->getMessage(), PHP_EOL;
        } catch (Throwable $e) {
            ++$fail;
            echo "[FOUT] ", $label, ': ', $e->getMessage(), PHP_EOL;
        }
    }
} finally {
    removeFixture($base);
}
echo PHP_EOL, $pass, '/', count($cases), ' tests geslaagd; ', $skip, ' overgeslagen; ', $fail, ' mislukt.', PHP_EOL;
exit($fail === 0 ? 0 : 1);
