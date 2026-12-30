<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\PhpBinaryMarker;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\PathGuard;
use HKL\Forensics\Modules\TNG\TNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGScanInventory;
use HKL\Forensics\Modules\TNG\TNGScanStorage;
use HKL\Forensics\Modules\TNG\BatchTNGRiskScanner;

require dirname(__DIR__) . '/vendor/autoload.php';
require __DIR__ . '/fixtures/BinaryContainerFixtures.php';

final class MarkerContextSkip extends RuntimeException {}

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
    check(file_put_contents($path, $source) === strlen($source), 'Fixture kon niet worden geschreven.');
    $result = (new TNGRiskScanner($root, null, $analyzer))->analyseRecord([
        'relative_path' => $name, 'status' => 'processed',
    ]);
    check(file_get_contents($path) === $source, 'Bronbestand gewijzigd.');
    return $result;
}

function oneSeverity(array $result): string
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

// These are original synthetic byte fixtures. They model a short opening
// byte pair followed by an unrelated single-letter partial call at +67 or
// a single-letter variable at +60. No TNG image or original image bytes.
$callCollision = "<?M\x16" . str_repeat("\x90", 63) . "V(\x16";
$variableCollision = "<?\xc4r\x16" . str_repeat("\x90", 55) . "\$I\x16";
$probeMarker = "<?`\x90\x16";
$gap = str_repeat("\x00", 110);
$collision = $callCollision . $gap . $variableCollision . $gap . $probeMarker . $gap;
$weak = "<?=\x00\x90";
// A complete PHP tag needs no harmful behavior to exercise marker priority.
// This full-tag test sample emits a fixed number; it is never executed.
$fullTag = '<?php echo 123; ?>';
$cases = [];

$cases['Synthetische markerposities komen overeen met geobserveerde contextafstand'] =
    static function (string $root) use ($callCollision, $variableCollision): void {
        check(strpos($callCollision, 'V(') === 67 && strpos($variableCollision, '$I') === 60,
            'Afstanden in regressiefixture wijken af.');
        check(PhpBinaryMarker::quality($callCollision) === 'none'
            && PhpBinaryMarker::quality($variableCollision) === 'none',
            'Losse openingsbytes zijn niet zelfstandig een probekandidaat.');
    };

foreach (['png' => 'png-idat', 'jpeg' => 'jpeg-scan', 'pdf' => 'pdf-filtered-stream'] as $format => $region) {
    $cases[strtoupper($format) . ': losse functie- en variabelfragmenten geven zwakke context'] =
        static function (string $root) use ($format, $region, $collision): void {
            $source = BinaryContainerFixtures::$format($collision);
            $result = PhpBinaryMarker::structuredEvidence($source);
            check($result['format'] === $format && $result['structure'] === 'bounded-structure'
                && $result['quality'] === 'ambiguous' && $result['region'] === $region
                && $result['offset'] === strpos($source, '<?'), 'Losse fragmenten verkeerd gekoppeld.');
        };
    $cases[strtoupper($format) . ': complete statische scan behoudt laag controlepunt'] =
        static function (string $root) use ($format, $region, $collision): void {
            $source = BinaryContainerFixtures::$format($collision);
            $r = inspect($root, 'media/example.' . $format, $source);
            check($r['php_status'] === 'complete' && $r['php_candidate_reason'] === 'marker'
                && $r['binary_marker_quality'] === 'ambiguous' && $r['binary_marker_region'] === $region
                && oneSeverity($r) === 'low', 'Ambigue binaire context niet behouden.');
            check($r['findings'][0]['binary_marker_offset'] === strpos($source, '<?'), 'Offset niet overgedragen.');
        };
}

$cases['Volledige generieke aanroep na onderbreking blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        $r = inspect($root, 'media/call.png', BinaryContainerFixtures::png($weak . 'fixture()' . "\x00"));
        check($r['binary_marker_quality'] === 'credible' && in_array(oneSeverity($r), ['high', 'critical'], true),
            'Samenhangende aanroep verlaagd.');
    };
$cases['Generieke aanroep met argumenten na onderbreking blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        $r = PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . 'fixture("argument")'));
        check($r['quality'] === 'credible', 'Samenhangende aanroep met argument verlaagd.');
    };
$cases['Volledige variabeletoewijzing na onderbreking blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        $r = inspect($root, 'media/assignment.png', BinaryContainerFixtures::png($weak . '$fixture = 1;'));
        check($r['binary_marker_quality'] === 'credible' && in_array(oneSeverity($r), ['high', 'critical'], true),
            'Samenhangende variabeletoewijzing verlaagd.');
    };
$cases['Variabeletoegang met index na onderbreking blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . '$fixture[0]'))['quality']
            === 'credible', 'Variabeletoegang verlaagd.');
    };
$cases['Variabele direct aansluitend op korte openingstag blijft geloofwaardig'] =
    static function (string $root): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png('<?$v' . "\x16"))['quality']
            === 'credible', 'Aansluitende PHP-variabele verlaagd.');
    };
$cases['Direct gekoppelde korte PHP-aanroep blijft geloofwaardig'] =
    static function (string $root): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png('<? V(' . "\x16"))['quality']
            === 'credible', 'Aansluitende aanroep verlaagd.');
    };
$cases['Verbonden niet-ASCII identifier behoudt voorzorg'] =
    static function (string $root): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png("<?\xc3\xa9fixture(" . "\x16"))['quality']
            === 'credible', 'Niet-ASCII identifier onterecht verlaagd.');
    };
$cases['Bekende functienaam als onvolledig tekstfragment blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . 'base64_decode(' . "\x16"))['quality']
            === 'credible', 'Bekende functienaam verlaagd.');
    };
$cases['Superglobale invoer na onderbreking blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . '$_POST' . "\x16"))['quality']
            === 'credible', 'Superglobal verlaagd.');
    };
$cases['Onvolledig backtick-tekstfragment blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . '`hkl_fixture_token'))['quality']
            === 'credible', 'Tekstuele backtick verlaagd.');
    };
$cases['PHP-woord met bijbehorende expressie na onderbreking blijft geloofwaardig'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . 'echo "fixture";'))['quality']
            === 'credible', 'PHP-constructie verlaagd.');
    };
$cases['Gescheiden generieke aanroepfragmenten worden niet samengevoegd'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . 'V(' . "\x16" . ')'))['quality']
            === 'ambiguous', 'Fragmenten over binaire scheiding samengevoegd.');
    };
$cases['Gescheiden variabelfragmenten worden niet samengevoegd'] =
    static function (string $root) use ($weak): void {
        check(PhpBinaryMarker::structuredEvidence(BinaryContainerFixtures::png($weak . '$I' . "\x16" . '=1;'))['quality']
            === 'ambiguous', 'Variabele en losse operator samengevoegd.');
    };
$cases['Onschuldige volledige PHP-openingstag elders voorkomt contextverlaging'] =
    static function (string $root) use ($collision, $fullTag): void {
        $r = inspect($root, 'media/mixed.png', BinaryContainerFixtures::png($collision . $fullTag));
        check($r['php_status'] === 'complete' && $r['binary_marker_quality'] === 'credible'
            && in_array(oneSeverity($r), ['high', 'critical'], true)
            && in_array('tng-php-marker-nonphp-name', $r['findings'][0]['categories'], true),
            'Volledige tag of markerprioriteit verlaagd.');
    };
$cases['Algemene IOC blijft onafhankelijk van binaire kalibratie'] =
    static function (string $root) use ($collision): void {
        $r = inspect($root, 'media/ioc.png', BinaryContainerFixtures::png($collision . " FilesMan "));
        check(oneSeverity($r) === 'critical', 'Algemene IOC verlaagd.');
    };
$cases['Marker in metadata blijft hoog'] =
    static function (string $root) use ($collision, $probeMarker): void {
        $r = inspect($root, 'media/metadata.png', BinaryContainerFixtures::png($collision, 'Title' . $probeMarker));
        check($r['binary_marker_quality'] === 'credible' && $r['binary_marker_region'] === 'other-data'
            && oneSeverity($r) === 'high', 'Metadata verlaagd.');
    };
$cases['Toegevoegde bytes achter formeel bestandseinde blijven hoog'] =
    static function (string $root) use ($collision, $probeMarker): void {
        $r = inspect($root, 'media/trailing.png', BinaryContainerFixtures::png($collision, '', $probeMarker));
        check($r['binary_structure'] === 'trailing-data' && oneSeverity($r) === 'high', 'Trailer verlaagd.');
    };
$cases['Onvolledige structuur behoudt hoge melding'] =
    static function (string $root) use ($collision): void {
        $r = inspect($root, 'media/truncated.png', substr(BinaryContainerFixtures::png($collision), 0, -12));
        check($r['binary_structure'] === 'unconfirmed' && oneSeverity($r) === 'high', 'Afgekapt bestand verlaagd.');
    };
$cases['Onbekend formaat krijgt geen structurele verlaging'] =
    static function (string $root) use ($collision): void {
        $r = inspect($root, 'media/fake.jpg', $collision);
        check($r['binary_format'] === null && oneSeverity($r) === 'high', 'Extensie gebruikt als contextbewijs.');
    };
$cases['Uitvoerbare bestandsnaam krijgt geen binaire markerverlaging'] =
    static function (string $root) use ($collision): void {
        $r = inspect($root, 'media/source.php', BinaryContainerFixtures::png($collision));
        check($r['php_candidate_reason'] === 'extension' && $r['binary_marker_quality'] === null
            && in_array('tng-executable-upload', $r['findings'][0]['categories'], true), 'PHP-bestand verlaagd.');
    };
$cases['Onvolledige workeranalyse behoudt hoge melding'] =
    static function (string $root) use ($collision): void {
        $r = inspect($root, 'media/large.png', BinaryContainerFixtures::png($collision . str_repeat("\x00",
            PhpAnalysisLimits::MAX_DIRECT_BYTES + 32)), new PhpFileAnalyzer(allowWorker: false));
        check($r['php_status'] === 'incomplete' && $r['binary_structure'] === null && oneSeverity($r) === 'high',
            'Onvolledige analyse afgewaardeerd.');
    };
$cases['Onafgemaakte 4a-scan kan niet met 4b worden hervat'] =
    static function (string $root): void {
        $source = $root . '/source'; $store = $root . '/storage';
        mkdir($source); mkdir($store);
        foreach (['begin.php', 'genlib.php', 'getperson.php', 'pedigree.php', 'config.php'] as $name) {
            file_put_contents($source . '/' . $name, '<?php $example = 1;');
        }
        file_put_contents($source . '/version.php', '<?php $tng_version = "15.0.4";');
        $id = 'HKL-TNG-binary-context-fixture';
        (new TNGScanInventory())->initialize($id, $source, $store);
        $scanner = new BatchTNGRiskScanner();
        $p = $scanner->initialize($id, $store);
        check($p['detection_revision'] === 'binary-context-4b', 'Nieuwe detectieversie ontbreekt.');
        $p['detection_revision'] = 'binary-precision-4a';
        $directory = TNGScanStorage::scanDirectory($id, $store);
        TNGScanStorage::writeJson($directory, BatchTNGRiskScanner::PROGRESS, $p);
        $progressPath = $directory . DIRECTORY_SEPARATOR . BatchTNGRiskScanner::PROGRESS;
        $findingPath = $directory . DIRECTORY_SEPARATOR . BatchTNGRiskScanner::FINDINGS;
        $before = file_get_contents($progressPath); $rows = file_get_contents($findingPath);
        try {
            $scanner->processBatch($id, $store);
            throw new LogicException('Oude onafgeronde scan ten onrechte hervat.');
        } catch (RuntimeException $exception) {
            check(str_contains($exception->getMessage(), 'Detectieversie'), 'Verkeerde afwijsreden.');
        }
        check(file_get_contents($progressPath) === $before && file_get_contents($findingPath) === $rows,
            'Oude gegevens tijdens afwijzen gewijzigd.');
    };

// Optional real-file read-only validation. Pin the three fixture identities,
// not scanner exceptions. These hashes are ONLY test expectations, never part
// of the detector or distribution candidate. Skip a changed/missing fixture.
if (isset($argv[1])) {
    $practiceRoot = PathGuard::requireReadableDirectory($argv[1]);
    $reference = [
        'img/public/apple-icon.png' => [16934, 'f8fa989f95e90cf2efa01e9fd277125b63e66fa4ba16c8508d10eb9d0a3c928d'],
        'img/public/apple-icon-precomposed.png' => [16934, 'f8fa989f95e90cf2efa01e9fd277125b63e66fa4ba16c8508d10eb9d0a3c928d'],
        'img/public/android-icon-192x192.png' => [15875, 'aae408a96e31ee4e7156d7161c7fca0fe9ec175865fdff11e391a7752e38b788'],
    ];
    foreach ($reference as $path => [$expectedBytes, $expectedHash]) {
        $cases['Praktijk: ' . $path] = static function (string $unused) use ($practiceRoot, $path, $expectedBytes, $expectedHash): void {
            $absolute = $practiceRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $path);
            $resolved = realpath($absolute);
            $samePath = $resolved !== false && (DIRECTORY_SEPARATOR === '\\'
                ? strcasecmp(str_replace('\\','/',$resolved), str_replace('\\','/',$absolute)) === 0
                : $resolved === $absolute);
            if (!$samePath || is_link($absolute) || !is_file($absolute) || filesize($absolute) !== $expectedBytes
                || hash_file('sha256', $absolute) !== $expectedHash) {
                throw new MarkerContextSkip('Niet dezelfde lokale referentieafbeelding.');
            }
            $r = (new TNGRiskScanner($practiceRoot))->analyseRecord([
                'relative_path' => $path, 'status' => 'processed',
            ]);
            $level = oneSeverity($r);
            check($r['php_status'] === 'complete' && $r['binary_structure'] === 'bounded-structure'
                && $r['binary_marker_quality'] === 'ambiguous' && $r['binary_marker_region'] === 'png-idat'
                && $level === 'low', 'Referentieafbeelding niet laag ingedeeld; controleer rapport.');
            check(hash_file('sha256', $absolute) === $expectedHash, 'Bronbestand gewijzigd.');
        };
    }
}

$base = realpath(sys_get_temp_dir()) . DIRECTORY_SEPARATOR . 'hkl-marker-context-' . bin2hex(random_bytes(8));
mkdir($base, 0700);
$pass = $skip = $fail = 0;
try {
    foreach ($cases as $label => $case) {
        $root = $base . DIRECTORY_SEPARATOR . ($pass + $skip + $fail);
        mkdir($root, 0700);
        try {
            $case($root);
            ++$pass;
            echo "[OK] ", $label, PHP_EOL;
        } catch (MarkerContextSkip $e) {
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
