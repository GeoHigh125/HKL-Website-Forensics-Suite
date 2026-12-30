<?php

declare(strict_types=1);

use HKL\Forensics\Core\Detection\PhpAnalysisContext;
use HKL\Forensics\Core\Detection\PhpAnalysisLimits;
use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Distribution\TNGDistributionPolicy as Policy;
use HKL\Forensics\Http\Controllers\TNGDashboardController;
use HKL\Forensics\Modules\TNG\BatchTNGRiskScanner;
use HKL\Forensics\Modules\TNG\TNGDirectoryClassifier;
use HKL\Forensics\Modules\TNG\TNGScanInventory;
use HKL\Forensics\Modules\TNG\TNGSpecificRiskDetector;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}
function reject(callable $fn): void
{
    try { $fn(); }
    catch (InvalidArgumentException | RuntimeException $e) { return; }
    throw new RuntimeException('Verboden bewerking werd niet geweigerd.');
}
function writeFixture(string $p, string $s): void
{
    if (!is_dir(dirname($p))) mkdir(dirname($p), 0700, true);
    check(file_put_contents($p, $s) === strlen($s), 'Fixture kon niet worden geschreven.');
}
function removeFixture(string $p): void
{
    if (is_dir($p) && !is_link($p)) {
        foreach (new FilesystemIterator($p, FilesystemIterator::SKIP_DOTS) as $entry) {
            removeFixture($entry->getPathname());
        }
        rmdir($p);
    } elseif (is_file($p) || is_link($p)) {
        unlink($p);
    }
}
function categories(array $findings): array
{
    $result = [];
    foreach ($findings as $f) array_push($result, ...($f['categories'] ?? [$f['category']]));
    return $result;
}
function record(string $p): array { return ['status' => 'processed', 'relative_path' => $p]; }
function process(array $args, string $cwd, string $outDir): array
{
    $out = $outDir . '/stdout-' . bin2hex(random_bytes(5));
    $err = $outDir . '/stderr-' . bin2hex(random_bytes(5));
    $command = [PHP_BINARY, '-d', 'memory_limit=128M', '-d', 'auto_prepend_file=',
        '-d', 'auto_append_file=', ...$args];
    $proc = proc_open($command, [0 => ['pipe','r'], 1 => ['file',$out,'wb'], 2 => ['file',$err,'wb']],
        $pipes, $cwd, null, ['bypass_shell' => true]);
    if (!is_resource($proc)) throw new RuntimeException('PHP-testsubproces kon niet starten.');
    fclose($pipes[0]);
    $code = proc_close($proc);
    $result = [$code, file_get_contents($out), file_get_contents($err)];
    unlink($out); unlink($err);
    return $result;
}
function standardContext(): PhpAnalysisContext { return new PhpAnalysisContext(false, 0, false, true); }
function scanFixture(string $source): void
{
    mkdir($source, 0700);
    foreach (['begin.php','genlib.php','getperson.php','pedigree.php'] as $name) {
        writeFixture($source . '/' . $name, '<?php $example = 1;');
    }
    writeFixture($source . '/photos/example.php', '<?php $example = 1;');
    writeFixture($source . '/version.php', '<?php $tng_version = "15.0.4";');
}
function readJsonFile(string $p): array { return json_decode(file_get_contents($p), true, 32, JSON_THROW_ON_ERROR); }
function writeJsonFile(string $p, array $j): void { writeFixture($p, json_encode($j, JSON_THROW_ON_ERROR)); }

$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hkl-dist-policy-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
$root = realpath($root);
$tests = [];
$repo = dirname(__DIR__);
$child = ($argv[1] ?? '') === '--standard-fixture';
if ($child !== Policy::STANDARD_ONLY) throw new RuntimeException('Onjuiste testeditie.');

try {
    $source = $root . '/source';
    $storage = $root . '/storage';
    scanFixture($source);
    mkdir($storage, 0700);
    $historical = '<?php /* pemudaterang.site/slogc2 */';
    $generic = '<?php /* FilesMan */ $example = 1;';
    $record = record('photos/example.php');
    $id = 'HKL-TNG-20261230-100000-aaaaaaaaaa';
    $api = new TNGDashboardController($storage);
    $scanner = new BatchTNGRiskScanner();
    $request = ['scan_id' => $id, 'scan_path' => $source];

    if (!$child) {
        $tests['HKL-mappen en standaard-TNG blijven afzonderlijk'] = function () {
            check(TNGDirectoryClassifier::forHKL()->classifyRelative('bidprentjes')['location'] === 'upload', 'Intern profiel verloren.');
            check(!(new TNGDirectoryClassifier())->classifyRelative('bidprentjes')['known'], 'Standaardprofiel bevat interne map.');
        };
        $tests['Historische bronindicator blijft legacy en in opt-in beschikbaar'] = function () use ($historical) {
            $a = new PhpPatternAnalyzer();
            check($a->analyse('example.php', $historical)['score'] === 180, 'Legacy score gewijzigd.');
            check($a->analyse('example.php', $historical, new PhpAnalysisContext(false,0,true,true))['score'] === 180, 'Opt-in score gewijzigd.');
            check($a->analyse('example.php', $historical, standardContext())['score'] === 0, 'Historische indicator niet uitgezet.');
        };
        $tests['Interne bestandsnaamindicator blijft optioneel'] = function () {
            check(in_array('tng-hkl-incident-name', categories(TNGSpecificRiskDetector::forHKL(true)->scanRecord(record('stage.php'))), true), 'Interne regel verloren.');
            check(!in_array('tng-hkl-incident-name', categories((new TNGSpecificRiskDetector())->scanRecord(record('stage.php'))), true), 'Interne regel standaard actief.');
        };
        $tests['Eigen HKL-browserprofiel en inventaris blijven beschikbaar'] = function () use ($api,$request,$storage,$id) {
            $api->dispatch('start', $request + ['use_hkl_profile'=>true,'include_hkl_iocs'=>true]);
            $m = readJsonFile($storage.'/scans/'.$id.'/manifest.json');
            check($m['map_profile'] === 'HKL' && $m['include_hkl_iocs'] === true, 'HKL-opties niet behouden.');
            $api->dispatch('open', ['scan_id'=>$id]);
        };
        $tests['Geïsoleerde standaardeditie zonder intern profiel slaagt'] = function () use ($repo,$root) {
            $fixture = $root . '/standalone';
            // Explicit candidate files only; never copy the real storage, vendor or app/Internal.
            $paths = [
                'app/Core/Detection/DetectionScore.php','app/Core/Detection/FindingConsolidator.php',
                'app/Core/Detection/PhpAnalysisContext.php','app/Core/Detection/PhpAnalysisLimits.php',
                'app/Core/Detection/PhpAnalysisWorker.php','app/Core/Detection/PhpBinaryMarker.php',
                'app/Core/Detection/PhpFileAnalyzer.php','app/Core/Detection/PhpPatternAnalyzer.php',
                'app/Core/Detection/PhpBinaryMarker.php',
                'app/Core/Detection/PhpSourceTokenizer.php','app/Core/Detection/PhpUploadEvidence.php',
                'app/Core/Detection/SafeContext.php','app/Core/PathGuard.php',
                'app/Http/Controllers/TNGDashboardController.php',
                'app/Modules/TNG/BatchTNGRiskScanner.php','app/Modules/TNG/TNGContentProbe.php',
                'app/Modules/TNG/TNGDetector.php','app/Modules/TNG/TNGDirectoryClassifier.php',
                'app/Modules/TNG/TNGRiskScanner.php','app/Modules/TNG/TNGScanInventory.php',
                'app/Modules/TNG/TNGScanStorage.php','app/Modules/TNG/TNGSpecificRiskDetector.php',
                'bin/tng-risk-scan.php','tests/TNGDistributionPolicyRegression.php',
            ];
            foreach ($paths as $p) {
                check(is_file($repo.'/'.$p), 'Ontbrekende fixturebron: '.$p);
                writeFixture($fixture.'/'.$p, file_get_contents($repo.'/'.$p));
            }
            writeFixture($fixture.'/app/Core/Distribution/TNGDistributionPolicy.php',
                file_get_contents($repo.'/distribution/tng/variants/TNGDistributionPolicy.php.dist'));
            // Minimal test-only PSR-4 autoloader; the release gets its own clean Composer build.
            writeFixture($fixture.'/vendor/autoload.php', <<<'AUTOLOAD'
<?php
spl_autoload_register(static function (string $class): void {
    $prefix = 'HKL\\Forensics\\';
    if (!str_starts_with($class,$prefix)) return;
    $path = dirname(__DIR__).'/app/'.str_replace('\\','/',substr($class,strlen($prefix))).'.php';
    if (is_file($path)) require $path;
});
AUTOLOAD
            );
            mkdir($fixture.'/storage', 0700);
            [$code,$out,$err] = process([$fixture.'/tests/TNGDistributionPolicyRegression.php','--standard-fixture'], $fixture, $root);
            echo $out;
            check($code === 0, 'Standaardfixture mislukt (exit '.$code.'): '.trim($err));
        };
    } else {
        $tests['Standaardpolicy staat vast en intern profiel ontbreekt fysiek'] = function () use ($repo) {
            check(Policy::STANDARD_ONLY && !is_dir($repo.'/app/Internal'), 'Interne bron in pakket.');
            check(!class_exists('HKL\\Forensics\\Internal\\HklInternalProfile'), 'Intern profiel laadbaar.');
            foreach ([[true,false],[false,true],[true,true]] as [$h,$i]) reject(fn()=>Policy::requireOptions($h,$i));
        };
        $tests['Custom classificatie en directe interne detector geweigerd'] = function () {
            reject(fn()=>TNGDirectoryClassifier::forHKL());
            reject(fn()=>new TNGDirectoryClassifier(['example'=>['category'=>'images','location'=>'upload','reason'=>'fixture']]));
            reject(fn()=>TNGSpecificRiskDetector::forHKL());
            reject(fn()=>new TNGSpecificRiskDetector(includeHklIncidentIndicators:true));
            check(!(new TNGDirectoryClassifier())->classifyRelative('bidprentjes')['known'], 'Interne map toch herkenbaar.');
        };
        $tests['Generieke uploadregel en PHP-analyse behouden'] = function () use ($record,$generic,$historical) {
            check(in_array('tng-executable-upload', categories((new TNGSpecificRiskDetector())->scanRecord($record)), true), 'Uploadregel niet gevonden.');
            $a = new PhpPatternAnalyzer();
            check($a->analyse('example.php', $generic, standardContext())['score'] === 140, 'Generieke indicator gewijzigd.');
            check($a->analyse('example.php', $historical, standardContext())['score'] === 0, 'Historische indicator actief.');
        };
        $tests['Expliciete analysecontext verplicht; oude of gemanipuleerde context geweigerd'] = function () {
            reject(fn()=>new PhpAnalysisContext(false,0,true,true));
            reject(fn()=>new PhpAnalysisContext(false,10,false,true));
            reject(fn()=>new PhpAnalysisContext(false,0,false,false));
            reject(fn()=>(new PhpPatternAnalyzer())->analyse('test.php','<?php $a=1;'));
            reject(fn()=>PhpAnalysisContext::fromWorkerArgument('{"risk_location":false,"path_reduction":0,"historical_hkl_iocs":false}'));
            check(PhpAnalysisContext::fromWorkerArgument(standardContext()->toWorkerArgument())->calibrateUpload, 'Workercontext niet behouden.');
        };
        $tests['Bestandsanalyse bewaart generieke detectie bij begrensde fallback'] = function () use ($source,$historical) {
            $p = $source.'/large.php';
            writeFixture($p, $historical.' /* FilesMan */'.str_repeat(' ', PhpAnalysisLimits::MAX_DIRECT_BYTES+64));
            $a = new PhpFileAnalyzer(allowWorker:false);
            reject(fn()=>$a->analyse($p,'large.php'));
            $r = $a->analyse($p,'large.php',standardContext());
            check($r['status'] === 'incomplete', 'Fallback niet expliciet onvolledig.');
            check(count($r['textual_indicators']) === 1 && str_contains($r['textual_indicators'][0],'webshell'), 'Fallbackindicator onjuist.');
            unlink($p);
        };
        $tests['Afzonderlijke worker accepteert alleen expliciete standaardcontext'] = function () use ($repo,$root,$source,$generic) {
            $p = $source.'/worker-fixture.php';
            writeFixture($p,$generic);
            $worker = $repo.'/app/Core/Detection/PhpAnalysisWorker.php';
            $base = [$worker,$p,'worker-fixture.php'];
            [$code,$out] = process([...$base,standardContext()->toWorkerArgument()],$repo,$root);
            check($code === 0 && json_decode($out,true)['analysis']['score'] === 140, 'Worker verliest generieke indicator.');
            foreach ([$base,[...$base,'{"risk_location":false,"path_reduction":0,"historical_hkl_iocs":true,"calibrate_upload":true,"calibrate_binary_marker":false}']] as $args) {
                [$code,$out] = process($args,$repo,$root);
                check($code !== 0 && $out === '', 'Worker accepteert ongeldige context.');
            }
            unlink($p);
        };
        $tests['Browserstart weigert interne opties vóór het aanmaken van opslag'] = function () use ($api,$request,$storage) {
            foreach ([['use_hkl_profile'=>true],['include_hkl_iocs'=>true]] as $option) reject(fn()=>$api->dispatch('start',$request+$option));
            check(!is_dir($storage.'/scans'), 'Verboden start schreef naar opslag.');
        };
        $tests['CLI weigert interne opties en relatieve scanpaden'] = function () use ($repo,$root,$source) {
            foreach ([[$source,'--hkl'],[$source,'--hkl-iocs'],['relative-path']] as $args) {
                [$code,$out] = process([$repo.'/bin/tng-risk-scan.php','start',...$args],$repo,$root);
                check($code !== 0, 'CLI accepteert verboden optie of relatief pad.');
            }
            check(!is_dir($repo.'/storage/scans'), 'Verboden CLI-scan maakte opslag.');
        };
        $tests['Inventaris weigert interne opties ook buiten browser en CLI'] = function () use ($id,$source,$storage) {
            reject(fn()=>(new TNGScanInventory())->initialize($id,$source,$storage,true,false));
            reject(fn()=>(new TNGScanInventory())->initialize($id,$source,$storage,false,true));
        };
        $tests['Standaardscan kan starten, pauzeren, hervatten en rapporteren'] = function () use ($api,$request,$storage,$id) {
            $api->dispatch('start',$request);
            $m = readJsonFile($storage.'/scans/'.$id.'/manifest.json');
            check($m['map_profile'] === 'standard' && $m['include_hkl_iocs'] === false && $m['distribution_policy'] === Policy::SCAN_POLICY,'Manifestbeleid onjuist.');
            $api->dispatch('open',['scan_id'=>$id]);
            $p = $api->dispatch('batch',['scan_id'=>$id,'batch_size'=>1])['progress'];
            check($p['processed_records'] === 1 && $p['status'] !== 'completed','Batch niet pauzeerbaar.');
            $api->dispatch('open',['scan_id'=>$id]);
            for ($n=0; $n<30 && $p['status']!=='completed'; ++$n) $p=$api->dispatch('batch',['scan_id'=>$id,'batch_size'=>3])['progress'];
            check($p['status'] === 'completed' && $p['php_incomplete'] === 0 && $p['distribution_policy'] === Policy::SCAN_POLICY,'Onvolledige standaardscan.');
            $page = $api->dispatch('findings',['scan_id'=>$id])['page'];
            check(count($page['items']) > 0,'Verwacht uploadbevinding.');
        };
        $tests['Openen, batch, status en rapport weigeren ongeschikt manifest'] = function () use ($api,$scanner,$storage,$id) {
            $path = $storage.'/scans/'.$id.'/manifest.json';
            $m = readJsonFile($path);
            try {
                foreach ([['map_profile'=>'HKL'],['include_hkl_iocs'=>true],['distribution_policy'=>null]] as $change) {
                    writeJsonFile($path,array_replace($m,$change));
                    reject(fn()=>$api->dispatch('open',['scan_id'=>$id]));
                    reject(fn()=>$api->dispatch('batch',['scan_id'=>$id]));
                    reject(fn()=>$api->dispatch('findings',['scan_id'=>$id]));
                    reject(fn()=>$api->dispatch('review-reference',['scan_id'=>$id]));
                    reject(fn()=>$scanner->progress($id,$storage));
                    reject(fn()=>$scanner->initialize($id,$storage));
                }
            } finally { writeJsonFile($path,$m); }
        };
        $tests['Checkpoint uit andere editie wordt geweigerd'] = function () use ($scanner,$storage,$id) {
            $path=$storage.'/scans/'.$id.'/risk-progress.json';
            $p=readJsonFile($path);
            try { $bad=$p; unset($bad['distribution_policy']); writeJsonFile($path,$bad);
                reject(fn()=>$scanner->progress($id,$storage));
            } finally { writeJsonFile($path,$p); }
        };
        $tests['CLI-start, status en resume gebruiken dezelfde standaardpolicy'] = function () use ($repo,$root,$source) {
            $cli=$repo.'/bin/tng-risk-scan.php';
            [$code,$out] = process([$cli,'start',$source,'--batch-size=1','--max-batches=1'],$repo,$root);
            check($code === 0 && preg_match('/Scan-ID: (HKL-TNG-[0-9]{8}-[0-9]{6}-[a-f0-9]{10})/',$out,$m) === 1,'CLI-start mislukt.');
            $id=$m[1];
            [$code] = process([$cli,'resume',$id],$repo,$root);
            check($code === 0,'CLI-resume mislukt.');
            [$code] = process([$cli,'status',$id],$repo,$root);
            check($code === 0,'CLI-status mislukt.');
            $manifest=$repo.'/storage/scans/'.$id.'/manifest.json';
            $m=readJsonFile($manifest);
            writeJsonFile($manifest,array_replace($m,['map_profile'=>'HKL']));
            foreach (['status','resume'] as $action) {
                [$bad] = process([$cli,$action,$id],$repo,$root);
                check($bad !== 0,'CLI accepteert ongeschikt manifest.');
            }
            writeJsonFile($manifest,$m);
        };
    }

    $pass=0; $fail=0;
    foreach ($tests as $label=>$fn) {
        try { $fn(); ++$pass; echo '[OK] '.$label.PHP_EOL; }
        catch (Throwable $e) { ++$fail; echo '[FOUT] '.$label.' — '.$e->getMessage().PHP_EOL; }
    }
    printf("%s: %d/%d geslaagd; 0 overgeslagen; %d mislukt.\n",
        $child ? 'Standaardfixture' : 'Ontwikkelprofiel + fixturetest', $pass, count($tests), $fail);
} finally { removeFixture($root); }
exit($fail===0 ? 0 : 1);
