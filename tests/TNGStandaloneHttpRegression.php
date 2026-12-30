<?php

declare(strict_types=1);

/** Actual loopback HTTP integration of the clean release candidate, using only temporary synthetic data. */
if (PHP_SAPI !== 'cli') exit(2);

function check(bool $ok, string $reason): void {
    if (!$ok) throw new RuntimeException($reason);
}
function removeFixture(string $p): void {
    if (is_dir($p) && !is_link($p)) {
        foreach (new FilesystemIterator($p, FilesystemIterator::SKIP_DOTS) as $entry) removeFixture($entry->getPathname());
        rmdir($p);
    } elseif (is_file($p) || is_link($p)) unlink($p);
}
function localProcess(array $arguments, string $cwd, ?string $exe=null, ?array $env=null): array {
    $out = tmpfile(); $err = tmpfile();
    if ($out === false || $err === false) throw new RuntimeException('Cannot create temporary process output.');
    $cmd = $exe===null ? [PHP_BINARY,'-d','memory_limit=128M','-d','auto_prepend_file=','-d','auto_append_file=',...$arguments] : [$exe,...$arguments];
    $proc = proc_open($cmd, [0=>['pipe','r'],1=>$out,2=>$err], $pipes, $cwd, $env, ['bypass_shell'=>true]);
    if (!is_resource($proc)) throw new RuntimeException('Local PHP process could not start.');
    fclose($pipes[0]);
    return [$proc,$out,$err];
}
function completedProcess(array $args, string $cwd, ?string $exe=null, ?array $env=null): array {
    [$proc,$out,$err] = localProcess($args,$cwd,$exe,$env);
    $code = proc_close($proc);
    rewind($out); rewind($err);
    $result = [$code,stream_get_contents($out),stream_get_contents($err)];
    fclose($out); fclose($err);
    return $result;
}
function http(int $port, string $path, string $method='GET', ?array $payload=null, array $headers=[]): array {
    $sock = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 1);
    if ($sock === false) throw new RuntimeException('Local HTTP connection unavailable.');
    try {
        stream_set_timeout($sock, 10);
        $body = $payload === null ? '' : json_encode($payload,JSON_THROW_ON_ERROR);
        $headers = array_replace(['Host'=>"127.0.0.1:$port",'Connection'=>'close'], $headers);
        if ($payload !== null) {
            $headers += ['Content-Type'=>'application/json','X-HKL-Local'=>'1','Origin'=>"http://127.0.0.1:$port",'Content-Length'=>(string)strlen($body)];
        }
        $request = "$method $path HTTP/1.0\r\n";
        foreach ($headers as $key=>$value) $request .= "$key: $value\r\n";
        $request .= "\r\n".$body;
        check(fwrite($sock,$request)===strlen($request),'Incomplete local HTTP request.');
        $data = stream_get_contents($sock, 2097152);
        check(is_string($data) && !stream_get_meta_data($sock)['timed_out'],'Local response timed out.');
        $parts = explode("\r\n\r\n",$data,2);
        check(count($parts)===2 && preg_match('/\AHTTP\/[0-9.]+ ([0-9]{3})/',$parts[0],$m)===1,'Invalid HTTP response.');
        return [(int)$m[1],$parts[1],$parts[0]];
    } finally { fclose($sock); }
}
function api(int $port,string $action,array $payload): array {
    [$status,$body]=http($port,'/tng-api.php?action='.$action,'POST',$payload);
    check($status===200,'Unexpected API HTTP status: '.$status.' '.$body);
    $r=json_decode($body,true,32,JSON_THROW_ON_ERROR);
    check(($r['success']??false)===true,'API failure.');
    return $r;
}

$project=dirname(__DIR__);
$sandbox=null; $preview=null; $source=null; $server=null; $out=null; $err=null;
$tests=[]; $pass=0; $fail=0;
try {
    // Own a unique fixture parent first. All candidate, report and source
    // writes stay inside it; never take a cleanup path from a CLI argument.
    $temp=realpath(sys_get_temp_dir());
    check($temp!==false,'Temporary directory unavailable.');
    $new=$temp.DIRECTORY_SEPARATOR.'hkl-tng-final-http-'.bin2hex(random_bytes(12));
    check(mkdir($new,0700),'Cannot create isolated test parent.');
    $sandbox=$new;
    $node=getenv('HKL_VALIDATION_NODE') ?: 'node';
    $env=array_replace(getenv(),['TEMP'=>$sandbox,'TMP'=>$sandbox,'TMPDIR'=>$sandbox]);
    $builder=$project.'/bin/tng-release-builder.js';
    [$code,$path,$error]=completedProcess([$builder,'build','--path-only'],$project,$node,$env);
    check($code===0,'Clean candidate creation failed: '.$error);
    $p=trim($path);
    check(realpath(dirname($p))===realpath($sandbox)
        && preg_match('/\Ahkl-tng-candidate-[A-Za-z0-9]{6}\z/',basename($p))===1
        && realpath($p)!==false && !is_link($p),'Unexpected candidate destination.');
    $preview=realpath($p);
    [$code,$outText,$error]=completedProcess([$builder,'verify',$preview],$project,$node,$env);
    check($code===0 && str_contains($outText,'46 exacte bestanden'),'Clean candidate verification failed: '.$error);
    $source=$sandbox.DIRECTORY_SEPARATOR.'synthetic-source';
    check(mkdir($source,0700),'Cannot create source fixture.');
    $source=realpath($source);
    foreach(['begin.php','genlib.php','getperson.php','pedigree.php'] as $name) {
        file_put_contents($source.'/'.$name,'<?php $example = 1;');
    }
    file_put_contents($source.'/version.php','<?php $tng_version = "15.0.4";');
    mkdir($source.'/photos',0700);
    file_put_contents($source.'/photos/voorbeeld-é.php','<?php $example = 2;');

    $socket=stream_socket_server('tcp://127.0.0.1:0',$errno,$error);
    check(is_resource($socket),'No temporary local port available.');
    $addr=stream_socket_get_name($socket,false);
    fclose($socket);
    check(is_string($addr) && preg_match('/\A127\.0\.0\.1:([0-9]+)\z/',$addr,$m)===1,'Invalid local port.');
    $port=(int)$m[1];

    $token=bin2hex(random_bytes(16));
    $previous=getenv('HKL_TNG_START_TOKEN');
    putenv('HKL_TNG_START_TOKEN='.$token);
    try {
        [$server,$out,$err]=localProcess(['-S',"127.0.0.1:$port",'-t','public','bin/standalone-router.php'],$preview);
    } finally {
        if ($previous===false) putenv('HKL_TNG_START_TOKEN');
        else putenv('HKL_TNG_START_TOKEN='.$previous);
    }
    $ready=false;
    for($i=0;$i<30;++$i) {
        try {
            [$status,$body]=http($port,'/health');
            if ($status===200 && $body===$token) {$ready=true;break;}
        } catch (RuntimeException $e) {}
        if (!proc_get_status($server)['running']) break;
        usleep(100000);
    }
    check($ready,'Own local PHP server could not be verified.');
    $id='HKL-TNG-20261230-100000-aaaaaaaaaa';
    $req=['scan_id'=>$id,'scan_path'=>$source];

    $tests['Verified clean candidate, generated autoload, empty scan storage'] = function() use($preview) {
        check(!is_dir($preview.'/app/Internal')&&!is_dir($preview.'/.git')&&scandir($preview.'/storage/scans')===['.','..','.gitkeep'],'Unexpected internal or scan files.');
        [$code,$out,$err]=completedProcess([$preview.'/bin/standalone-check.php'],$preview);
        check($code===0&&str_contains($out,'Standard TNG policy OK'),'Preflight failed: '.$err);
    };
    $tests['Own health response and no redirect'] = function()use($port,$token) {
        [$code,$body]=http($port,'/health');check($code===200&&$body===$token,'Wrong startup token.');
    };
    $tests['Dutch and English pages use fixed language value, CSP, no internal controls'] = function() use($port) {
        [$s,$nl,$headers]=http($port,'/');check($s===200&&str_contains($nl,'<html lang="nl">')&&str_contains($nl,'Scanpad'),'Dutch UI unavailable.');
        [$s,$en]=http($port,'/?lang=en');check($s===200&&str_contains($en,'<html lang="en">')&&str_contains($en,'Scan path'),'English UI unavailable.');
        check(str_contains($headers,'Content-Security-Policy:')&&!str_contains($en,'MediaWiki')&&!str_contains($en,'id="map_profile"'),'Unwanted page or controls.');
        [$s,$bad]=http($port,'/?lang%5B%5D=en');check($s===200&&str_contains($bad,'<html lang="nl">'),'Invalid language selection.');
    };
    $tests['Static CSS and all scripts are available; storage and other paths blocked'] = function()use($port) {
        foreach(['/assets/css/dashboard.css','/assets/css/standalone.css','/assets/js/standalone-language.js','/assets/js/standalone-ui.js','/assets/js/standalone-dashboard.js','/assets/js/binary-review-panel.js'] as $path){
            [$s,$body]=http($port,$path);check($s===200&&strlen($body)>10,'Missing asset.');
        }
        foreach(['/storage/scans','/vendor/autoload.php','/app/Internal/HklInternalProfile.php','/tng.php','/tng-api.php','/assets/../index.php','/.git/config','/bin/tng-binary-review.js','/bin/tng-binary-verify.js'] as $path){
            [$s]=http($port,$path);check($s===404,'Unapproved route exposed.');
        }
    };
    $tests['Foreign Host and Origin blocked'] = function()use($port,$req) {
        [$s]=http($port,'/','GET',null,['Host'=>'example.invalid']);check($s===403,'Foreign host accepted.');
        [$s]=http($port,'/tng-api.php?action=start','POST',$req,['Origin'=>'https://example.invalid']);check($s===403,'Foreign origin accepted.');
    };
    $tests['API refuses all profile fields before storage creation'] = function()use($port,$req,$preview) {
        foreach([['use_hkl_profile'=>true],['include_hkl_iocs'=>false]] as $option){
            [$s]=http($port,'/tng-api.php?action=start','POST',$req+$option);check($s===400,'Profile field accepted.');
        }
        check(scandir($preview.'/storage/scans')===['.','..','.gitkeep'],'Rejected request wrote scan storage.');
    };
    $tests['Standard scan starts, opens, processes and returns a report page'] = function()use($port,$req,$id,$source,$preview) {
        $scan=api($port,'start',$req);check($scan['inventory']['total_files']===6,'Inventory count wrong.');
        $a=api($port,'open',['scan_id'=>$id])['progress'];
        check($a['distribution_policy']==='tng-standard-v1'&&$a['map_profile']==='standard'&&$a['include_hkl_iocs']===false,'Policy wrong.');
        [$s]=http($port,'/tng-api.php?action=review-reference','POST',['scan_id'=>$id]);
        check($s===409,'Unfinished scan received a reference.');
        $a=api($port,'batch',['scan_id'=>$id,'batch_size'=>1])['progress'];check($a['processed_records']===1,'First batch not committed.');
        $a=api($port,'open',['scan_id'=>$id])['progress'];check($a['processed_records']===1,'Resume checkpoint wrong.');
        for($i=0;$i<20&&$a['status']!=='completed';$i++)$a=api($port,'batch',['scan_id'=>$id,'batch_size'=>3])['progress'];
        check($a['status']==='completed'&&$a['php_incomplete']===0,'Scan incomplete.');
        $page=api($port,'findings',['scan_id'=>$id])['page'];
        check($page['total']>0&&count($page['items'])>0,'Expected upload finding not present.');
        check(file_get_contents($source.'/photos/voorbeeld-é.php')==='<?php $example = 2;','Source changed.');
        [$s]=http($port,'/storage/scans/'.$id.'/findings.jsonl');check($s===404,'Raw report exposed.');
        check(is_file($preview.'/storage/scans/'.$id.'/risk-summary.json'),'Local report missing.');
    };
    $tests['Review reference binds exact rows without changing the report or needing the source'] = function()use($port,$preview,$id,$source) {
        $dir=$preview.'/storage/scans/'.$id;
        $names=['findings.jsonl','inventory.jsonl','manifest.json','risk-progress.json','progress.json','risk-summary.json'];
        $before=[];
        foreach($names as $name)$before[$name]=hash_file('sha256',$dir.'/'.$name);
        $reference=api($port,'review-reference',['scan_id'=>$id])['reference'];
        check($reference['schema']==='hkl-tng-review-reference-v1'&&$reference['scan_id']===$id,'Wrong reference identity.');
        check($reference['findings_sha256']===$before['findings.jsonl']&&$reference['inventory_sha256']===$before['inventory.jsonl'],'Wrong file fingerprints.');
        $original=file($dir.'/findings.jsonl',FILE_IGNORE_NEW_LINES);
        check(is_array($original)&&count($original)>0,'Original rows missing.');
        $lines='';
        foreach($original as $line){
            $r=json_decode($line,true,64,JSON_THROW_ON_ERROR);
            $lines.=json_encode([$r['path'],$r['severity'],$r['score']??null,$r['confidence']??null],
                JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_LINE_TERMINATORS|JSON_THROW_ON_ERROR)."\n";
        }
        check($reference['rows_sha256']===hash('sha256',$lines),'Row projection differs.');
        check($reference['original_findings']===count($original),'Original count differs.');
        check(!str_contains(json_encode($reference, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 'photos/voorbeeld-é.php'), 'Reference leaks path.');
        foreach($before as $name=>$digest)check(hash_file('sha256',$dir.'/'.$name)===$digest,'Reference changed stored data.');
        // Source no longer available; reference concerns only historical scan records.
        $offline=$source.'-offline';
        check(rename($source,$offline),'Cannot move synthetic source fixture.');
        try {
            check(api($port,'review-reference',['scan_id'=>$id])['reference']===$reference,'Offline reference differs.');
        } finally { rename($offline,$source); }
    };
    $tests['Direct UTF-8 export matches real PHP reference for international filename'] = function()use($port,$preview,$id,$source,$sandbox,$node,$env) {
        $dir=$preview.'/storage/scans/'.$id;
        $reference=api($port,'review-reference',['scan_id'=>$id])['reference'];
        $before=hash_file('sha256',$dir.'/findings.jsonl');
        [$code,$path,$error]=completedProcess([$preview.'/bin/tng-binary-review.js','export',$dir,$source],$preview,$node,$env);
        check($code===0,'Direct export failed: '.$error);
        $report=trim($path);
        check(realpath(dirname($report))===realpath($sandbox)
            && preg_match('/\Atng-binary-review-[0-9a-f-]{36}\.json\z/',basename($report))===1
            && is_file($report)&&!is_link($report),'Unexpected report destination.');
        $refPath=$sandbox.'/reference.json';
        check(file_put_contents($refPath,json_encode($reference,JSON_THROW_ON_ERROR))!==false,'Cannot write synthetic reference.');
        // Node checks browser importer against the actual PHP API reference,
        // with no PowerShell text pipeline and no normalization of filenames.
        $js=<<<'JS'
const fs=require('node:fs');
const panel=require(process.argv[1]);
const report=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const ref=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
(async()=>{
    if(!report.rows.some(row=>row.path==='photos/voorbeeld-\u00e9.php')) throw Error('UTF-8 path not retained');
    await panel.validate(report,ref,ref.scan_id);
    console.log('UTF8-REFERENCE-OK');
})().catch(err=>{console.error(err.message);process.exitCode=1;});
JS;
        [$code,$outText,$error]=completedProcess(['-e',$js,$preview.'/public/assets/js/binary-review-panel.js',$report,$refPath],$preview,$node,$env);
        check($code===0 && trim($outText)==='UTF8-REFERENCE-OK','Dashboard UTF-8 reference validation failed: '.$error);
        check(hash_file('sha256',$dir.'/findings.jsonl')===$before,'Export changed original findings.');
    };
    $tests['Review reference rejects foreign input, corrupted inventory and uncommitted report tail without repair'] = function()use($port,$preview,$id) {
        [$s]=http($port,'/tng-api.php?action=review-reference','POST',['scan_id'=>$id,'source'=>'ignored']);
        check($s===400,'Extra source field accepted.');
        [$s]=http($port,'/tng-api.php?action=review-reference','POST',['scan_id'=>$id],['Origin'=>'https://example.invalid']);
        check($s===403,'Foreign review origin accepted.');
        [$s]=http($port,'/tng-api.php?action=review-reference');check($s===404,'GET accepted.');
        $dir=$preview.'/storage/scans/'.$id;
        $findings=$dir.'/findings.jsonl';
        $original=file_get_contents($findings);
        check(is_string($original),'Missing findings fixture.');
        try{
            file_put_contents($findings,$original."extra\n");
            [$s]=http($port,'/tng-api.php?action=review-reference','POST',['scan_id'=>$id]);
            check($s===409&&file_get_contents($findings)===$original."extra\n",'Tail was repaired or accepted.');
        }finally{file_put_contents($findings,$original);}
        $inventory=$dir.'/inventory.jsonl';
        $original=file_get_contents($inventory);
        check(is_string($original)&&strlen($original)>1,'Missing inventory fixture.');
        $changed='X'.substr($original,1);
        try{
            file_put_contents($inventory,$changed);
            [$s]=http($port,'/tng-api.php?action=review-reference','POST',['scan_id'=>$id]);
            check($s===409&&file_get_contents($inventory)===$changed,'Changed inventory was repaired or accepted.');
        }finally{file_put_contents($inventory,$original);}
    };
    foreach($tests as $label=>$fn) {
        try {$fn();++$pass;echo '[OK] '.$label.PHP_EOL;}
        catch(Throwable $e){++$fail;echo '[FOUT] '.$label.' — '.$e->getMessage().PHP_EOL;}
    }
} catch(Throwable $e) {
    ++$fail;echo '[FOUT] Setup — '.$e->getMessage().PHP_EOL;
    if(is_resource($err)){rewind($err);echo substr(stream_get_contents($err),0,4000);}
} finally {
    if(is_resource($server)){if(proc_get_status($server)['running'])proc_terminate($server);proc_close($server);}
    if(is_resource($out))fclose($out);if(is_resource($err))fclose($err);
    if(is_string($sandbox))removeFixture($sandbox);
}
printf("%d/%d geslaagd; 0 overgeslagen; %d mislukt.\n",$pass,count($tests),$fail);
exit($fail===0?0:1);
