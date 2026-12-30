'use strict';

const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const zlib=require('node:zlib');
const crypto=require('node:crypto');
const {spawnSync}=require('node:child_process');
const v=require('../bin/tng-binary-verify.js');
const {classify,review}=require('../bin/tng-binary-review.js');

const shortLabel='Mogelijke korte PHP-openingstag buiten de geanalyseerde PHP-code; handmatige controle nodig';
const locationLabel='PHP-bestand bevindt zich in een mogelijke risicolocatie';
const marker='tng-php-marker-nonphp-name';
const b=s=>Buffer.from(s,'latin1');
const clone=x=>JSON.parse(JSON.stringify(x));

function finding(p='media/harmless.png',offset=42) {
    const row={path:p,severity:'high',score:100,confidence:85,category:marker,score_basis:'metadata',
        php_status:'complete',analysis_status:'complete',php_content_score:60,php_candidate_reason:'marker',probe_status:'sampled',
        marker_context:'unexpected',binary_marker_quality:'credible',binary_format:'png',binary_structure:'bounded-structure',
        binary_marker_region:'png-idat',binary_marker_offset:offset,image_signature:'png',categories:['php-patterns',marker]};
    const php={path:p,category:'php-patterns',severity:'medium',score:60,score_basis:'php-patterns',analysis_status:'complete',
        indicators:[shortLabel,locationLabel],adjustments:[
            {type:'increase',points:35,label:shortLabel},{type:'increase',points:25,label:locationLabel}]};
    const meta={path:p,category:marker,severity:'high',score:100,score_basis:'metadata',
        indicators:['marker=php-opening-tag','probe_status=sampled','marker_context=unexpected','marker_quality=credible',
            'image_signature=png','binary_format=png','binary_structure=bounded-structure',
            'binary_marker_region=png-idat','binary_marker_offset='+offset]};
    row.evidence=[php,meta];row.finding_count=2;row.indicators=[...php.indicators,...meta.indicators];
    return row;
}
function detail(offset=42){
    return {status:'inspected',format:'png',declared_format:'png',format_matches:true,structure:'png-chunk-crc-bounds',
        decode:{status:'filtered-rows-verified',raw_opening_pairs_in_filtered_rows:0,raw_full_tags_in_filtered_rows:0},
        trailing_bytes:0,trailing_full_php_tags:0,trailing_evidence:{status:'absent',bytes:0},
        raw:{pairs:1,full_php_tags:0,echo_tags:0,xml_tags:0,other_short_pairs:1,backticks:0},
        marker_regions:{'png-idat':1},marker_locations_complete:true,reported_backtick_alert:false,
        reported:{offset,present:true,region:'png-idat',kind:'other_short_pairs'}};
}
function pair(){return [finding(),detail()];}
function expectPriority(change,code){
    const [r,d]=pair();change(r,d);
    const out=classify(r,d);
    assert.equal(out.review_band,'priority-review');
    if(code) assert.ok(out.reason_codes.includes(code),JSON.stringify(out));
    assert.equal(out.original_severity,r.severity);
    assert.equal(out.original_score,r.score);
    assert.equal(out.manual_review_required,true);
}
test('Context-supported weak PNG evidence keeps original high severity and score',()=>{
    const [r,d]=pair(),before=clone(r),beforeDetail=clone(d);
    const out=classify(r,d);
    assert.equal(out.review_band,'context-review');assert.equal(out.original_severity,'high');
    assert.equal(out.original_score,100);assert.equal(out.original_confidence,85);
    assert.equal(out.manual_review_required,true);assert.deepEqual(r,before);assert.deepEqual(d,beforeDetail);
});
test('Critical evidence stays priority',()=>expectPriority(r=>{r.severity='critical';r.score=130;},'original-critical-protected'));
test('Trailing data stays priority even if it looks like a second image',()=>expectPriority((r,d)=>{
    d.trailing_bytes=1024;d.trailing_evidence={status:'jpeg-segment-bounds-at-start'};
},'trailing-data'));
test('Padding-looking trailer remains priority',()=>expectPriority((r,d)=>{
    d.trailing_bytes=8;d.trailing_evidence={status:'padding-byte-pattern'};
},'trailing-data'));
test('Format mismatch stays priority',()=>expectPriority((r,d)=>{d.format_matches=false;},'declared-format-unconfirmed-or-mismatch'));
test('Unknown original extension stays priority',()=>expectPriority((r,d)=>{d.format_matches=null;},'declared-format-unconfirmed-or-mismatch'));
test('Unconfirmed JPEG structure stays priority',()=>expectPriority((r,d)=>{d.structure='unconfirmed';},'structure-unconfirmed'));
test('Missing original marker stays priority',()=>expectPriority((r,d)=>{d.reported.present=null;},'reported-marker-unconfirmed'));
test('Changed marker location stays priority',()=>expectPriority((r,d)=>{d.reported.present=false;},'reported-marker-unconfirmed'));
test('Full tag in raw source stays priority',()=>expectPriority((r,d)=>{d.raw.full_php_tags=1;},'full-php-tag-form'));
test('Full tag in filtered rows stays priority',()=>expectPriority((r,d)=>{d.decode.raw_full_tags_in_filtered_rows=1;},'full-php-tag-form'));
test('Echo-tag form stays priority',()=>expectPriority((r,d)=>{d.raw.echo_tags=1;},'echo-tag-form-review'));
test('Short opening bytes in filtered rows stay priority',()=>expectPriority((r,d)=>{d.decode.raw_opening_pairs_in_filtered_rows=1;},'opening-pair-in-filtered-rows'));
test('Marker location coverage limit stays priority',()=>expectPriority((r,d)=>{d.marker_locations_complete=false;},'marker-location-budget'));
test('Original incomplete analysis stays priority',()=>expectPriority(r=>{r.php_status='incomplete';},'original-analysis-incomplete-or-unconfirmed'));
test('Original backtick indicator stays priority',()=>expectPriority((r,d)=>{d.reported_backtick_alert=true;},'original-backtick-alert-protected'));
test('Backtick label in original findings stays priority even if detail flag missing',()=>expectPriority(r=>{r.indicators.push('PHP-backtick-uitvoering aangetroffen');},'original-backtick-alert-protected'));
test('Independent positive rule is never contextualized',()=>expectPriority(r=>{r.evidence[0].indicators.push('Independent indicator');},'independent-or-unclassified-original-evidence'));
test('Unknown category stays priority',()=>expectPriority(r=>{r.categories.push('independent-check');},'independent-or-unclassified-original-evidence'));
test('Missing nested evidence stays priority',()=>expectPriority(r=>{delete r.evidence;},'independent-or-unclassified-original-evidence'));
test('Missing or inconsistent PHP adjustments stay priority',()=>expectPriority(r=>{r.evidence[0].adjustments=[];},'independent-or-unclassified-original-evidence'));
test('Inconsistent score stays priority',()=>expectPriority(r=>{r.score=111;},'independent-or-unclassified-original-evidence'));
test('Unexplained content score prevents lower review priority',()=>expectPriority(r=>{r.php_content_score=61;},'independent-or-unclassified-original-evidence'));
test('A score below reporting threshold is not assumed to be harmless',()=>expectPriority(r=>{
    r.evidence.shift();r.categories=['tng-php-marker-nonphp-name'];r.finding_count=1;
    r.indicators=[...r.evidence[0].indicators];r.php_content_score=10;
},'independent-or-unclassified-original-evidence'));
test('A marker outside IDAT retains its original priority',()=>expectPriority((r,d)=>{d.marker_regions={'png-other-chunk':1};d.reported.region='png-other-chunk';},'independent-or-unclassified-original-evidence'));
test('Incomplete PNG decode stays priority',()=>expectPriority((r,d)=>{d.decode.status='not-confirmed';},'png-row-verification-unconfirmed'));
test('JPEG has no entropy decoding and is not contextualized',()=>expectPriority((r,d)=>{d.format='jpeg';d.structure='jpeg-segment-scan-bounds';},'structure-only-no-content-decoder'));
test('PDF is not contextualized',()=>expectPriority((r,d)=>{d.format='pdf';d.structure='pdf-limited-classic-stream-bounds';},'structure-only-no-content-decoder'));
test('Missing verification stays priority',()=>{
    const out=classify(finding(),null);assert.equal(out.review_band,'priority-review');
    assert.ok(out.reason_codes.includes('binary-verification-incomplete'));
});
test('Nonbinary original high and low remain represented',()=>{
    const row={path:'admin.php',severity:'high',score:80};
    assert.equal(classify(row,null).review_band,'priority-review');
    row.severity='low';row.score=35;
    assert.equal(classify(row,null).review_band,'regular-review');
});
function segment(code,data){
    const head=Buffer.alloc(4);head[0]=255;head[1]=code;head.writeUInt16BE(data.length+2,2);
    return Buffer.concat([head,data]);
}
function jpeg(){
    // Structural boundary fixture, not a decoder-validated image.
    return Buffer.concat([Buffer.from([255,216]),segment(0xc0,Buffer.from([8,0,1,0,1,1,1,0x11,0])),
        segment(0xda,Buffer.from([1,1,0,0,0x3f,0])),b('abc'),Buffer.from([255,217])]);
}
test('A second JPEG envelope is reported but not removed',()=>{
    const a=jpeg(),bytes=Buffer.concat([a,a]),r=v.inspectBuffer(bytes,'jpeg');
    assert.equal(r.trailing_bytes,a.length);
    assert.equal(r.trailing_evidence.status,'jpeg-segment-bounds-at-start');
    assert.equal(r.trailing_evidence.nested_trailing_bytes,0);
});
test('A truncated second JPEG remains unconfirmed',()=>{
    const a=jpeg(),r=v.inspectBuffer(Buffer.concat([a,a.subarray(0,5)]),'jpeg');
    assert.equal(r.trailing_evidence.status,'jpeg-header-unconfirmed');
});
test('Unknown and padding byte patterns are distinct and never removed',()=>{
    const a=jpeg(), unknown=v.inspectBuffer(Buffer.concat([a,b('extra')]),'jpeg');
    assert.equal(unknown.trailing_evidence.status,'unidentified-data');
    const padding=v.inspectBuffer(Buffer.concat([a,Buffer.alloc(10)]),'jpeg');
    assert.equal(padding.trailing_evidence.status,'padding-byte-pattern');assert.equal(padding.trailing_bytes,10);
});

const pngMagic=Buffer.from([137,80,78,71,13,10,26,10]);
function chunk(type,data){
    const len=Buffer.alloc(4),crc=Buffer.alloc(4);len.writeUInt32BE(data.length);
    crc.writeUInt32BE(v.crc32(Buffer.concat([b(type),data])));
    return Buffer.concat([len,b(type),data,crc]);
}
function safeImage(){
    // Only numeric grayscale pixels, range 0..15; there are no PHP bytes
    // in the source pixels. Look for an ordinary incidental raw byte pair
    // in the actual compression output, never a script or command.
    const header=Buffer.alloc(13);header.writeUInt32BE(1024,0);header.writeUInt32BE(8,4);header[8]=8;
    for(let seed=1;seed<=200;++seed){
        let s=seed;
        const filtered=Buffer.alloc(1025*8);
        for(let i=0;i<filtered.length;++i){
            if(i%1025===0) continue;
            s=(Math.imul(s,1664525)+1013904223)>>>0;
            filtered[i]=(s>>>24)&15;
        }
        const data=zlib.deflateSync(filtered);
        const png=Buffer.concat([pngMagic,chunk('IHDR',header),chunk('IDAT',data),chunk('IEND',Buffer.alloc(0))]);
        const offset=png.indexOf(b('<?'));
        if(offset<0) continue;
        const d=v.inspectBuffer(png,'png',offset);
        if(d.reported.region==='png-idat'&&d.raw.pairs===d.raw.other_short_pairs
            &&d.marker_regions['png-idat']===d.raw.pairs&&d.decode.status==='filtered-rows-verified'
            &&d.decode.raw_opening_pairs_in_filtered_rows===0) return {png,offset};
    }
    throw new Error('No incidental synthetic byte pair generated.');
}
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
function fixture(t, relative='PRIVATE_EXAMPLE.png') {
    const root=fs.mkdtempSync(path.join(os.tmpdir(),'hkl-review-test-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
    const source=path.join(root,'backup'),dir=path.join(root,'HKL-TNG-review-fixture');fs.mkdirSync(source);fs.mkdirSync(dir);
    const {png,offset}=safeImage();
    fs.mkdirSync(path.dirname(path.join(source,relative)),{recursive:true});
    fs.writeFileSync(path.join(source,relative),png);
    fs.writeFileSync(path.join(source,'admin.php'),b('plain harmless text'));
    const findings=[finding(relative,offset),{path:'admin.php',severity:'high',score:80,confidence:75}];
    const inventory=Buffer.from(findings.map(row=>JSON.stringify({relative_path:row.path,status:'processed'})+'\n').join(''));
    const risk=Buffer.from(findings.map(row=>JSON.stringify(row)+'\n').join(''));
    const id=path.basename(dir);
    const m={scan_id:id,platform:'TNG',version:'15.0.4',root_path:fs.realpathSync(source),inventory_kind:'tng-path-inventory-v1',
        map_profile:'standard',include_hkl_iocs:false,inventory_bytes:inventory.length,inventory_sha256:sha(inventory),total_files:2};
    const p={scan_id:id,platform:'TNG',inventory_kind:m.inventory_kind,status:'completed',total_files:2,processed_files:2};
    const r={schema:'tng-risk-checkpoint-v1',scan_id:id,platform:'TNG',version:m.version,map_profile:m.map_profile,
        include_hkl_iocs:false,detection_revision:'binary-context-4b',status:'completed',phase:'completed',
        inventory_sha256:m.inventory_sha256,total_records:2,processed_records:2,inventory_offset:inventory.length,
        findings_bytes:risk.length,findings:2,critical:0,high:2,medium:0,low:0};
    for(const [name,value] of Object.entries({'manifest.json':m,'progress.json':p,'risk-progress.json':r}))
        fs.writeFileSync(path.join(dir,name),JSON.stringify(value)+'\n');
    fs.writeFileSync(path.join(dir,'inventory.jsonl'),inventory);fs.writeFileSync(path.join(dir,'findings.jsonl'),risk);
    return {root,source,dir,relative,png};
}
test('Actual local review accounts for both original high findings; none removed, none rescored',t=>{
    const f=fixture(t);
    const before=Object.fromEntries(fs.readdirSync(f.dir).map(name=>[name,fs.readFileSync(path.join(f.dir,name))]));
    const out=review(f.dir,f.source);
    assert.equal(out.original_findings,2);assert.equal(out.original_tally.high,2);
    assert.equal(out.original_scores_changed,0);assert.equal(out.findings_removed,0);
    assert.equal(out.summary.by_review_band['priority-review'],1);
    assert.equal(out.summary.by_review_band['context-review'],1);
    assert.equal(out.summary.by_original_severity_and_review_band['context-review'].high,1);
    assert.equal(out.rows,undefined);assert.equal(JSON.stringify(out).includes(f.relative),false);
    const local=review(f.dir,f.source,true);
    assert.equal(local.rows.length,2);assert.equal(local.rows[0].path,'admin.php');
    assert.equal(local.rows[1].path,f.relative);assert.equal(local.rows[1].original_score,100);
    assert.deepEqual(fs.readdirSync(f.dir).sort(),Object.keys(before).sort());
    for(const [name,bytes] of Object.entries(before)) assert.deepEqual(fs.readFileSync(path.join(f.dir,name)),bytes);
    assert.deepEqual(fs.readFileSync(path.join(f.source,f.relative)),f.png);
});
test('Corrupt report cannot yield a review queue',t=>{
    const f=fixture(t);fs.appendFileSync(path.join(f.dir,'findings.jsonl'),'extra');
    assert.throws(()=>review(f.dir,f.source),/Rapportlengte/);
});
test('CLI only supports read-only review and emits no local path by default',t=>{
    const f=fixture(t),cli=path.resolve(__dirname,'../bin/tng-binary-review.js');
    const ok=spawnSync(process.execPath,[cli,'review',f.dir,f.source],{encoding:'utf8'});
    assert.equal(ok.status,0,ok.stderr);assert.equal(JSON.parse(ok.stdout).original_findings,2);
    assert.equal(ok.stdout.includes(f.root),false);assert.equal(ok.stdout.includes(f.relative),false);
    const bad=spawnSync(process.execPath,[cli,'apply'],{encoding:'utf8'});assert.equal(bad.status,1);
});

test('Fresh diagnostic detail output can be bound to the exact original rows by shared dashboard importer',async t=>{
    const f=fixture(t),report=review(f.dir,f.source,true);
    const raw=fs.readFileSync(path.join(f.dir,'findings.jsonl'));
    const records=raw.toString('utf8').trimEnd().split('\n').map(JSON.parse);
    const projection=records.map(r=>JSON.stringify([r.path,r.severity,r.score??null,r.confidence??null])+'\n').join('');
    const reference={...report.reference,scan_id:report.scan_id,scan_version:report.scan_version,
        detection_revision:report.detection_revision,original_findings:records.length,original_tally:report.original_tally,
        findings_sha256:sha(raw),rows_sha256:sha(projection)};
    assert.equal(report.reference.findings_sha256,sha(raw));
    const panel=require('../public/assets/js/binary-review-panel.js');
    assert.equal((await panel.validate(report,reference,report.scan_id)).counts['context-review'],1);
});

test('Standalone diagnostic refuses internal and unmarked scan; standard candidate accepts standard fixture',t=>{
    const f=fixture(t),builder=require('../bin/tng-release-builder.js');
    const candidate=builder.buildCandidate(path.resolve(__dirname,'..'));
    t.after(()=>fs.rmSync(candidate,{recursive:true,force:true}));
    const cli=path.join(candidate,'bin/tng-binary-review.js');
    const run=()=>spawnSync(process.execPath,[cli,'review',f.dir,f.source],{encoding:'utf8'});
    assert.equal(run().status,1);
    const paths=['manifest.json','risk-progress.json'].map(n=>path.join(f.dir,n));
    for(const file of paths){
        const value=JSON.parse(fs.readFileSync(file,'utf8'));
        value.distribution_policy='tng-standard-v1';value.map_profile='HKL';
        fs.writeFileSync(file,JSON.stringify(value)+'\n');
    }
    assert.equal(run().status,1);
    for(const file of paths){
        const value=JSON.parse(fs.readFileSync(file,'utf8'));
        value.map_profile='standard';fs.writeFileSync(file,JSON.stringify(value)+'\n');
    }
    const ok=run();assert.equal(ok.status,0,ok.stderr);
    assert.equal(JSON.parse(ok.stdout).original_findings,2);
});

function exportCLI(f, cli=path.resolve(__dirname,'../bin/tng-binary-review.js'), temp=path.join(f.root,'exports'), extra=[]){
    fs.mkdirSync(temp,{recursive:true});
    return spawnSync(process.execPath,[cli,'export',f.dir,f.source,...extra],{
        encoding:'utf8',env:{...process.env,TMPDIR:temp,TEMP:temp,TMP:temp}});
}
test('Direct export keeps international filenames byte-exact and matches independent dashboard hash',async t=>{
    const f=fixture(t,'photos/José – Wördemann Łódź 文書 😀 e\u0301.png');
    const before=Object.fromEntries(fs.readdirSync(f.dir).map(name=>[name,fs.readFileSync(path.join(f.dir,name))]));
    const out=exportCLI(f);
    assert.equal(out.status,0,out.stderr);
    const file=out.stdout.trim(), bytes=fs.readFileSync(file);
    assert.match(path.basename(file),/^tng-binary-review-[0-9a-f-]+\.json$/);
    assert.equal(fs.realpathSync(path.dirname(file)),fs.realpathSync(path.join(f.root,'exports')));
    assert.equal(bytes.subarray(0,3).equals(Buffer.from([239,187,191])),false);
    assert.ok(bytes.includes(Buffer.from(f.relative,'utf8')));
    assert.ok(bytes.equals(Buffer.from(new TextDecoder('utf-8',{fatal:true}).decode(bytes),'utf8')));
    const report=JSON.parse(bytes.toString('utf8'));
    assert.equal(report.rows.find(r=>r.path===f.relative).path,f.relative);
    assert.deepEqual(report,review(f.dir,f.source,true));
    const records=before['findings.jsonl'].toString('utf8').trimEnd().split('\n').map(JSON.parse);
    const projection=records.map(r=>JSON.stringify([r.path,r.severity,r.score??null,r.confidence??null])+'\n').join('');
    const reference={...report.reference,scan_id:report.scan_id,scan_version:report.scan_version,
        detection_revision:report.detection_revision,original_findings:records.length,
        original_tally:report.original_tally,findings_sha256:sha(before['findings.jsonl']),
        rows_sha256:sha(Buffer.from(projection,'utf8'))};
    const panel=require('../public/assets/js/binary-review-panel.js');
    assert.equal(await panel.projectionHash(report.rows),reference.rows_sha256);
    assert.equal((await panel.validate(report,reference,report.scan_id)).counts['context-review'],1);
    const second=exportCLI(f);
    assert.equal(second.status,0,second.stderr);
    assert.notEqual(second.stdout.trim(),file);
    assert.deepEqual(fs.readFileSync(second.stdout.trim()),bytes);
    assert.deepEqual(fs.readFileSync(file),bytes);
    if(process.platform!=='win32')assert.equal(fs.statSync(file).mode&0o077,0);
    assert.deepEqual(fs.readdirSync(f.dir).sort(),Object.keys(before).sort());
    for(const [name,data] of Object.entries(before))assert.deepEqual(fs.readFileSync(path.join(f.dir,name)),data);
    assert.deepEqual(fs.readFileSync(path.join(f.source,f.relative)),f.png);
});
test('Export rejects explicit destination, corrupt report, and temporary directory inside source or scan',t=>{
    const f=fixture(t),cli=path.resolve(__dirname,'../bin/tng-binary-review.js'),temp=path.join(f.root,'exports');
    assert.equal(exportCLI(f,cli,temp,['--output','another.json']).status,1);
    for(const dir of [f.source,f.dir]){
        const before=fs.readdirSync(dir).sort();
        const result=exportCLI(f,cli,dir);
        assert.equal(result.status,1);assert.match(result.stderr,/Tijdelijke exportmap/);
        assert.equal(result.stdout,'');assert.deepEqual(fs.readdirSync(dir).sort(),before);
    }
    fs.appendFileSync(path.join(f.dir,'findings.jsonl'),'extra');
    const bad=exportCLI(f,cli,temp);
    assert.equal(bad.status,1);assert.equal(bad.stdout,'');
    assert.deepEqual(fs.readdirSync(temp),[]);
});
function manyFindings(f,count,long=false){
    // Report-only synthetic paths; none is a binary candidate.
    const findings=Array.from({length:count},(_,i)=>({path:(long?('map/'.repeat(850)):'')+'example-'+i+'.txt',severity:'low',score:25,confidence:20}));
    const inventory=Buffer.from(findings.map(row=>JSON.stringify({relative_path:row.path,status:'processed'})+'\n').join(''));
    const bytes=Buffer.from(findings.map(row=>JSON.stringify(row)+'\n').join(''));
    for(const [name,update] of Object.entries({
        'manifest.json':{total_files:count,inventory_bytes:inventory.length,inventory_sha256:sha(inventory)},
        'progress.json':{total_files:count,processed_files:count},
        'risk-progress.json':{total_records:count,processed_records:count,inventory_offset:inventory.length,
            inventory_sha256:sha(inventory),findings_bytes:bytes.length,findings:count,high:0,low:count}
    })){
        const file=path.join(f.dir,name);fs.writeFileSync(file,JSON.stringify({...JSON.parse(fs.readFileSync(file,'utf8')),...update})+'\n');
    }
    fs.writeFileSync(path.join(f.dir,'inventory.jsonl'),inventory);
    fs.writeFileSync(path.join(f.dir,'findings.jsonl'),bytes);
}
test('Export rejects more than 10000 findings and leaves no partial file',t=>{
    const f=fixture(t);manyFindings(f,10001);
    const out=exportCLI(f);assert.equal(out.status,1);assert.match(out.stderr,/10\.000/);
    assert.equal(out.stdout,'');assert.deepEqual(fs.readdirSync(path.join(f.root,'exports')),[]);
});
test('Export rejects JSON larger than 8 MiB and leaves no partial file',t=>{
    const f=fixture(t);manyFindings(f,2500,true);
    const out=exportCLI(f);assert.equal(out.status,1);assert.match(out.stderr,/8 MiB/);
    assert.equal(out.stdout,'');assert.deepEqual(fs.readdirSync(path.join(f.root,'exports')),[]);
});
test('Clean standalone candidate exports Unicode only for standard-policy scan and remains pristine',async t=>{
    const f=fixture(t,'photos/Zoë – 文書.png'),builder=require('../bin/tng-release-builder.js');
    const root=path.resolve(__dirname,'..'), candidate=builder.buildCandidate(root);
    t.after(()=>fs.rmSync(candidate,{recursive:true,force:true}));
    const cli=path.join(candidate,'bin/tng-binary-review.js');
    assert.equal(exportCLI(f,cli).status,1);
    for(const name of ['manifest.json','risk-progress.json']){
        const file=path.join(f.dir,name),value=JSON.parse(fs.readFileSync(file,'utf8'));
        value.distribution_policy='tng-standard-v1';value.map_profile='HKL';fs.writeFileSync(file,JSON.stringify(value)+'\n');
    }
    assert.equal(exportCLI(f,cli).status,1);
    for(const name of ['manifest.json','risk-progress.json']){
        const file=path.join(f.dir,name),value=JSON.parse(fs.readFileSync(file,'utf8'));
        value.map_profile='standard';fs.writeFileSync(file,JSON.stringify(value)+'\n');
    }
    const ok=exportCLI(f,cli);assert.equal(ok.status,0,ok.stderr);
    const report=JSON.parse(fs.readFileSync(ok.stdout.trim(),'utf8'));
    assert.ok(report.rows.some(r=>r.path===f.relative));assert.equal(report.original_findings,2);
    assert.equal(builder.verifyCandidate(candidate,builder.loadLock(root)).files,46);
});
