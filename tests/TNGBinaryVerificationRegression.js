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

// All examples are small, original bytes. No executable payloads, commands,
// external input processing or original media. Test files are not executed.
const magic=Buffer.from([137,80,78,71,13,10,26,10]);
const b=s=>Buffer.from(s,'latin1');
const short=b('<?x');
const full=b('<?php ');
const pngChunk=(type,data)=>{
    const len=Buffer.alloc(4),crc=Buffer.alloc(4);
    len.writeUInt32BE(data.length);crc.writeUInt32BE(v.crc32(Buffer.concat([b(type),data])));
    return Buffer.concat([len,b(type),data,crc]);
};
function png(pixels=b('abc'),options={}) {
    const header=Buffer.alloc(13);
    header.writeUInt32BE(options.width??pixels.length,0);header.writeUInt32BE(options.height??1,4);
    header[8]=8;header[9]=0;header[12]=options.interlace??0;
    const filtered=options.filtered??Buffer.concat([Buffer.from([0]),pixels]);
    const compressed=options.compressed??zlib.deflateSync(filtered,{level:0});
    const chunks=[magic,pngChunk('IHDR',header)];
    if(options.metadata) chunks.push(pngChunk('tEXt',options.metadata));
    if(options.split) {
        const at=Math.floor(compressed.length/2);
        chunks.push(pngChunk('IDAT',compressed.subarray(0,at)),pngChunk('IDAT',compressed.subarray(at)));
    } else chunks.push(pngChunk('IDAT',compressed));
    chunks.push(pngChunk('IEND',Buffer.alloc(0)));
    if(options.trailer) chunks.push(options.trailer);
    return Buffer.concat(chunks);
}
function segment(code,data) {
    const header=Buffer.alloc(4);header[0]=255;header[1]=code;header.writeUInt16BE(data.length+2,2);
    return Buffer.concat([header,data]);
}
function jpeg(data=b('abc'), metadata=null,trailer=null) {
    const chunks=[Buffer.from([255,216])];
    if(metadata) chunks.push(segment(0xe1,metadata));
    chunks.push(segment(0xc0,Buffer.from([8,0,1,0,1,1,1,0x11,0])),
        segment(0xda,Buffer.from([1,1,0,0,0x3f,0])),data,Buffer.from([255,217]));
    if(trailer) chunks.push(trailer);
    return Buffer.concat(chunks);
}
function pdf(data=b('abc'),indirect=false) {
    const body=Buffer.concat([b('%PDF-1.4\n1 0 obj\n<< /Length '+(indirect?'2 0 R':data.length)+' /Filter /FlateDecode >>\nstream\n'),data,b('\nendstream\nendobj\n')]);
    return Buffer.concat([body,b('xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 >>\nstartxref\n'+body.length+'\n%%EOF\n')]);
}
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
function fixture(t) {
    const root=fs.mkdtempSync(path.join(os.tmpdir(),'hkl-verification-test-'));
    t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
    const source=path.join(root,'backup');fs.mkdirSync(source);
    function write(relative,data) {
        const file=path.join(source,relative);
        fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,data);
    }
    function scan(id,records,findings) {
        const dir=path.join(root,id);fs.mkdirSync(dir);
        const inventory=Buffer.from(records.map(row=>JSON.stringify(typeof row==='string'?{relative_path:row,status:'processed'}:row)+'\n').join(''));
        const risk=Buffer.from(findings.map(row=>JSON.stringify(row)+'\n').join(''));
        const m={scan_id:id,platform:'TNG',version:'15.0.4',root_path:fs.realpathSync(source),
            inventory_kind:'tng-path-inventory-v1',map_profile:'standard',include_hkl_iocs:false,
            inventory_bytes:inventory.length,inventory_sha256:sha(inventory),total_files:records.length};
        const levels={critical:0,high:0,medium:0,low:0};
        for(const row of findings) ++levels[row.severity];
        const p={scan_id:id,platform:'TNG',inventory_kind:m.inventory_kind,status:'completed',total_files:records.length,processed_files:records.length};
        const r={schema:'tng-risk-checkpoint-v1',scan_id:id,platform:'TNG',version:m.version,map_profile:m.map_profile,
            include_hkl_iocs:false,detection_revision:'binary-context-4b',status:'completed',phase:'completed',
            inventory_sha256:m.inventory_sha256,total_records:records.length,processed_records:records.length,
            inventory_offset:inventory.length,findings_bytes:risk.length,findings:findings.length,...levels};
        for(const [name,value] of Object.entries({'manifest.json':m,'progress.json':p,'risk-progress.json':r}))
            fs.writeFileSync(path.join(dir,name),JSON.stringify(value)+'\n');
        fs.writeFileSync(path.join(dir,'inventory.jsonl'),inventory);
        fs.writeFileSync(path.join(dir,'findings.jsonl'),risk);
        return dir;
    }
    return {root,source,write,scan};
}
const row=(p,extra={})=>({path:p,severity:'high',score:100,binary_format:'png',binary_marker_quality:'credible',...extra});

test('CRC32 known-answer check',()=>assert.equal(v.crc32(b('123456789')),0xcbf43926));
test('PNG full chunk and filtered-row verification, stored zlib bytes with accidental pair',()=>{
    const bytes=png(short,{split:true}), r=v.inspectBuffer(bytes,'png',bytes.indexOf(short));
    assert.equal(r.structure,'png-chunk-crc-bounds');assert.equal(r.decode.status,'filtered-rows-verified');
    assert.equal(r.decode.raw_opening_pairs_in_filtered_rows,1);assert.equal(r.reported.region,'png-idat');
    assert.equal(r.trailing_bytes,0);assert.equal(r.raw.full_php_tags,0);
});
test('PNG CRC error is not verified',()=>{
    const bytes=png();bytes[29]^=1;
    assert.equal(v.inspectBuffer(bytes).structure,'unconfirmed');
});
test('PNG invalid zlib with correct container CRC remains unconfirmed at decode level',()=>{
    const r=v.inspectBuffer(png(b('abc'),{compressed:b('not a zlib stream')}));
    assert.equal(r.structure,'png-chunk-crc-bounds');assert.equal(r.decode.status,'not-confirmed');
});
test('PNG wrong filter is not verified',()=>{
    const r=v.inspectBuffer(png(b('abc'),{filtered:Buffer.from([5,1,2,3])}));
    assert.equal(r.decode.status,'not-confirmed');
});
test('PNG filtered row count mismatch is not verified',()=>{
    assert.equal(v.inspectBuffer(png(b('abc'),{height:2})).decode.status,'not-confirmed');
});
test('PNG additional bytes inside zlib data are not accepted as complete',()=>{
    const compressed=Buffer.concat([zlib.deflateSync(Buffer.from([0,1,2,3])),b('extra')]);
    assert.equal(v.inspectBuffer(png(b('abc'),{compressed})).decode.status,'not-confirmed');
});
test('PNG inflation budget avoids large dimensions',()=>{
    assert.equal(v.inspectBuffer(png(b('abc'),{width:100000000,height:2})).decode.status,'not-checked');
});
test('PNG Adam7 1x1 has one filter row',()=>{
    assert.equal(v.inspectBuffer(png(b('x'),{interlace:1})).decode.status,'filtered-rows-verified');
});
test('PNG metadata full marker is separate from IDAT, no source text exposed',()=>{
    const bytes=png(b('abc'),{metadata:Buffer.concat([b('Title\x00'),full])});
    const r=v.inspectBuffer(bytes,'png',bytes.indexOf(full));
    assert.equal(r.reported.region,'png-other-chunk');assert.equal(r.raw.full_php_tags,1);
    assert.equal(r.full_tag_regions['png-other-chunk'],1);assert.equal(r.decode.raw_opening_pairs_in_filtered_rows,0);
    assert.equal(JSON.stringify(r).includes(full.toString()),false);
});
test('PNG trailer tracked even after valid CRC and rows',()=>{
    const bytes=png(b('abc'),{trailer:full});const r=v.inspectBuffer(bytes,'png',bytes.indexOf(full));
    assert.equal(r.trailing_bytes,full.length);assert.equal(r.trailing_full_php_tags,1);
    assert.equal(r.reported.region,'trailing-data');
});
test('JPEG metadata and entropy scan bytes are separated',()=>{
    const bytes=jpeg(short,full);const r=v.inspectBuffer(bytes,'jpeg',bytes.lastIndexOf(short));
    assert.equal(r.structure,'jpeg-segment-scan-bounds');assert.equal(r.reported.region,'jpeg-scan');
    assert.equal(r.marker_regions['jpeg-app'],1);assert.equal(r.full_tag_regions['jpeg-app'],1);
    assert.equal(r.decode.status,'not-performed');
});
test('JPEG stuffed and restart bytes preserve scan boundaries',()=>{
    const bytes=jpeg(Buffer.concat([Buffer.from([255,0,255,208]),short]));
    assert.equal(v.inspectBuffer(bytes,'jpeg',bytes.indexOf(short)).reported.region,'jpeg-scan');
});
test('JPEG trailer detected separately from internal marker',()=>{
    const bytes=jpeg(short,null,full),r=v.inspectBuffer(bytes,'jpeg',bytes.indexOf(short));
    assert.equal(r.trailing_bytes,full.length);assert.equal(r.trailing_full_php_tags,1);
    assert.equal(r.reported.region,'jpeg-scan');
});
test('JPEG truncated EOI remains unconfirmed',()=>{
    const bytes=jpeg(short);assert.equal(v.inspectBuffer(bytes.subarray(0,-2)).structure,'unconfirmed');
});
test('PDF classical simple direct stream boundary, no full decoding claim',()=>{
    const bytes=pdf(short),r=v.inspectBuffer(bytes,'pdf',bytes.indexOf(short));
    assert.equal(r.structure,'pdf-limited-classic-stream-bounds');
    assert.equal(r.reported.region,'pdf-simple-filtered-stream');assert.equal(r.decode.status,'not-performed');
});
test('PDF indirect stream length stays unconfirmed',()=>assert.equal(v.inspectBuffer(pdf(short,true)).structure,'unconfirmed'));
test('Wrong extension and reported offset are shown separately',()=>{
    const r=v.inspectBuffer(png(),'jpeg',99);
    assert.equal(r.format_matches,false);assert.equal(r.reported.present,false);
});
test('XML marker counted separately from full PHP and short markers',()=>{
    const bytes=Buffer.concat([b('<?xml '),full,short,b('<?=')]);
    const r=v.inspectBuffer(bytes);
    assert.deepEqual([r.raw.pairs,r.raw.xml_tags,r.raw.full_php_tags,r.raw.echo_tags,r.raw.other_short_pairs],[4,1,1,1,1]);
});
test('High volume short byte pairs shows bounded location count without claiming completeness',()=>{
    const r=v.inspectBuffer(Buffer.from('<?'.repeat(v.LIMITS.markers+1)));
    assert.equal(r.raw.pairs,v.LIMITS.markers+1);assert.equal(r.marker_locations_complete,false);
});
test('Completed scanner report verifies all binary findings without path leakage or file changes',t=>{
    const f=fixture(t), bytes=png(short,{trailer:full}), p='media/PRIVATE_NAME.png';f.write(p,bytes);
    f.write('admin.php',b('fixed harmless text'));
    const scan=f.scan('HKL-TNG-fixture',['admin.php',p],[row(p,{binary_marker_offset:bytes.indexOf(short),indicators:['PHP-backtick-uitvoering aangetroffen']}),row('admin.php',{binary_format:null})]);
    const snapshot=Object.fromEntries(fs.readdirSync(scan).map(x=>[x,fs.readFileSync(path.join(scan,x))]));
    const out=v.verify(scan,f.source);
    assert.equal(out.original_findings,2);assert.equal(out.summary.selected,1);assert.equal(out.summary.inspected,1);
    assert.equal(out.summary.files_with_trailing_data,1);assert.equal(out.summary.priority_evidence.files_with_trailing_data,1);
    assert.equal(out.summary.priority_evidence.inspected,1);assert.equal(out.summary.not_selected_by_severity.high,1);
    assert.equal(out.summary.reported_backtick_by_region['png-idat'],1);
    assert.equal(JSON.stringify(out).includes('PRIVATE_NAME'),false);assert.equal(out.rows,undefined);
    assert.equal(v.verify(scan,f.source,true).rows[0].path,p);
    for(const [name,data] of Object.entries(snapshot)) assert.deepEqual(fs.readFileSync(path.join(scan,name)),data);
    assert.deepEqual(fs.readFileSync(path.join(f.source,p)),bytes);
    assert.deepEqual(fs.readdirSync(scan).sort(),Object.keys(snapshot).sort());
});
test('Missing source candidate produces incomplete evidence, not clean verdict',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-missing',['missing.png'],[row('missing.png')]);
    const r=v.verify(scan,f.source,true);
    assert.equal(r.summary.incomplete,1);assert.equal(r.rows[0].status,'incomplete');
});
test('Source file above size bound is not silently sampled',t=>{
    const f=fixture(t);f.write('large.png',b('x'));fs.truncateSync(path.join(f.source,'large.png'),v.LIMITS.file+1);
    const scan=f.scan('HKL-TNG-large',['large.png'],[row('large.png')]);
    const r=v.verify(scan,f.source,true);
    assert.equal(r.summary.incomplete,1);assert.equal(r.rows[0].reason,'file-or-total-byte-budget');
});
test('Source root must explicitly match the scan',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-root',[],[]),other=path.join(f.root,'other');fs.mkdirSync(other);
    assert.throws(()=>v.verify(scan,other),/komt niet overeen/);
});
test('Changed inventory hash is rejected',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-hash',['x.png'],[]);
    fs.appendFileSync(path.join(scan,'inventory.jsonl'),' ');
    assert.throws(()=>v.verify(scan,f.source),/Inventarishash/);
});
test('Uncommitted finding tail is rejected without changing report',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-tail',['x.png'],[row('x.png')]);
    const file=path.join(scan,'findings.jsonl');fs.appendFileSync(file,'extra');
    const before=fs.readFileSync(file);
    assert.throws(()=>v.verify(scan,f.source),/Rapportlengte/);assert.deepEqual(fs.readFileSync(file),before);
});
test('Unfinished checkpoint is rejected',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-running',[],[]);
    const file=path.join(scan,'risk-progress.json'),r=JSON.parse(fs.readFileSync(file));r.status='running';fs.writeFileSync(file,JSON.stringify(r));
    assert.throws(()=>v.verify(scan,f.source),/afgeronde/);
});
test('Finding path traversal refused before source read',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-traversal',['../private.png'],[row('../private.png')]);
    assert.throws(()=>v.verify(scan,f.source),/padsegment/);
});
test('Symbolic source alias is not followed',t=>{
    const f=fixture(t);const target=path.join(f.root,'outside.png');fs.writeFileSync(target,png());
    try{fs.symlinkSync(target,path.join(f.source,'alias.png'),'file');}
    catch(e){if(['EPERM','EACCES','ENOTSUP','ENOSYS'].includes(e.code))return t.skip('Symbolische links niet beschikbaar.');throw e;}
    const r=v.verify(f.scan('HKL-TNG-link',['alias.png'],[row('alias.png')]),f.source,true);
    assert.equal(r.summary.incomplete,1);
});
test('Inventory comparison counts additions and shows paths only when requested',t=>{
    const f=fixture(t),a=f.scan('HKL-TNG-a',['old.png','same.jpg'],[]),
        c=f.scan('HKL-TNG-c',['same.jpg','new.png','private.pdf'],[]);
    const r=v.compare(a,c);assert.equal(r.added_count,2);assert.equal(r.removed_count,1);
    assert.equal(r.added,undefined);assert.deepEqual(v.compare(a,c,true).added,['new.png','private.pdf']);
});
test('CLI reports no absolute paths and has no publishing action',t=>{
    const f=fixture(t),scan=f.scan('HKL-TNG-cli',[],[]);
    const bin=path.resolve(__dirname,'../bin/tng-binary-verify.js');
    const ok=spawnSync(process.execPath,[bin,'verify',scan,f.source],{encoding:'utf8'});
    assert.equal(ok.status,0,ok.stderr);assert.equal(JSON.parse(ok.stdout).summary.selected,0);
    assert.equal(ok.stdout.includes(f.root),false);
    const bad=spawnSync(process.execPath,[bin,'publish'],{encoding:'utf8'});
    assert.equal(bad.status,1);
});
