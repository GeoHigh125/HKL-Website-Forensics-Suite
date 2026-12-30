'use strict';

const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const vm=require('node:vm');
const crypto=require('node:crypto');
const {spawnSync}=require('node:child_process');
const panel=require('../public/assets/js/binary-review-panel.js');
const verifier=require('../bin/tng-binary-review.js');
const builder=require('../bin/tng-release-builder.js');
const root=path.resolve(__dirname,'..');
const id='HKL-TNG-20261230-100000-aaaaaaaaaa';
const levels=['critical','high','medium','low'];
const bands=['priority-review','context-review','regular-review'];
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
const copy=o=>JSON.parse(JSON.stringify(o));

function row(i,opts={}) {
    return {number:i,original_record_number:i,path:'photos/voorbeeld-'+i+'.png',original_severity:'high',
        original_score:100,original_confidence:85,manual_review_required:true,review_band:'priority-review',
        reason_codes:['trailing-data'],format:'jpeg',trailing_bytes:12,
        trailing_evidence:{status:'unidentified-data',bytes:12},binary_original_number:i,
        current_structure:'jpeg-segment-scan-bounds',current_verification_status:'inspected',
        current_decode_status:'not-performed',...opts};
}
const context={
    review_band:'context-review',reason_codes:['bounded-png-context-supported','short-marker-evidence-only','original-risk-retained'],
    format:'png',trailing_bytes:0,trailing_evidence:{status:'absent',bytes:0},
    current_structure:'png-chunk-crc-bounds',current_decode_status:'filtered-rows-verified'
};
const regular={
    original_severity:'low',original_score:25,original_confidence:30,
    review_band:'regular-review',reason_codes:['non-binary-original-review'],
    format:null,trailing_bytes:null,trailing_evidence:null,binary_original_number:null,
    current_structure:null,current_verification_status:'not-selected-or-not-verified',current_decode_status:null
};
function fixture(rows=[row(1,{path:'photos/<tag> & é.png'}),row(2,context),row(3,regular)]) {
    // Independent generation of all counters, original-file binding and row
    // projection from synthetic records, not imported report conclusions.
    const empty=keys=>Object.fromEntries(keys.map(k=>[k,0]));
    let tally=empty(levels),byBand=empty(bands),matrix=Object.fromEntries(bands.map(b=>[b,empty(levels)]));
    const reasons={},trailers={};
    for(const r of rows){
        ++tally[r.original_severity];++byBand[r.review_band];++matrix[r.review_band][r.original_severity];
        for(const reason of r.reason_codes)reasons[reason]=(reasons[reason]??0)+1;
        if(r.trailing_bytes>0)trailers[r.trailing_evidence.status]=(trailers[r.trailing_evidence.status]??0)+1;
    }
    const original=rows.slice().sort((a,b)=>a.original_record_number-b.original_record_number);
    const raw=original.map(r=>JSON.stringify({path:r.path,severity:r.original_severity,score:r.original_score,confidence:r.original_confidence})+'\n').join('');
    const projection=original.map(r=>JSON.stringify([r.path,r.original_severity,r.original_score,r.original_confidence])+'\n').join('');
    const reference={schema:'hkl-tng-review-reference-v1',scan_id:id,scan_version:'15.0.4',
        detection_revision:'binary-context-4b',original_tally:tally,original_findings:rows.length,
        findings_sha256:sha(raw),inventory_sha256:sha('fixture inventory'),rows_sha256:sha(projection)};
    const binary=rows.filter(r=>r.current_verification_status==='inspected').length;
    const report={schema:'hkl-tng-binary-review-v1',scan_id:id,scan_version:'15.0.4',detection_revision:'binary-context-4b',
        original_tally:copy(tally),original_findings:rows.length,original_scores_changed:0,findings_removed:0,
        reference:{schema:reference.schema,findings_sha256:reference.findings_sha256,inventory_sha256:reference.inventory_sha256},
        summary:{by_review_band:byBand,by_original_severity_and_review_band:matrix,reason_counts:reasons,
            trailing_evidence_types:trailers,selected_binary:binary,inspected_binary:binary,incomplete_binary:0},
        rows:copy(rows)};
    return {report,reference};
}
async function valid(f) {return panel.validate(f.report,f.reference,id);}
async function rejects(change) {const f=fixture();change(f);await assert.rejects(valid(f));}
test('Exact reference, row projection and counts import without changing original scores',async()=>{
    const f=fixture(),before=copy(f.report);
    const result=await valid(f);
    assert.deepEqual(result.counts,{'priority-review':1,'context-review':1,'regular-review':1});
    assert.equal(result.matrix['context-review'].high,1);assert.deepEqual(f.report,before);
    assert.equal(result.rows[1].original_score,100);
});
test('Empty actual report is represented as zero only with matching reference',async()=>{
    const f=fixture([]);
    assert.equal((await valid(f)).rows.length,0);
    f.reference.original_findings=1;await assert.rejects(valid(f));
});
test('Wrong scan ID, version or detection revision rejects import',async()=>{
    await rejects(f=>{f.report.scan_id='other';});
    await rejects(f=>{f.report.scan_version='15.0.5';});
    await rejects(f=>{f.report.detection_revision='other';});
});
test('Old 4d detail report without full reference is rejected',async()=>rejects(f=>{delete f.report.reference;}));
test('Aggregate-only review cannot be mistaken for an empty detail report',async()=>rejects(f=>{delete f.report.rows;}));
test('Incorrect original file hash or inventory hash rejected',async()=>{
    await rejects(f=>{f.report.reference.findings_sha256=sha('other');});
    await rejects(f=>{f.report.reference.inventory_sha256=sha('other');});
});
test('Changed path, score, confidence rejected even with unchanged report hash',async()=>{
    await rejects(f=>{f.report.rows[0].path='photos/different.png';});
    await rejects(f=>{f.report.rows[0].original_score=25;});
    await rejects(f=>{f.report.rows[0].original_confidence=0;});
});
test('Report order by review band may differ from original file order',async()=>{
    const rows=[row(2,{...context,number:1}),row(1,{number:2})];
    const f=fixture(rows);assert.equal((await valid(f)).rows.length,2);
});
test('Duplicate paths and original row numbers, missing rows, incorrect tally rejected',async()=>{
    await rejects(f=>{f.report.rows[1].path=f.report.rows[0].path;});
    await rejects(f=>{f.report.rows[1].original_record_number=1;});
    await rejects(f=>{f.report.rows.pop();});
    await rejects(f=>{f.report.original_tally.high=1;});
});
test('Incorrect review counts, matrix, reason counts or coverage rejected',async()=>{
    await rejects(f=>{f.report.summary.by_review_band['priority-review']=0;});
    await rejects(f=>{f.report.summary.by_original_severity_and_review_band['context-review'].high=0;});
    await rejects(f=>{f.report.summary.reason_counts['trailing-data']=0;});
    await rejects(f=>{f.report.summary.inspected_binary=0;});
});
test('Reported removal or rescoring and unknown review band rejected',async()=>{
    await rejects(f=>{f.report.original_scores_changed=1;});
    await rejects(f=>{f.report.findings_removed=1;});
    await rejects(f=>{f.report.rows[0].review_band='safe';});
});
test('Original critical remains priority even with detected trailing data',async()=>{
    const f=fixture([row(1,{original_severity:'critical',reason_codes:['original-critical-protected']})]);
    assert.equal((await valid(f)).counts['priority-review'],1);
    const invalid=fixture([row(1,{...context,original_severity:'critical'})]);await assert.rejects(valid(invalid));
});
test('High finding cannot become regular and trailer cannot become context',async()=>{
    await assert.rejects(valid(fixture([row(1,{...regular,original_severity:'high'})])));
    await assert.rejects(valid(fixture([row(1,{...context,trailing_bytes:4,trailing_evidence:{status:'unidentified-data',bytes:4}})])));
});
test('Invalid paths or unknown reason codes are rejected',async()=>{
    await rejects(f=>{f.report.rows[0].path='../outside.png';});
    await rejects(f=>{f.report.rows[0].reason_codes=['unknown'];});
    await rejects(f=>{f.report.rows[0].manual_review_required=false;});
});
function mock(lang='nl'){
    const section=make('section');
    function make(tag){
        return {tag,children:[],textContent:'',value:'',hidden:false,disabled:false,events:{},
            appendChild(n){this.children.push(n);return n;},replaceChildren(){this.children=[];},
            setAttribute(k,v){this[k]=v;},addEventListener(k,fn){this.events[k]=fn;},
            set innerHTML(_){assert.fail('Untrusted HTML sink');}};
    }
    const doc={documentElement:{lang},getElementById(k){return k==='binary-review-section'?section:null;},createElement:make};
    const walk=n=>[n,...n.children.flatMap(walk)],texts=()=>walk(section).filter(n=>!n.hidden).map(n=>n.textContent).join(' ');
    return {doc,section,walk:()=>walk(section),texts};
}
function localFile(report){
    const data=new TextEncoder().encode(JSON.stringify(report));
    return {size:data.byteLength,arrayBuffer:async()=>data.buffer};
}
test('Browser import makes exactly a local reference request, renders literal text and preserves original score',async()=>{
    const f=fixture(),m=mock(),calls=[];
    const ui=panel.mount(m.doc,{async call(action,payload){calls.push([action,payload]);return {success:true,scan_id:id,reference:f.reference};}});
    assert.equal(m.section.hidden,true);
    ui.reset(id);assert.equal(m.section.hidden,false);
    assert.equal(await ui.importFile(localFile(f.report)),true);
    assert.deepEqual(calls,[['review-reference',{scan_id:id}]]);
    assert.match(m.texts(),/Prioriteitscontrole/);assert.match(m.texts(),/Contextcontrole/);
    assert.match(m.texts(),/photos\/<tag> & é\.png/);
    assert.match(m.texts(),/Hoog \/ 100/);assert.match(m.texts(),/Extra gegevens: 12/);
    assert.match(m.texts(),/original|oorspronkelijke/i);
});
test('English UI and paging keep all findings represented',async()=>{
    const rows=Array.from({length:27},(_,i)=>row(i+1));
    const f=fixture(rows),m=mock('en'),ui=panel.mount(m.doc,{async call(){return {success:true,scan_id:id,reference:f.reference};}});
    ui.reset(id);assert.equal(await ui.importFile(localFile(f.report)),true);
    assert.match(m.texts(),/Review items 1–25 of 27/);
    const next=m.walk().find(n=>n.tag==='button'&&n.textContent==='Next');
    next.events.click();assert.match(m.texts(),/Review items 26–27 of 27/);
    const sel=m.walk().find(n=>n.id==='binary-review-filter');
    sel.value='context-review';sel.events.change();assert.match(m.texts(),/No rows in this review filter/);
});
test('Invalid import clears old review and never reports successful zero findings',async()=>{
    const f=fixture(),m=mock(),ui=panel.mount(m.doc,{async call(){return {success:true,scan_id:id,reference:f.reference};}});
    ui.reset(id);await ui.importFile(localFile(f.report));
    const invalid=copy(f.report);invalid.original_findings=0;
    assert.equal(await ui.importFile(localFile(invalid)),false);
    assert.match(m.texts(),/Rapport niet geladen/);assert.doesNotMatch(m.texts(),/photos\/<tag>/);
});
test('New scan during async import cannot receive stale data, clear removes rows',async()=>{
    const f=fixture(),m=mock();
    let release,requestStarted;
    const started=new Promise(resolve=>{requestStarted=resolve;});
    const ui=panel.mount(m.doc,{async call(){requestStarted();return new Promise(resolve=>{release=resolve;});}});
    ui.reset(id);
    const pending=ui.importFile(localFile(f.report));await started;
    ui.reset('different-scan');release({success:true,scan_id:id,reference:f.reference});
    assert.equal(await pending,false);assert.doesNotMatch(m.texts(),/photos\/<tag>/);
    assert.match(m.texts(),/Geen aanvullend rapport geladen/);
    ui.reset();assert.equal(m.section.hidden,true);
});
test('Oversized and invalid-UTF8 input stopped before any API call',async()=>{
    const m=mock(),ui=panel.mount(m.doc,{async call(){assert.fail('Unexpected API request');}});
    ui.reset(id);
    assert.equal(await ui.importFile({size:8*1024*1024+1,arrayBuffer:async()=>assert.fail('Should not read')}),false);
    assert.equal(await ui.importFile({size:1,arrayBuffer:async()=>Uint8Array.of(255).buffer}),false);
});
test('No panel on other platforms and no API call without explicit import',()=>{
    assert.equal(panel.mount({getElementById:()=>null},null),null);
    const m=mock(),ui=panel.mount(m.doc,{async call(){assert.fail('Unexpected API request');}});
    ui.reset(id);
});
test('Both variants wire reset and local section; router only serves explicit panel asset',()=>{
    const standalone='distribution/tng/standalone/';
    for(const [php,js] of [['public/tng.php','public/assets/js/tng-dashboard.js'],
        [standalone+'public/index.php',standalone+'public/assets/js/standalone-dashboard.js']]){
        const markup=fs.readFileSync(path.join(root,php),'utf8'),code=fs.readFileSync(path.join(root,js),'utf8');
        assert.match(markup,/id="binary-review-section" hidden/);
        assert.ok(markup.indexOf('binary-review-panel.js')<markup.indexOf(path.basename(js)));
        assert.match(code,/HKLBinaryReview\?\.mount\(doc, api\)/);
        assert.match(code,/binaryReview\?\.reset\(\)/);
        assert.match(code,/binaryReview\?\.reset\(id\)/);
    }
    assert.match(fs.readFileSync(path.join(root,standalone,'bin/standalone-router.php'),'utf8'),/'\/assets\/js\/binary-review-panel.js' => 'text\/javascript'/);
});
test('Candidate contains exact shared panel and optional diagnostics, isolated policy, no tests',t=>{
    const dir=builder.buildCandidate(root);t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
    assert.equal(builder.verifyCandidate(dir,builder.loadLock(root)).files,46);
    for(const name of ['bin/tng-binary-review.js','bin/tng-binary-verify.js','public/assets/js/binary-review-panel.js']){
        assert.deepEqual(fs.readFileSync(path.join(dir,name)),fs.readFileSync(path.join(root,name)));
    }
    assert.equal(require(path.join(dir,'bin/tng-review-policy.js')).standardOnly,true);
    assert.equal(require(path.join(root,'bin/tng-review-policy.js')).standardOnly,false);
    assert.equal(fs.existsSync(path.join(dir,'tests')),false);
});

test('UTF-8 international filenames and preserved BOM compatibility validate without normalization',async()=>{
    const f=fixture([row(1,{path:'photos/José – Łódź 文書 😀 e\u0301.png'})]),m=mock();
    const ui=panel.mount(m.doc,{async call(){return {success:true,scan_id:id,reference:f.reference};}});
    ui.reset(id);
    for(const prefix of ['', '\uFEFF']){
        const data=new TextEncoder().encode(prefix+JSON.stringify(f.report));
        assert.equal(await ui.importFile({size:data.byteLength,arrayBuffer:async()=>data.buffer}),true);
        assert.match(m.texts(),/José – Łódź 文書 😀 e\u0301/);
    }
});
test('Valid UTF-8 but corrupted filename has actionable row-hash diagnostic, no relaxed matching',async()=>{
    const f=fixture([row(1,{path:'photos/José.png'})]),m=mock();
    const ui=panel.mount(m.doc,{async call(){return {success:true,scan_id:id,reference:f.reference};}});
    ui.reset(id);assert.equal(await ui.importFile(localFile(f.report)),true);
    f.report.rows[0].path='photos/JosÃ©.png';
    await assert.rejects(valid(f),{code:'row-hash'});
    assert.equal(await ui.importFile(localFile(f.report)),false);
    assert.match(m.texts(),/Rijhash|rijhash/);
    assert.match(m.texts(),/opdracht export/);
    assert.doesNotMatch(m.texts(),/JosÃ©|José/);
});
test('Local file, limits, encoding, JSON and wrong scan have distinct diagnostics before API request',async()=>{
    const f=fixture(),m=mock(),ui=panel.mount(m.doc,{async call(){assert.fail('Unexpected API request');}});
    ui.reset(id);
    for(const [input,code] of [
        [{size:1,arrayBuffer:async()=>{throw new Error('PRIVATE PATH');}},'file-read'],
        [{size:8*1024*1024+1,arrayBuffer:async()=>assert.fail('Should not read')},'file-limit'],
        [{size:1,arrayBuffer:async()=>Uint8Array.of(255).buffer},'utf8'],
        [{size:1,arrayBuffer:async()=>Uint8Array.of(123).buffer},'json'],
        [localFile({...f.report,rows:undefined}),'detail-required'],
        [localFile({...f.report,scan_id:'other'}),'wrong-scan'],
        [localFile({...f.report,rows:Array(10001).fill(null)}),'row-limit']
    ]){
        assert.equal(await ui.importFile(input),false);
        assert.ok(m.texts().includes('['+code+']'),m.texts());
        assert.doesNotMatch(m.texts(),/PRIVATE PATH/);
    }
});
test('Reference, row layout, counts and coverage are distinct errors, with no sensitive values',async()=>{
    const checks=[
        ['reference-mismatch',f=>{f.report.reference.findings_sha256=sha('other');}],
        ['row-count',f=>{f.report.rows.pop();}],
        ['row-layout',f=>{f.report.rows[1].path=f.report.rows[0].path;}],
        ['counts',f=>{f.report.summary.by_review_band['priority-review']=0;}],
        ['coverage',f=>{f.report.summary.inspected_binary=0;}],
        ['review-evidence',f=>{f.report.rows[1].current_structure='unconfirmed';}],
        ['reference-unavailable',f=>{delete f.reference.rows_sha256;}]
    ];
    for(const [code,mutate] of checks){
        const f=fixture();mutate(f);
        await assert.rejects(valid(f),{code});
    }
});
test('English offline reference error offers local restart, not server exception text',async()=>{
    const f=fixture(),m=mock('en'),ui=panel.mount(m.doc,{async call(){throw new Error('PRIVATE SERVER PATH');}});
    ui.reset(id);assert.equal(await ui.importFile(localFile(f.report)),false);
    assert.match(m.texts(),/Report not loaded: The local server could not provide the scan reference/);
    assert.match(m.texts(),/\[reference-unavailable\]/);assert.doesNotMatch(m.texts(),/PRIVATE SERVER PATH/);
});
test('SHA-256 unavailable or rejected produces a crypto error, not a row mismatch',async()=>{
    const f=fixture();
    await assert.rejects(panel.validate(f.report,f.reference,id,null),{code:'crypto'});
    await assert.rejects(panel.validate(f.report,f.reference,id,{async digest(){throw new Error('unavailable');}}),{code:'crypto'});
});
