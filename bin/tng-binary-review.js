'use strict';

/**
 * Commit 0003e-4d: supplementary evidence-based review queue.
 * Original severity, score, confidence and all report rows are preserved.
 * No threat verdict, no scanner modification, no source modification.
 */
const verifier=require('./tng-binary-verify.js');
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {randomUUID}=require('node:crypto');
const EXPORT_LIMIT=8*1024*1024;
const EXPORT_ROWS=10000;
const LEVELS=['critical','high','medium','low'];
const BANDS=['priority-review','context-review','regular-review'];
const MARKER='tng-php-marker-nonphp-name';
const PHP='php-patterns';
const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
const int=n=>Number.isSafeInteger(n)&&n>=0;
const unique=items=>[...new Set(items)];
const equalSet=(a,b)=>a.length===b.length && unique(a).length===a.length && a.every(x=>b.includes(x));
const inc=(o,k)=>{o[k]=(own(o,k)?o[k]:0)+1;};

// Only these exact, already-existing descriptive indicators are treated as
// standalone weak marker evidence. Unknown labels never get a lower queue.
const SHORT_LABELS=new Set([
    'Mogelijke korte PHP-openingstag buiten de geanalyseerde PHP-code; handmatige controle nodig',
    'Onbevestigde korte PHP-tag in begrensde binaire gegevens; handmatige controle nodig',
]);
const LOCATION_LABEL='PHP-bestand bevindt zich in een mogelijke risicolocatie';

function selected(row){
    return ['png','jpeg','pdf'].includes(row.binary_format)
        || /\.(?:png|jpe?g|jpe|jfif|pdf)$/i.test(row.path);
}
function markerEvidence(row){
    if (!int(row.score)||!int(row.php_content_score)||!Array.isArray(row.evidence)||!Array.isArray(row.categories)||!Array.isArray(row.indicators)
        || !int(row.finding_count)||row.finding_count!==row.evidence.length
        || !row.categories.includes(MARKER)||row.categories.some(c=>![PHP,MARKER].includes(c))) return false;
    const categories=[], indicators=[];
    let markerCount=0, phpCount=0, seenShort=false;
    for(const entry of row.evidence){
        if(!entry||entry.path!==row.path||!Array.isArray(entry.indicators)||!entry.indicators.length
            || !LEVELS.includes(entry.severity)||entry.severity==='critical'||!int(entry.score)
            || entry.indicators.some(x=>typeof x!=='string')) return false;
        categories.push(entry.category); indicators.push(...entry.indicators);
        if(entry.category===PHP) {
            ++phpCount;
            // Do not infer safety from a numeric score or source name.
            // Every separate positive rule must be accounted for.
            if(entry.analysis_status!=='complete'||entry.score_basis!==PHP
                || !entry.indicators.every(label=>SHORT_LABELS.has(label)||label===LOCATION_LABEL)
                || !Array.isArray(entry.adjustments)||!entry.adjustments.length
                || entry.adjustments.some(a=>!a||a.type!=='increase'||!int(a.points)
                    || a.points===0||!(SHORT_LABELS.has(a.label)||a.label===LOCATION_LABEL))
                || entry.adjustments.some(a=>a.points!==(a.label===LOCATION_LABEL?25:
                    a.label.startsWith('Onbevestigde')?10:35))
                || unique(entry.adjustments.map(a=>a.label)).length!==entry.adjustments.length
                || entry.adjustments.filter(a=>SHORT_LABELS.has(a.label)).length!==1
                || entry.score!==row.php_content_score
                || entry.adjustments.reduce((sum,a)=>sum+a.points,0)!==entry.score
                || !equalSet(unique(entry.adjustments.map(a=>a.label)),unique(entry.indicators))) return false;
            if(entry.indicators.some(label=>SHORT_LABELS.has(label))) seenShort=true;
        } else if(entry.category===MARKER) {
            ++markerCount;
            // These are descriptive metadata, not trusted evidence about
            // the source. Require an agreement with the stored fields and
            // independently reproduced marker before using them for review.
            const expected=['marker=php-opening-tag','probe_status='+row.probe_status,
                'marker_context='+row.marker_context,'marker_quality='+row.binary_marker_quality,
                'image_signature=png','binary_format=png','binary_structure=bounded-structure',
                'binary_marker_region=png-idat','binary_marker_offset='+row.binary_marker_offset];
            if(entry.score_basis!=='metadata'||!equalSet(entry.indicators,expected)
                || !((entry.severity==='high'&&entry.score===100)||(entry.severity==='low'&&entry.score===25))) return false;
        } else return false;
    }
    if(!equalSet(row.categories,unique(categories))||!equalSet(row.indicators,unique(indicators))
        || markerCount!==1||phpCount>1||row.score!==Math.max(...row.evidence.map(e=>e.score))) return false;
    // A standalone location hint is not a separate risk reason; require
    // short-tag evidence if a PHP-pattern row exists at all.
    return phpCount===0?row.php_content_score===0:seenShort;
}

function classify(row, detail){
    const high=['critical','high'].includes(row.severity);
    const reasons=[];
    const result=(band)=>({review_band:band,reason_codes:unique(reasons),
        original_severity:row.severity,original_score:int(row.score)?row.score:null,
        original_confidence:int(row.confidence)?row.confidence:null,manual_review_required:true});
    const unchanged=()=>result(high?'priority-review':'regular-review');
    if(row.severity==='critical'){
        reasons.push('original-critical-protected');return result('priority-review');
    }
    if(!selected(row)){
        reasons.push('non-binary-original-review');return unchanged();
    }
    // A read limit, missing verification or recorded coverage gap must not
    // be represented as a successful context assignment.
    if(!detail||detail.status!=='inspected'){
        reasons.push('binary-verification-incomplete');return result('priority-review');
    }
    // Assess exceptions independently; a row can have multiple reasons.
    if(detail.structure==='unconfirmed'||!detail.structure) reasons.push('structure-unconfirmed');
    if(detail.format_matches!==true) reasons.push('declared-format-unconfirmed-or-mismatch');
    if(detail.trailing_bytes!==0) reasons.push(detail.trailing_bytes>0?'trailing-data':'end-boundary-unconfirmed');
    if(detail.raw?.full_php_tags>0||detail.trailing_full_php_tags>0
        || detail.decode?.raw_full_tags_in_filtered_rows>0) reasons.push('full-php-tag-form');
    if(detail.raw?.echo_tags>0) reasons.push('echo-tag-form-review');
    if(detail.marker_locations_complete!==true) reasons.push('marker-location-budget');
    if(detail.reported?.present!==true) reasons.push('reported-marker-unconfirmed');
    if(row.php_status!=='complete'||row.analysis_status!=='complete'
        || !['sampled','full'].includes(row.probe_status)) reasons.push('original-analysis-incomplete-or-unconfirmed');
    if(detail.reported_backtick_alert===true||(Array.isArray(row.indicators)&&row.indicators.some(x=>typeof x==='string'&&/backtick/i.test(x))))
        reasons.push('original-backtick-alert-protected');
    // Preserve all exception rows in the first queue, irrespective of header
    // recognition or whether their original severity was low.
    if(reasons.length) return result('priority-review');
    if(detail.format!=='png'){
        reasons.push('structure-only-no-content-decoder');return unchanged();
    }
    if(detail.structure!=='png-chunk-crc-bounds'||detail.decode?.status!=='filtered-rows-verified'){
        reasons.push('png-row-verification-unconfirmed');return result('priority-review');
    }
    if(detail.decode.raw_opening_pairs_in_filtered_rows!==0){
        reasons.push('opening-pair-in-filtered-rows');return result('priority-review');
    }
    // Structural evidence alone does not remove any warning. Require that
    // the existing marker was independently reproduced in IDAT, with all
    // raw opening pairs mapped there; retain uncertain/independent evidence.
    if(row.binary_format!=='png'||row.binary_structure!=='bounded-structure'
        || !['credible','ambiguous'].includes(row.binary_marker_quality)
        || row.binary_marker_region!=='png-idat'||row.php_candidate_reason!=='marker'
        || row.image_signature!=='png'||!int(row.binary_marker_offset)
        || row.binary_marker_offset!==detail.reported.offset||detail.reported.region!=='png-idat'
        || detail.reported.kind!=='other_short_pairs'||!int(detail.raw?.pairs)||detail.raw.pairs<1
        || detail.raw.other_short_pairs!==detail.raw.pairs
        || detail.marker_regions?.['png-idat']!==detail.raw.pairs
        || Object.keys(detail.marker_regions).length!==1
        || !['unexpected','ambiguous-image-bytes'].includes(row.marker_context)
        || !markerEvidence(row)){
        reasons.push('independent-or-unclassified-original-evidence');return unchanged();
    }
    reasons.push('bounded-png-context-supported','short-marker-evidence-only','original-risk-retained');
    return result('context-review');
}

function review(scanPath, sourcePath, details=false, rowLimit=verifier.LIMITS.rows){
    // Always collect fresh, read-only verification from the original local
    // scan and explicit source. No imports of externally supplied calibration
    // results, no cached path-based exemptions and no original-report writes.
    const scan=verifier.loadScan(scanPath);
    if(scan.findings.length>rowLimit) throw new Error('Meer dan 10.000 bevindingen; geen dashboardexport gemaakt.');
    const verified=verifier.verify(scanPath,sourcePath,true);
    scan.snapshot();
    if(verified.scan_id!==scan.m.scan_id||verified.original_findings!==scan.findings.length)
        throw new Error('Verificatie behoort niet bij de oorspronkelijke scan.');
    const byPath=new Map(verified.rows.map(r=>[r.path,r]));
    const all=[], counts=Object.fromEntries(BANDS.map(b=>[b,0])),
        matrix=Object.fromEntries(BANDS.map(b=>[b,Object.fromEntries(LEVELS.map(l=>[l,0]))])),
        reasonCounts={}, trailerTypes={};
    for(const [index,row] of scan.findings.entries()){
        const detail=byPath.get(row.path);
        const decision=classify(row,detail);
        ++counts[decision.review_band];++matrix[decision.review_band][row.severity];
        for(const reason of decision.reason_codes) inc(reasonCounts,reason);
        if(detail?.trailing_bytes>0) inc(trailerTypes,detail.trailing_evidence?.status??'not-confirmed');
        // Keep all findings, including nonselected and over-budget rows.
        all.push({...decision,path:row.path,original_record_number:index+1,
            format:detail?.format??null,trailing_bytes:detail?.trailing_bytes??null,
            trailing_evidence:detail?.trailing_evidence??null,
            binary_original_number:detail?.number??null,
            current_structure:detail?.structure??null,
            current_verification_status:detail?.status??'not-selected-or-not-verified',
            current_decode_status:detail?.decode?.status??null});
    }
    all.sort((a,b)=>BANDS.indexOf(a.review_band)-BANDS.indexOf(b.review_band)
        || LEVELS.indexOf(a.original_severity)-LEVELS.indexOf(b.original_severity)
        || (b.original_score??-1)-(a.original_score??-1));
    scan.snapshot();
    const out={schema:'hkl-tng-binary-review-v1',scan_id:scan.m.scan_id,
        scan_version:scan.m.version,detection_revision:scan.r.detection_revision??null,
        original_tally:scan.tally,original_findings:all.length,
        original_scores_changed:0,findings_removed:0,
        summary:{by_review_band:counts,by_original_severity_and_review_band:matrix,reason_counts:reasonCounts,
            trailing_evidence_types:trailerTypes,selected_binary:verified.summary.selected,
            inspected_binary:verified.summary.inspected,incomplete_binary:verified.summary.incomplete},
        limitations:[
            'Supplementary manual-review queue only. Original severity, score, confidence and scan files stay unchanged.',
            'No safety verdict, no exclusion, no automatic remediation.',
            'Only fully read, structure/row-verified PNGs with weak marker-only evidence can receive context-review.',
            'All backtick alerts, critical findings, full or echo tags, trailing bytes and incomplete/exception evidence retain priority.',
            'JPEG structure is not entropy decoding; PDF checks are limited.',
            'Verification uses current source bytes; historical per-file hashes are unavailable.'
        ]};
    if(details) {
        // Bound to the exact original report, without disclosing source bytes.
        // The dashboard independently checks this reference and the full row
        // projection. It still treats the imported evidence as advisory.
        out.reference={schema:'hkl-tng-review-reference-v1',
            findings_sha256:scan.findings_sha256,inventory_sha256:scan.m.inventory_sha256};
        out.rows=all.map((r,i)=>({number:i+1,...r}));
    }
    return out;
}

// Export directly to a unique, private local temporary file. Native stdout
// encoding and PowerShell text pipelines cannot change the JSON bytes.
function exportReview(scanPath, sourcePath){
    const temp=os.tmpdir();
    if(!path.isAbsolute(temp)||(process.platform==='win32'&&!/^[A-Za-z]:[\\/]/.test(temp))
        ||temp.startsWith('//')||temp.startsWith('\\\\')) throw new Error('Lokale tijdelijke map vereist.');
    const parent=fs.realpathSync(temp);
    if(!fs.statSync(parent).isDirectory()
        ||(process.platform==='win32'&&!/^[A-Za-z]:[\\/]/.test(parent))
        ||parent.startsWith('//')) throw new Error('Lokale tijdelijke map vereist.');
    const inside=(root,target)=>{
        const rel=path.relative(root,target);
        return rel===''||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep));
    };
    for(const root of [scanPath,sourcePath,path.join(__dirname,'..')]){
        if(inside(fs.realpathSync(root),parent))
            throw new Error('Tijdelijke exportmap mag niet binnen scanopslag, bronmap of scanner liggen.');
    }
    const report=review(scanPath,sourcePath,true,EXPORT_ROWS);
    const bytes=Buffer.from(JSON.stringify(report,null,2)+'\n','utf8');
    if(bytes.length>EXPORT_LIMIT) throw new Error('Detailrapport groter dan 8 MiB; geen dashboardexport gemaakt.');
    const output=path.join(parent,'tng-binary-review-'+randomUUID()+'.json');
    // Exclusive create: never replace an existing report or follow a link.
    const fd=fs.openSync(output,'wx',0o600);
    try {
        try {
            fs.writeFileSync(fd,bytes);
            fs.fsyncSync(fd);
        } finally { fs.closeSync(fd); }
    } catch(e) {
        try { fs.unlinkSync(output); } catch { /* do not report success */ }
        throw e;
    }
    return output;
}
function main(args){
    if(args[0]==='export'&&args.length===3)
        return exportReview(args[1],args[2]);
    if(args[0]!=='review'||!(args.length===3||(args.length===4&&args[3]==='--details')))
        throw new Error('Gebruik: review <scanmap> <lokale TNG-bronmap> [--details] of export <scanmap> <lokale TNG-bronmap>');
    return review(args[1],args[2],args[3]==='--details');
}
module.exports={classify,review,exportReview};
if(require.main===module) {
    try{
        const result=main(process.argv.slice(2));
        console.log(typeof result==='string'?result:JSON.stringify(result,null,2));
    }
    catch(e){
        const safe=e.code?'Lokale map of bestand niet toegankelijk.':e instanceof SyntaxError?'JSON-rapport niet geldig.':
            e instanceof TypeError?'Ongeldige rapportvorm of codering.':e.message;
        console.error('[FOUT] '+safe);process.exitCode=1;
    }
}
