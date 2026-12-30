'use strict';

/**
 * Shared local binary evidence panel. Imported advisory data is never
 * uploaded, executed, treated as a safety verdict, or used to change scores.
 */
const HKLBinaryReview = (() => {
    const LEVELS = ['critical', 'high', 'medium', 'low'];
    const BANDS = ['priority-review', 'context-review', 'regular-review'];
    const CONTEXT_REASONS = ['bounded-png-context-supported', 'short-marker-evidence-only', 'original-risk-retained'];
    const REASONS = {
        'original-critical-protected': ['Kritieke melding behouden','Original critical finding retained'],
        'non-binary-original-review': ['Oorspronkelijke niet-binaire melding','Original non-binary finding'],
        'binary-verification-incomplete': ['Binaire verificatie onvolledig','Binary verification incomplete'],
        'structure-unconfirmed': ['Structuur onbevestigd','Structure unconfirmed'],
        'declared-format-unconfirmed-or-mismatch': ['Bestandstype wijkt af of is onbevestigd','Declared format mismatch or unconfirmed'],
        'trailing-data': ['Extra bytes na het bestandseinde','Extra bytes after the file end'],
        'end-boundary-unconfirmed': ['Eindgrens onbevestigd','End boundary unconfirmed'],
        'full-php-tag-form': ['Volledige PHP-tagvorm','Full PHP tag form'],
        'echo-tag-form-review': ['Mogelijke echo-tagvorm','Possible echo tag form'],
        'marker-location-budget': ['Limiet markerlocaties bereikt','Marker location limit reached'],
        'reported-marker-unconfirmed': ['Oorspronkelijke marker onbevestigd','Original marker unconfirmed'],
        'original-analysis-incomplete-or-unconfirmed': ['Oorspronkelijke analyse onvolledig of onbevestigd','Original analysis incomplete or unconfirmed'],
        'original-backtick-alert-protected': ['Backtick-indicator behouden','Backtick indicator retained'],
        'structure-only-no-content-decoder': ['Alleen structuur, geen volledige decoder','Structure only, no full decoder'],
        'png-row-verification-unconfirmed': ['PNG-filterrijen onbevestigd','PNG filtered rows unconfirmed'],
        'opening-pair-in-filtered-rows': ['Openingspaar in PNG-filterrijen','Opening pair in PNG filtered rows'],
        'independent-or-unclassified-original-evidence': ['Onafhankelijke of niet-geclassificeerde aanwijzing','Independent or unclassified evidence'],
        'bounded-png-context-supported': ['Begrensde PNG-context ondersteund','Bounded PNG context supported'],
        'short-marker-evidence-only': ['Alleen zwak oorspronkelijk markerbewijs','Weak original marker evidence only'],
        'original-risk-retained': ['Oorspronkelijke ernst behouden','Original severity retained']
    };
    const EARLIER = new Set(['non-binary-original-review','structure-only-no-content-decoder',
        'independent-or-unclassified-original-evidence']);
    const TRAILERS = ['absent','not-confirmed','jpeg-segment-bounds-at-start','jpeg-header-at-start',
        'jpeg-header-unconfirmed','png-header-at-start','pdf-header-at-start','padding-byte-pattern','unidentified-data'];
    const LIMIT = 8 * 1024 * 1024;
    const MAX_ROWS = 10000;
    const PAGE_SIZE = 25;
    const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
    const object = o => !!o && typeof o === 'object' && !Array.isArray(o);
    const int = n => Number.isSafeInteger(n) && n >= 0;
    const numberOrNull = n => n === null || int(n);
    const hash = h => typeof h === 'string' && /^[a-f0-9]{64}$/.test(h);
    const stringOrNull = (v, max) => v === null || (typeof v === 'string' && v.length <= max);
    // Fixed messages only: never expose filenames, hashes, source data or
    // raw server/exception text in the diagnostic. The checks stay strict.
    const ERRORS = {
        'file-read': ['Het lokale bestand kon niet worden gelezen. Kies het JSON-bestand opnieuw.','Could not read the local file. Select the JSON file again.'],
        'file-limit': ['Het JSON-bestand overschrijdt de limiet van 8 MiB.','The JSON file exceeds the 8 MiB limit.'],
        'utf8': ['Het bestand is geen geldige UTF-8. Maak het rapport opnieuw met de opdracht export (zie handleiding).','The file is not valid UTF-8. Regenerate it with the export command (see quick start).'],
        'json': ['Het bestand bevat geen geldig JSON-rapport. Maak het opnieuw met de opdracht export.','The file is not a valid JSON report. Regenerate it with the export command.'],
        'detail-required': ['Dit is geen ondersteund detailrapport (4e of nieuwer). Maak het opnieuw met de opdracht export.','This is not a supported detail report (4e or later). Regenerate it with the export command.'],
        'wrong-scan': ['Dit rapport hoort bij een andere scan of detectieversie. Open de juiste afgeronde scan en kies het bijbehorende rapport.','This report belongs to a different scan or detection revision. Open the correct completed scan and select its report.'],
        'reference-unavailable': ['De lokale server kan de scanreferentie niet leveren. Controleer of de scanner draait en de juiste afgeronde scan beschikbaar is.','The local server could not provide the scan reference. Check that the scanner is running and the correct completed scan is available.'],
        'reference-mismatch': ['De rapport- of inventarishash wijkt af. Maak het detailrapport opnieuw vanuit exact deze scan.','The report or inventory hash differs. Regenerate the detail report from this exact scan.'],
        'row-limit': ['Het rapport overschrijdt de limiet van 10.000 bevindingen.','The report exceeds the limit of 10,000 findings.'],
        'row-count': ['Het aantal bevindingen wijkt af, of het rapport vermeldt verwijderde of gewijzigde scores. Maak het rapport opnieuw.','The finding count differs or the report declares removed findings or changed scores. Regenerate the report.'],
        'row-layout': ['Een controlerij bevat ontbrekende, dubbele of ongeldige gegevens. Maak het rapport opnieuw.','A review row contains missing, duplicate or invalid data. Regenerate the report.'],
        'review-evidence': ['De controleprioriteit en de bijbehorende aanwijzingen zijn niet consistent. Maak het rapport opnieuw.','Review priority and evidence are inconsistent. Regenerate the report.'],
        'counts': ['De aantallen of controlematrix zijn niet consistent met de rijen. Maak het rapport opnieuw.','The counts or review matrix disagree with the rows. Regenerate the report.'],
        'coverage': ['De aantallen voor binaire verificatie zijn niet consistent. Maak het rapport opnieuw.','The binary verification totals are inconsistent. Regenerate the report.'],
        'row-hash': ['De rijhash wijkt af: bestandspaden, ernst, score of zekerheid komen niet overeen. Exporteer opnieuw met de opdracht export om ook coderingsproblemen te voorkomen.','The row hash differs: file paths, severity, score or confidence do not match. Regenerate with the export command to avoid encoding problems.'],
        'crypto': ['De browser kan SHA-256 niet berekenen. Open de scanner via de lokale starter (127.0.0.1).','The browser could not calculate SHA-256. Open the scanner through the local launcher (127.0.0.1).'],
        'invalid-report': ['Het rapport kon niet worden gevalideerd. Maak het opnieuw met de opdracht export.','The report could not be validated. Regenerate it with the export command.']
    };
    class ReviewError extends Error {
        constructor(code) { super('['+code+'] '+ERRORS[code][1]); this.code=code; }
    }
    function fail(code='invalid-report') { throw new ReviewError(code); }
    function checkDetail(report,id) {
        if (!object(report) || report.schema!=='hkl-tng-binary-review-v1'
            || !object(report.reference) || report.reference.schema!=='hkl-tng-review-reference-v1'
            || !Array.isArray(report.rows)) fail('detail-required');
        if (report.scan_id!==id) fail('wrong-scan');
        if (report.rows.length>MAX_ROWS || (int(report.original_findings)&&report.original_findings>MAX_ROWS)) fail('row-limit');
    }
    function exactKeys(obj, keys) {
        return object(obj) && Object.keys(obj).length === keys.length && keys.every(k=>own(obj,k));
    }
    const zero = keys => Object.fromEntries(keys.map(k=>[k,0]));
    function checkCounts(received, expected) {
        if (!exactKeys(received, Object.keys(expected)) || Object.keys(expected).some(k=>received[k]!==expected[k])) fail('counts');
    }
    function projection(row) {
        return JSON.stringify([row.path,row.original_severity,row.original_score,row.original_confidence]) + '\n';
    }
    async function projectionHash(rows, subtle = globalThis.crypto?.subtle) {
        if (!subtle) fail('crypto');
        const sorted = [...rows].sort((a,b)=>a.original_record_number-b.original_record_number);
        const data = new TextEncoder().encode(sorted.map(projection).join(''));
        if (data.length > LIMIT) fail('file-limit');
        let digest;
        try { digest = new Uint8Array(await subtle.digest('SHA-256', data)); }
        catch { fail('crypto'); }
        return Array.from(digest, b=>b.toString(16).padStart(2,'0')).join('');
    }
    async function validate(report, reference, id, subtle) {
        // Only a detail report from this revision is accepted. A matching
        // fingerprint binds it to the report bytes, not to historical source
        // bytes and not to the authenticity of the imported conclusions.
        checkDetail(report,id);
        if (!object(reference) || reference.schema!=='hkl-tng-review-reference-v1'
            || !hash(reference.findings_sha256) || !hash(reference.inventory_sha256) || !hash(reference.rows_sha256)
            || !int(reference.original_findings)) fail('reference-unavailable');
        if (reference.scan_id!==id || report.scan_version!==reference.scan_version
            || report.detection_revision!==reference.detection_revision) fail('wrong-scan');
        if (report.reference.findings_sha256!==reference.findings_sha256
            || report.reference.inventory_sha256!==reference.inventory_sha256) fail('reference-mismatch');
        if (reference.original_findings>MAX_ROWS) fail('row-limit');
        if (report.original_findings!==reference.original_findings || report.rows.length!==reference.original_findings
            || report.original_scores_changed!==0 || report.findings_removed!==0) fail('row-count');
        if (!object(report.summary)) fail('counts');
        const seen = new Set(), indices = new Set(), tally = zero(LEVELS), counts=zero(BANDS);
        const matrix=Object.fromEntries(BANDS.map(b=>[b,zero(LEVELS)]));
        const reasons = {}, trailerTypes = {};
        for (const [index,row] of report.rows.entries()) {
            if (!object(row) || row.number!==index+1 || !int(row.original_record_number) || row.original_record_number<1
                || row.original_record_number>report.rows.length || indices.has(row.original_record_number)
                || typeof row.path!=='string' || row.path.length<1 || row.path.length>4096
                || /[\x00-\x1f\x7f\\:]/.test(row.path) || row.path.split('/').some(s=>!s||s==='.'||s==='..')
                || seen.has(row.path) || !LEVELS.includes(row.original_severity)
                || !numberOrNull(row.original_score) || !numberOrNull(row.original_confidence)
                || !BANDS.includes(row.review_band) || row.manual_review_required!==true
                || !Array.isArray(row.reason_codes) || row.reason_codes.length===0
                || row.reason_codes.length>Object.keys(REASONS).length
                || new Set(row.reason_codes).size!==row.reason_codes.length
                || row.reason_codes.some(r=>typeof r!=='string'||!own(REASONS,r))
                || !stringOrNull(row.format,32) || !stringOrNull(row.current_structure,64)
                || !stringOrNull(row.current_decode_status,64)
                || !['inspected','incomplete','not-selected-or-not-verified'].includes(row.current_verification_status)
                || !numberOrNull(row.trailing_bytes) || !numberOrNull(row.binary_original_number)) fail('row-layout');
            if (row.original_severity==='critical' && row.review_band!=='priority-review') fail('review-evidence');
            if (row.review_band==='regular-review' && (row.original_severity==='high'
                || row.reason_codes.some(r=>!EARLIER.has(r)))) fail('review-evidence');
            if (row.review_band==='context-review' && (row.format!=='png' || row.trailing_bytes!==0
                || row.current_structure!=='png-chunk-crc-bounds'
                || row.current_decode_status!=='filtered-rows-verified' || row.current_verification_status!=='inspected'
                || row.reason_codes.length!==CONTEXT_REASONS.length
                || !CONTEXT_REASONS.every(r=>row.reason_codes.includes(r)))) fail('review-evidence');
            if (row.trailing_evidence!==null && (!object(row.trailing_evidence)
                || !TRAILERS.includes(row.trailing_evidence.status)
                || !stringOrNull(row.trailing_evidence.format??null,32)
                || !numberOrNull(row.trailing_evidence.nested_trailing_bytes??null)
                || !numberOrNull(row.trailing_evidence.bytes??null))) fail('review-evidence');
            if (row.trailing_bytes>0) {
                if (row.review_band!=='priority-review'||(row.original_severity!=='critical'&&!row.reason_codes.includes('trailing-data'))
                    || !row.trailing_evidence || row.trailing_evidence.bytes!==row.trailing_bytes) fail('review-evidence');
                const type=row.trailing_evidence.status;
                trailerTypes[type]=(trailerTypes[type]??0)+1;
            }
            seen.add(row.path);indices.add(row.original_record_number);++tally[row.original_severity];
            ++counts[row.review_band];++matrix[row.review_band][row.original_severity];
            for (const reason of row.reason_codes) reasons[reason]=(reasons[reason]??0)+1;
        }
        checkCounts(report.original_tally,tally);checkCounts(reference.original_tally,tally);
        const summary=report.summary;
        checkCounts(summary.by_review_band,counts);
        if (!exactKeys(summary.by_original_severity_and_review_band,BANDS)) fail('counts');
        for (const b of BANDS) checkCounts(summary.by_original_severity_and_review_band[b],matrix[b]);
        checkCounts(summary.reason_counts,reasons);
        checkCounts(summary.trailing_evidence_types,trailerTypes);
        if (![summary.selected_binary,summary.inspected_binary,summary.incomplete_binary].every(int)
            || summary.selected_binary>report.original_findings
            || summary.inspected_binary+summary.incomplete_binary!==summary.selected_binary
            || summary.inspected_binary!==report.rows.filter(r=>r.current_verification_status==='inspected').length) fail('coverage');
        if (await projectionHash(report.rows,subtle)!==reference.rows_sha256) fail('row-hash');
        return {rows:report.rows,counts,matrix,summary};
    }

    function mount(doc, api) {
        const section=doc.getElementById('binary-review-section');
        if (!section) return null;
        const en=doc.documentElement?.lang==='en';
        const tr=(nl,english)=>en?english:nl;
        const bandLabels = {
            'priority-review':tr('Prioriteitscontrole','Priority review'),
            'context-review':tr('Contextcontrole','Context review'),
            'regular-review':tr('Reguliere controle','Regular review')
        };
        const levelLabels = {critical:tr('Kritiek','Critical'),high:tr('Hoog','High'),medium:tr('Middel','Medium'),low:tr('Laag','Low')};
        let scanId=null, generation=0, state=null, offset=0;
        function add(parent,tag,value,cls) {
            const n=doc.createElement(tag);
            if(value!==undefined) n.textContent=String(value);
            if(cls) n.className=cls;
            parent.appendChild(n);return n;
        }
        add(section,'h2',tr('Aanvullende binaire controle','Supplementary binary review'));
        add(section,'p',tr(
            'Open optioneel het lokale detailrapport van de binaire vervolgcontrole (zie handleiding). Alleen hiervoor is Node.js nodig. Het rapport blijft in dit tabblad; oorspronkelijke scores veranderen niet.',
            'Optionally open the local binary review detail report (see quick start). Only this optional step requires Node.js. The report stays in this tab; original scores do not change.'),'muted');
        const controls=add(section,'div',undefined,'report-controls');
        const label=add(controls,'label',tr('Lokaal reviewrapport (JSON)','Local review report (JSON)'));
        label.htmlFor='binary-review-file';
        const file=add(controls,'input');file.id='binary-review-file';file.type='file';file.accept='.json,application/json';
        const clear=add(controls,'button',tr('Verwijder overzicht','Clear review'),'secondary');
        clear.type='button';
        const status=add(section,'p',tr('Geen aanvullend rapport geladen.','No supplementary report loaded.'));
        status.setAttribute('role','status');
        const content=add(section,'div');content.hidden=true;
        const warning=add(content,'p',tr(
            'Ingelezen adviesrapport: de identiteit van de opgeslagen bevindingen is gecontroleerd, niet de juistheid van elk advies of de historische bronbytes. Geen schoonverklaring; alle bestanden blijven controlepunten.',
            'Imported advisory report: stored finding identity has been checked, not the correctness of each recommendation or historical source bytes. Not a clean-site verdict; all files remain review items.'),'notice');
        const coverage=add(content,'p');
        const matrixWrap=add(content,'div',undefined,'table-wrap');
        const matrixTable=add(matrixWrap,'table');
        const header=add(add(matrixTable,'thead'),'tr');
        for (const label of [tr('Controleprioriteit','Review priority'),...LEVELS.map(l=>levelLabels[l]),tr('Totaal','Total')]) {
            const th=add(header,'th',label);th.scope='col';
        }
        const matrixBody=add(matrixTable,'tbody');
        const filters=add(content,'div',undefined,'report-controls');
        const filterLabel=add(filters,'label',tr('Controleprioriteit','Review priority'));filterLabel.htmlFor='binary-review-filter';
        const filter=add(filters,'select');filter.id='binary-review-filter';
        for(const [key,name] of [['',tr('Alle controles','All review items')],...BANDS.map(b=>[b,bandLabels[b]])]){
            const opt=add(filter,'option',name);opt.value=key;
        }
        const prev=add(filters,'button',tr('Vorige','Previous'),'secondary');prev.type='button';
        const next=add(filters,'button',tr('Volgende','Next'),'secondary');next.type='button';
        const pageStatus=add(content,'p');pageStatus.setAttribute('role','status');
        const tableWrap=add(content,'div',undefined,'table-wrap');
        const table=add(tableWrap,'table',undefined,'findings-table');
        const th=add(add(table,'thead'),'tr');
        for(const name of [tr('Controle / oorspronkelijke ernst','Review / original severity'),tr('Bestand','File'),
            tr('Verificatiekenmerken','Verification evidence'),tr('Redenen','Reasons')]){
            const h=add(th,'th',name);h.scope='col';
        }
        const body=add(table,'tbody');
        const format=n=>Number.isSafeInteger(n)?n.toLocaleString(en?'en':'nl-NL'):'—';
        const renderPage=()=>{
            if(!state)return;
            const rows=state.rows.filter(r=>!filter.value||r.review_band===filter.value);
            offset=Math.max(0,Math.min(offset,Math.max(0,Math.floor((rows.length-1)/PAGE_SIZE)*PAGE_SIZE)));
            body.replaceChildren();
            const displayed=rows.slice(offset,offset+PAGE_SIZE);
            for(const r of displayed){
                const row=add(body,'tr',undefined,'severity-'+r.original_severity);
                const severity=add(row,'td');
                add(severity,'strong',bandLabels[r.review_band]);
                add(severity,'small',levelLabels[r.original_severity]+' / '+(r.original_score??'—'));
                add(severity,'small',tr('Zekerheid (indicatief): ','Confidence (indicative): ')+(r.original_confidence===null?'—':r.original_confidence+'%'));
                add(add(row,'td'),'code',r.path);
                const evidence=add(row,'td');
                add(evidence,'p',[r.format,r.current_verification_status,r.current_structure,r.current_decode_status].filter(Boolean).join(' · '));
                if(r.trailing_bytes>0){
                    add(evidence,'strong',tr('Extra gegevens: ','Trailing bytes: ')+format(r.trailing_bytes));
                    add(evidence,'p',r.trailing_evidence.status);
                }
                const reasonsCell=add(row,'td');
                for(const reason of r.reason_codes) add(reasonsCell,'p',REASONS[reason][en?1:0]);
            }
            pageStatus.textContent=rows.length
                ? tr('Controles ','Review items ')+format(offset+1)+'–'+format(offset+displayed.length)+tr(' van ',' of ')+format(rows.length)
                : tr('Geen rijen in dit controlefilter.','No rows in this review filter.');
            prev.disabled=offset===0;next.disabled=offset+PAGE_SIZE>=rows.length;
        };
        function reset(id=null){
            ++generation;scanId=id;state=null;offset=0;file.value='';filter.value='';
            matrixBody.replaceChildren();body.replaceChildren();content.hidden=true;
            section.hidden=!id;file.disabled=!id;clear.disabled=true;
            status.textContent=tr('Geen aanvullend rapport geladen.','No supplementary report loaded.');
        }
        async function importFile(selected){
            if (!scanId) return false;
            const id=scanId, token=++generation;
            state=null;content.hidden=true;matrixBody.replaceChildren();body.replaceChildren();clear.disabled=false;
            status.textContent=tr('Rapport wordt gecontroleerd…','Checking report…');
            try {
                if (!selected || !int(selected.size)) fail('file-read');
                if (selected.size>LIMIT) fail('file-limit');
                let bytes;
                try { bytes=await selected.arrayBuffer(); } catch { fail('file-read'); }
                if (!bytes || bytes.byteLength!==selected.size) fail('file-read');
                if (bytes.byteLength>LIMIT) fail('file-limit');
                let decoded, report;
                try { decoded=new TextDecoder('utf-8',{fatal:true}).decode(bytes); } catch { fail('utf8'); }
                try { report=JSON.parse(decoded); } catch { fail('json'); }
                if (token!==generation||id!==scanId) return false;
                checkDetail(report,id);
                let answer;
                try { answer=await api.call('review-reference',{scan_id:id}); } catch { fail('reference-unavailable'); }
                if (answer?.success!==true||answer.scan_id!==id) fail('reference-unavailable');
                const verified=await validate(report,answer.reference,id);
                if (token!==generation||id!==scanId) return false;
                state=verified;offset=0;filter.value='';
                for(const b of BANDS){
                    const row=add(matrixBody,'tr');const heading=add(row,'th',bandLabels[b]);heading.scope='row';
                    for(const l of LEVELS)add(row,'td',format(state.matrix[b][l]));
                    add(row,'td',format(state.counts[b]));
                }
                coverage.textContent=tr('Binaire bestanden onderzocht: ','Binary files inspected: ')
                    +format(state.summary.inspected_binary)+' / '+format(state.summary.selected_binary)
                    +' · '+tr('Onvolledig: ','Incomplete: ')+format(state.summary.incomplete_binary);
                content.hidden=false;status.textContent=tr('Aanvullend rapport gekoppeld aan scan ','Supplementary report matched to scan ')+id;
                renderPage();return true;
            } catch(error) {
                if (token===generation&&id===scanId) {
                    const code=error instanceof ReviewError && own(ERRORS,error.code)?error.code:'invalid-report';
                    status.textContent=tr('Rapport niet geladen: ','Report not loaded: ')+ERRORS[code][en?1:0]+' ['+code+']';
                    file.value='';content.hidden=true;matrixBody.replaceChildren();body.replaceChildren();
                    state=null;
                }
                return false;
            }
        }
        file.addEventListener('change',()=>{if(file.files?.[0])void importFile(file.files[0]);});
        clear.addEventListener('click',()=>reset(scanId));
        filter.addEventListener('change',()=>{offset=0;renderPage();});
        prev.addEventListener('click',()=>{offset-=PAGE_SIZE;renderPage();});
        next.addEventListener('click',()=>{offset+=PAGE_SIZE;renderPage();});
        reset();
        return {reset,importFile};
    }
    return {mount,validate,projectionHash};
})();

if(typeof module!=='undefined'&&module.exports)module.exports=HKLBinaryReview;
else window.HKLBinaryReview=HKLBinaryReview;
