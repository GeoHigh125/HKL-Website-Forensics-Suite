'use strict';

/**
 * Commit 0003e-4c: independent, read-only binary evidence diagnostics.
 * No rendering, PHP execution, network, extraction, scan changes or score changes.
 * Node 20+; built-in modules only. Not a malware verdict.
 */
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const {standardOnly} = require('./tng-review-policy.js');

const MiB = 1024 * 1024;
const LIMITS = Object.freeze({ file: 16 * MiB, total: 512 * MiB, report: 32 * MiB,
    json: MiB, rows: 100000, selected: 500, inflated: 32 * MiB,
    segments: 4096, jpegEscapes: 262144, markers: 4096 });
const LEVELS = ['critical', 'high', 'medium', 'low'];
const FORMATS = ['png', 'jpeg', 'pdf'];
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const isInt = n => Number.isSafeInteger(n) && n >= 0;
const same = (a,b) => process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
const fail = msg => { throw new Error(msg); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (map, key) => Object.prototype.hasOwnProperty.call(map, key);
const count = (map,key,amount=1) => { map[key] = (own(map,key) ? map[key] : 0) + amount; };

function localAbsolute(input) {
    if (typeof input !== 'string' || !path.isAbsolute(input)
        || (process.platform === 'win32' && !/^[A-Za-z]:[\\/]/.test(input))
        || input.startsWith('//') || input.startsWith('\\\\')) fail('Absoluut lokaal pad vereist.');
    return path.resolve(input);
}
function directory(input) {
    const absolute = localAbsolute(input);
    const st = fs.lstatSync(absolute);
    if (!st.isDirectory() || st.isSymbolicLink()) fail('Geen reguliere map.');
    // Resolve only the explicitly selected root (e.g. the OS temp short name).
    return fs.realpathSync(absolute);
}
function separate(a,b) {
    const rel = (x,y) => {
        const r = path.relative(x,y);
        return !r || (!path.isAbsolute(r) && r !== '..' && !r.startsWith('..' + path.sep));
    };
    if (rel(a,b) || rel(b,a)) fail('Bron en scanopslag moeten gescheiden zijn.');
}
function segments(value) {
    if (typeof value !== 'string' || !value || value.length > 4096
        || /[\x00-\x1f\x7f\\:]/.test(value)) fail('Ongeldig relatief pad.');
    const parts = value.split('/');
    if (parts.some(p => !p || p === '.' || p === '..' || /[ .]$/.test(p)
        || (process.platform === 'win32' && (/^[Cc][Oo][Nn](?:\.|$)|^(?:prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p) || /[<>"|?*]/.test(p))))) fail('Ongeldig padsegment.');
    return parts;
}
function checkedFile(root, relative) {
    let current = root;
    const parts = segments(relative);
    for (let i=0; i<parts.length; ++i) {
        current = path.join(current, parts[i]);
        const st = fs.lstatSync(current);
        if (st.isSymbolicLink() || !same(fs.realpathSync(current), current)
            || (i < parts.length-1 ? !st.isDirectory() : !st.isFile() || st.nlink !== 1))
            fail('Niet-regulier bestand, alias of link.');
    }
    return current;
}
function read(root, relative, max) {
    const absolute = checkedFile(root, relative);
    const before = fs.lstatSync(absolute);
    if (before.size > max) fail('Leeslimiet overschreden.');
    const fd = fs.openSync(absolute, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const stable = s => s.isFile() && s.nlink === 1 && s.size === before.size
        && s.dev === before.dev && s.ino === before.ino && s.mtimeMs === before.mtimeMs && s.ctimeMs === before.ctimeMs;
    try {
        if (!stable(fs.fstatSync(fd))) fail('Bestand gewijzigd vóór lezen.');
        const bytes = Buffer.alloc(before.size + 1);
        let at = 0;
        while (at < bytes.length) {
            const n = fs.readSync(fd, bytes, at, bytes.length-at, null);
            if (!n) break;
            at += n;
        }
        if (at !== before.size || !stable(fs.fstatSync(fd))
            || checkedFile(root, relative) !== absolute || !stable(fs.lstatSync(absolute))) fail('Bestand gewijzigd tijdens lezen.');
        return bytes.subarray(0,at);
    } finally { fs.closeSync(fd); }
}
function text(bytes) {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}
function json(bytes) {
    const row = JSON.parse(text(bytes));
    if (!object(row)) fail('JSON-object vereist.');
    return row;
}
function jsonLines(bytes) {
    if (!bytes.length) return [];
    const source = text(bytes);
    if (!source.endsWith('\n')) fail('JSONL eindigt niet op een complete regel.');
    const lines = source.slice(0,-1).split('\n');
    if (lines.length > LIMITS.rows) fail('Te veel rapportrecords.');
    return lines.map(line => {
        if (!line || Buffer.byteLength(line) > LIMITS.json) fail('Ongeldige JSONL-grens.');
        const row = JSON.parse(line);
        if (!object(row)) fail('Ongeldig JSONL-record.');
        return row;
    });
}
function loadScan(scanPath) {
    const root = directory(scanPath);
    const original = {};
    for (const name of ['manifest.json','progress.json','risk-progress.json'])
        original[name] = read(root,name,LIMITS.json);
    const m = json(original['manifest.json']), p = json(original['progress.json']),
        r = json(original['risk-progress.json']);
    if (typeof m.scan_id!=='string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(m.scan_id)
        || !(m.version===null || (typeof m.version==='string' && /^[0-9]+(?:\.[0-9]+){1,3}$/.test(m.version)))
        || !(r.detection_revision == null || (typeof r.detection_revision==='string' && /^[a-z0-9.-]{1,64}$/.test(r.detection_revision)))
        || !same(path.basename(root), m.scan_id) || m.platform !== 'TNG'
        || m.inventory_kind !== 'tng-path-inventory-v1' || !isInt(m.total_files)
        || m.total_files > LIMITS.rows || !isInt(m.inventory_bytes)
        || !/^[a-f0-9]{64}$/.test(m.inventory_sha256 || '')
        || !['standard','HKL'].includes(m.map_profile) || typeof m.include_hkl_iocs !== 'boolean'
        || p.platform !== 'TNG' || p.scan_id !== m.scan_id || p.inventory_kind !== m.inventory_kind
        || p.status !== 'completed' || p.total_files !== m.total_files || p.processed_files !== m.total_files
        || r.schema !== 'tng-risk-checkpoint-v1' || r.scan_id !== m.scan_id || r.platform !== 'TNG'
        || r.status !== 'completed' || r.phase !== 'completed' || r.inventory_sha256 !== m.inventory_sha256
        || r.total_records !== m.total_files || r.processed_records !== m.total_files
        || r.inventory_offset !== m.inventory_bytes || !isInt(r.findings_bytes) || !isInt(r.findings)
        || m.map_profile !== r.map_profile || m.include_hkl_iocs !== r.include_hkl_iocs
        || m.version !== r.version) fail('Geen consistente, afgeronde TNG-scan.');
    if (standardOnly && (m.map_profile !== 'standard' || m.include_hkl_iocs !== false
        || m.distribution_policy !== 'tng-standard-v1' || r.distribution_policy !== 'tng-standard-v1'))
        fail('Review vereist een rapport uit de zelfstandige standaardeditie.');
    const relativeRoot = localAbsolute(m.root_path);
    separate(relativeRoot,root);
    const inventoryBytes = read(root,'inventory.jsonl',LIMITS.report);
    if (inventoryBytes.length !== m.inventory_bytes || sha(inventoryBytes) !== m.inventory_sha256)
        fail('Inventarishash of lengte wijkt af.');
    const inventory = new Map();
    for (const row of jsonLines(inventoryBytes)) {
        segments(row.relative_path);
        if (inventory.has(row.relative_path) || !['processed','failed'].includes(row.status)) fail('Ongeldig inventarisrecord.');
        inventory.set(row.relative_path,row.status);
    }
    if (inventory.size !== m.total_files) fail('Inventarisaantal wijkt af.');
    const findingBytes = read(root,'findings.jsonl',LIMITS.report);
    if (findingBytes.length !== r.findings_bytes) fail('Rapportlengte wijkt af; geen reparatie uitgevoerd.');
    const findings = jsonLines(findingBytes);
    const found = new Set(), tally = Object.fromEntries(LEVELS.map(x => [x,0]));
    for (const row of findings) {
        segments(row.path);
        if (!inventory.has(row.path) || found.has(row.path) || !LEVELS.includes(row.severity))
            fail('Ongeldig of dubbel rapportrecord.');
        found.add(row.path); ++tally[row.severity];
    }
    if (findings.length !== r.findings || LEVELS.some(k => tally[k] !== r[k])) fail('Risicotelling wijkt af.');
    const snapshot = () => {
        for (const [name,bytes] of Object.entries(original))
            if (!read(root,name,LIMITS.json).equals(bytes)) fail('Scanmetadata gewijzigd tijdens verificatie.');
        if (sha(read(root,'inventory.jsonl',LIMITS.report)) !== m.inventory_sha256
            || !read(root,'findings.jsonl',LIMITS.report).equals(findingBytes))
            fail('Scanrecords gewijzigd tijdens verificatie.');
    };
    snapshot();
    return {root, m, r, inventory, findings, tally, snapshot, findings_sha256:sha(findingBytes)};
}

// Boundary inspection, not full format validation.
const crcTable = Uint32Array.from({length:256},(_,i) => {
    let n=i; for (let k=0;k<8;++k) n=(n>>>1)^((n&1)?0xedb88320:0); return n>>>0;
});
function crc32(bytes) {
    let n=0xffffffff;
    for (const b of bytes) n=(n>>>8)^crcTable[(n^b)&255];
    return (n^0xffffffff)>>>0;
}
const pngMagic = Buffer.from([137,80,78,71,13,10,26,10]);
function signature(bytes) {
    if (bytes.subarray(0,8).equals(pngMagic)) return 'png';
    if (bytes.length>=3 && bytes[0]===255 && bytes[1]===216 && bytes[2]===255) return 'jpeg';
    if (bytes.subarray(0,5).toString('latin1')==='%PDF-') return 'pdf';
    return 'unknown';
}
function declaredFormat(name) {
    switch(path.extname(name).toLowerCase()) {
        case '.png': return 'png';
        case '.jpg': case '.jpeg': case '.jpe': case '.jfif': return 'jpeg';
        case '.pdf': return 'pdf';
        default: return null;
    }
}
const range = (start,end,region) => ({start,end,region});
function png(bytes) {
    const ranges=[], idat=[];
    let at=8, header=null, closed=false, ended=false, palette=false;
    for (let n=0; n<LIMITS.segments && at+12<=bytes.length; ++n) {
        const length=bytes.readUInt32BE(at), type=bytes.subarray(at+4,at+8).toString('latin1');
        const start=at+8, end=start+length;
        if (end+4>bytes.length || !/^[A-Za-z]{4}$/.test(type)
            || crc32(bytes.subarray(at+4,end))!==bytes.readUInt32BE(end)) fail('png-chunk-or-crc');
        if (n===0) {
            if (type!=='IHDR' || length!==13) fail('png-header');
            const w=bytes.readUInt32BE(start), h=bytes.readUInt32BE(start+4),
                d=bytes[start+8], color=bytes[start+9], interlace=bytes[start+12];
            const depths={0:[1,2,4,8,16],2:[8,16],3:[1,2,4,8],4:[8,16],6:[8,16]};
            if (!w || !h || w>0x7fffffff || h>0x7fffffff || !depths[color]?.includes(d)
                || bytes[start+10] || bytes[start+11] || interlace>1) fail('png-header');
            header={w,h,d,color,interlace};
        } else if (type==='IHDR') fail('png-header');
        if (type==='PLTE') {
            if (palette || idat.length || !length || length%3 || length>768
                || [0,4].includes(header.color) || (header.color===3 && length/3>2**header.d)) fail('png-palette');
            palette=true;
        }
        if (type==='IDAT') {
            if (closed || (header.color===3 && !palette)) fail('png-idat-order');
            idat.push(bytes.subarray(start,end));
            ranges.push(range(start,end,'png-idat'));
        } else {
            if (idat.length) closed=true;
            if (type[0]===type[0].toUpperCase() && !['IHDR','PLTE','IEND'].includes(type)) fail('png-unknown-critical-chunk');
            ranges.push(range(start,end,'png-other-chunk'));
        }
        at=end+4;
        if (type==='IEND') {
            if (length || !idat.length) fail('png-end');
            ended=true; break;
        }
    }
    if (!ended) fail('png-no-end-or-budget');
    let decoded={status:'not-checked', reason:'png-inflate-limit'};
    const channels={0:1,2:3,3:1,4:2,6:4}[header.color], passes=[];
    const grid=header.interlace ? [[0,0,8,8],[4,0,8,8],[0,4,4,8],[2,0,4,4],[0,2,2,4],[1,0,2,2],[0,1,1,2]] : [[0,0,1,1]];
    let expected=0;
    for (const [x,y,dx,dy] of grid) {
        const w=Math.max(0,Math.ceil((header.w-x)/dx)), h=Math.max(0,Math.ceil((header.h-y)/dy));
        if (!w || !h) continue;
        const stride=Math.ceil(w*channels*header.d/8)+1;
        if (stride>LIMITS.inflated || h>Math.floor((LIMITS.inflated-expected)/stride)) { expected=LIMITS.inflated+1; break; }
        expected+=stride*h; passes.push([stride,h]);
    }
    if (expected<=LIMITS.inflated) {
        try {
            const compressed=Buffer.concat(idat);
            const result=zlib.inflateSync(compressed,{maxOutputLength:Math.max(1,expected),info:true});
            const data=result.buffer;
            let position=0, filters=true;
            for (const [stride,rows] of passes) for(let r=0;r<rows;++r,position+=stride)
                if (position>=data.length || data[position]>4) filters=false;
            const complete=data.length===expected && result.engine.bytesWritten===compressed.length && filters;
            const signals=openingCount(data);
            decoded={status:complete?'filtered-rows-verified':'not-confirmed',
                reason:complete?null:'png-length-filter-or-extra-compressed-data',
                decoded_bytes:data.length, raw_opening_pairs_in_filtered_rows:signals.pairs,
                raw_full_tags_in_filtered_rows:signals.full_php_tags};
        } catch { decoded={status:'not-confirmed',reason:'png-zlib-or-output-bound'}; }
    }
    return {end:at,ranges,decode:decoded,structure:'png-chunk-crc-bounds'};
}

function jpeg(bytes) {
    const ranges=[];
    let at=2, frame=false, scans=0, escaped=0;
    const frames=new Set([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf]);
    for(let n=0;n<LIMITS.segments && at<bytes.length;++n) {
        if (bytes[at]!==255) fail('jpeg-marker-boundary');
        while (at<bytes.length && bytes[at]===255) ++at;
        if(at>=bytes.length) fail('jpeg-marker-end');
        const code=bytes[at++];
        if(code===0xd9) {
            if(!frame || !scans) fail('jpeg-no-frame-or-scan');
            return {end:at,ranges,structure:'jpeg-segment-scan-bounds',decode:{status:'not-performed',reason:'jpeg-no-entropy-decoder'}};
        }
        if(code===0 || code===0xd8 || code===1 || (code>=0xd0 && code<=0xd7) || at+2>bytes.length)
            fail('jpeg-unexpected-marker');
        const len=bytes.readUInt16BE(at), start=at+2, end=at+len;
        if(len<2 || end>bytes.length) fail('jpeg-segment-length');
        if(frames.has(code)) {
            if(len<11 || bytes.readUInt16BE(start+1)===0 || bytes.readUInt16BE(start+3)===0
                || !bytes[start+5] || len!==8+3*bytes[start+5]) fail('jpeg-frame');
            frame=true;
        }
        const region=code>=0xe0 && code<=0xef?'jpeg-app':code===0xfe?'jpeg-comment':'jpeg-header-or-table';
        ranges.push(range(start,end,region)); at=end;
        if(code!==0xda) continue;
        if(!frame || len<8 || len!==6+2*bytes[start]) fail('jpeg-scan-header');
        const from=at;
        let next;
        while((next=bytes.indexOf(255,at))!==-1) {
            if(++escaped>LIMITS.jpegEscapes) fail('jpeg-scan-budget');
            let p=next+1;
            while(p<bytes.length && bytes[p]===255) ++p;
            if(p>=bytes.length) fail('jpeg-scan-end');
            if(bytes[p]===0 || (bytes[p]>=0xd0 && bytes[p]<=0xd7)) {at=p+1;continue;}
            if(next===from) fail('jpeg-empty-scan');
            ranges.push(range(from,next,'jpeg-scan')); at=next; ++scans; break;
        }
        if(next===-1) fail('jpeg-no-end');
    }
    fail('jpeg-no-end-or-budget');
}

// Limited, classic PDF envelope. Direct-length / simple filter only.
// No arbitrary PDF dictionary interpretation, embedded-file extraction or actions.
function pdf(bytes) {
    const s=bytes.toString('latin1');
    const tail=/startxref[ \t\r\n]+([0-9]{1,9})[ \t\r\n]+%%EOF([ \t\r\n]*)$/.exec(s.slice(-256));
    if(!/^%PDF-(?:1\.[0-7]|2\.0)(?:\r\n|\n|\r)/.test(s)|| !tail) fail('pdf-envelope-unconfirmed');
    const xref=Number(tail[1]);
    if(xref>=bytes.length || !/^xref[ \t\r\n]/.test(s.slice(xref,xref+5))) fail('pdf-classic-xref-unconfirmed');
    const ranges=[];
    let cursor=0;
    const re=/[ \t\r\n]stream(?:\r\n|\n)/g;
    for(let n=0;n<LIMITS.segments;++n) {
        re.lastIndex=cursor;
        const m=re.exec(s);
        if(!m) {
            if(!ranges.length) fail('pdf-no-confirmed-simple-stream');
            return {end:bytes.length,ranges,structure:'pdf-limited-classic-stream-bounds',
                decode:{status:'not-performed',reason:'pdf-no-content-decoder'}};
        }
        const begin=m.index+m[0].length;
        if(m.index>=xref) fail('pdf-stream-after-xref');
        const dict=/(?:^|[\r\n])[0-9]{1,10}[ \t]+[0-9]{1,5}[ \t]+obj[ \t\r\n]*<<([^<>]{1,2048})>>[ \t\r\n]*$/.exec(s.slice(Math.max(0,m.index-3072),m.index));
        if(!dict || /[%()]/.test(dict[1])) fail('pdf-complex-dictionary');
        const lengths=dict[1].match(/\/Length\b/g)||[];
        const len=/(?:^|\s)\/Length\s+([0-9]{1,8})(?=\s*(?:\/|$))/.exec(dict[1]);
        if(lengths.length!==1 || !len) fail('pdf-indirect-or-complex-length');
        const end=begin+Number(len[1]);
        const closing=/^(?:\r\n|\r|\n)endstream[ \t\r\n]+endobj(?=[ \t\r\n]|$)/.exec(s.slice(end,end+64));
        if(end>xref || !closing) fail('pdf-stream-boundary');
        const filters=dict[1].match(/\/Filter\b/g)||[];
        const simple=filters.length===1 && /(?:^|\s)\/Filter\s+\/(?:FlateDecode|DCTDecode|JPXDecode|LZWDecode)(?=\s*(?:\/|$))/.test(dict[1]);
        ranges.push(range(begin,end,simple?'pdf-simple-filtered-stream':'pdf-other-stream'));
        cursor=end+closing[0].length;
    }
    fail('pdf-stream-budget');
}

function openingKind(bytes,i) {
    const lower=b=>b>=65&&b<=90?b+32:b;
    const c=lower(bytes[i+2]), d=lower(bytes[i+3]), e=lower(bytes[i+4]), f=bytes[i+5];
    const space=f===undefined || f===32 || (f>=9 && f<=13);
    if(c===112 && d===104 && e===112 && space) return 'full_php_tags';
    if(c===61) return 'echo_tags';
    if(c===120 && d===109 && e===108 && (space || f===63)) return 'xml_tags';
    return 'other_short_pairs';
}
function openingCount(bytes) {
    const result={pairs:0,full_php_tags:0,echo_tags:0,xml_tags:0,other_short_pairs:0,backticks:0};
    for (let i=0;i<bytes.length;++i) {
        if(bytes[i]===96) ++result.backticks;
        if(bytes[i]!==60 || bytes[i+1]!==63) continue;
        ++result.pairs; ++result[openingKind(bytes,i)];
    }
    return result;
}
/**
 * Additional read-only evidence about bytes after a recognized ending.
 * A second header is not a validity or safety verdict. Never discard trailers.
 * Only check the start of the trailer, no extraction or recursive decoding.
 */
function inspectTrailer(bytes, layout) {
    if (!layout) return {status:'not-confirmed'};
    const tail=bytes.subarray(layout.end);
    if (!tail.length) return {status:'absent',bytes:0};
    const format=signature(tail);
    let status='unidentified-data', nestedStructure=null, nestedTrailingBytes=null;
    if (format==='jpeg') {
        status='jpeg-header-at-start';
        try {
            const nested=jpeg(tail);
            status='jpeg-segment-bounds-at-start';
            nestedStructure=nested.structure;
            nestedTrailingBytes=tail.length-nested.end;
        } catch { status='jpeg-header-unconfirmed'; }
    } else if (format==='png' || format==='pdf') {
        status=format+'-header-at-start';
    } else if (tail.every(b=>b===0 || b===9 || b===10 || b===13 || b===32)) {
        status='padding-byte-pattern';
    }
    return {status,bytes:tail.length,format,nested_structure:nestedStructure,
        nested_trailing_bytes:nestedTrailingBytes};
}
function inspectBuffer(bytes, declared=null, reportedOffset=null, reportedBacktick=false) {
    if (!Buffer.isBuffer(bytes) || bytes.length>LIMITS.file) fail('Ongeldige of te grote bronbuffer.');
    const format=signature(bytes), raw=openingCount(bytes);
    let structure='unconfirmed', reason='format-unsupported', layout=null;
    try {
        if(format==='png') layout=png(bytes);
        else if(format==='jpeg') layout=jpeg(bytes);
        else if(format==='pdf') layout=pdf(bytes);
        if(layout) {structure=layout.structure;reason=null;}
    } catch(e) {reason=/^(png|jpeg|pdf)-[a-z-]+$/.test(e.message)?e.message:'structure-error';}
    const regions={}, fullRegions={}, examples=[];
    const reported={offset:isInt(reportedOffset)?reportedOffset:null, present:null,region:null,backtick_alert:reportedBacktick};
    let index=0, processed=0;
    const locate=(offset,size=1) => {
        if(!layout) return 'unconfirmed';
        if(offset>=layout.end) return 'trailing-data';
        while(index<layout.ranges.length && layout.ranges[index].end<=offset) ++index;
        const r=layout.ranges[index];
        return r && r.start<=offset ? (offset+size<=r.end?r.region:'boundary-crossing')
            : 'container-other';
    };
    for(let at=0;at<bytes.length;++at) {
        if(bytes[at]!==60 || bytes[at+1]!==63) continue;
        if(processed>=LIMITS.markers) break;
        ++processed;
        const region=locate(at,2);
        count(regions,region);
        const kind=openingKind(bytes,at);
        if(kind==='full_php_tags') count(fullRegions,region);
        // Metrics only, no byte windows or executable source in output.
        if(examples.length<8) examples.push({offset:at,region});
        if(at===reported.offset) {reported.present=true;reported.region=region;reported.kind=kind;}
    }
    if(reported.offset!==null && reported.present===null) {
        reported.present=bytes[reported.offset]===60 && bytes[reported.offset+1]===63;
        if(reported.present) {index=0;reported.region=locate(reported.offset,2);reported.kind=openingKind(bytes,reported.offset);}
    }
    const trailer=layout?openingCount(bytes.subarray(layout.end)):null;
    const trailingEvidence=inspectTrailer(bytes,layout);
    return {format,declared_format:declared,format_matches:declared?declared===format:null,
        bytes:bytes.length,structure,reason,decode:layout?.decode??{status:'not-checked'},
        trailing_bytes:layout?bytes.length-layout.end:null, trailing_opening_pairs:trailer?.pairs??null,
        trailing_full_php_tags:trailer?.full_php_tags??null,trailing_evidence:trailingEvidence,
        raw,marker_regions:regions,full_tag_regions:fullRegions,marker_locations_complete:processed===raw.pairs,
        marker_locations_counted:processed,reported, marker_examples:examples};
}

function selected(row) {
    return FORMATS.includes(row.binary_format) || declaredFormat(row.path)!==null;
}
function verify(scanPath, sourcePath, details=false) {
    const scan=loadScan(scanPath), root=directory(sourcePath);
    // Compare canonical locations but never follow a path supplied only by the report.
    if(!same(root, localAbsolute(scan.m.root_path))) fail('Opgegeven bron komt niet overeen met de scan.');
    separate(scan.root,root);
    const targets=scan.findings.filter(selected).sort((a,b)=>LEVELS.indexOf(a.severity)-LEVELS.indexOf(b.severity));
    let total=0, index=0;
    const rows=[], summary={selected:targets.length,not_selected:scan.findings.length-targets.length,
        detail_rows_omitted:details?Math.max(0,targets.length-LIMITS.selected):0,
        inspected:0,incomplete:0,by_format:{},by_original_severity:{},structures:{},
        decode_status:{},marker_regions:{},full_tag_regions:{},reported_marker_regions:{},reported_backtick_by_region:{},
        not_selected_by_severity:{},trailing_evidence_types:{},files_with_trailing_data:0,files_with_full_php_tag:0,
        files_with_trailing_full_php_tag:0,files_with_reported_backtick_alert:0,
        files_with_png_filtered_rows_verified:0,files_with_opening_pairs_in_filtered_rows:0,files_with_full_tags_in_filtered_rows:0,
        files_with_reported_marker_not_reproduced:0,files_with_reported_marker_not_stored:0,
        files_with_incomplete_marker_location_count:0,files_with_format_mismatch:0,files_with_unconfirmed_structure:0,
        priority_evidence:{selected:0,inspected:0,incomplete:0,by_format:{},structures:{},decode_status:{},
            reported_marker_regions:{},reported_backtick_by_region:{},files_with_full_php_tag:0,
            files_with_trailing_data:0,files_with_trailing_full_php_tag:0,files_with_png_filtered_rows_verified:0,
            files_with_reported_marker_not_reproduced:0}};
    for(const row of scan.findings) if(!selected(row)) count(summary.not_selected_by_severity,row.severity);
    for(const row of targets) {
        const n=++index;
        const backtick=Array.isArray(row.indicators) && row.indicators.some(x=>typeof x==='string' && /backtick/i.test(x));
        const out={number:n,original_severity:row.severity,original_score:typeof row.score==='number'?row.score:null,
            original_binary_quality:['credible','ambiguous','unknown','none'].includes(row.binary_marker_quality)?row.binary_marker_quality:null,
            original_marker_region:typeof row.binary_marker_region==='string'&&/^[a-z-]{1,48}$/.test(row.binary_marker_region)?row.binary_marker_region:null,
            original_probe_status:['sampled','full','incomplete','not-needed'].includes(row.probe_status)?row.probe_status:null,
            original_php_status:['complete','incomplete','not-candidate'].includes(row.php_status)?row.php_status:null,
            reported_backtick_alert:backtick};
        if(details) out.path=row.path;
        count(summary.by_original_severity,row.severity);
        const priority=['critical','high'].includes(row.severity)?summary.priority_evidence:null;
        if(priority) ++priority.selected;
        if(backtick) ++summary.files_with_reported_backtick_alert;
        try {
            if(n>LIMITS.selected || total>=LIMITS.total) fail('verification-budget');
            if(scan.inventory.get(row.path)!=='processed') fail('inventory-not-processed');
            const bytes=read(root,row.path,Math.min(LIMITS.file,LIMITS.total-total));total+=bytes.length;
            const result=inspectBuffer(bytes,declaredFormat(row.path),row.binary_marker_offset,backtick);
            // Do not export individual marker offsets or identity by default.
            const {marker_examples,...metrics}=result;
            Object.assign(out,metrics,{status:'inspected'});
            if(details) out.marker_examples=marker_examples;
            else delete out.reported.offset;
            ++summary.inspected;
            count(summary.by_format,result.format);
            count(summary.structures,result.structure);
            count(summary.decode_status,result.decode.status);
            for(const [region,value] of Object.entries(result.marker_regions)) count(summary.marker_regions,region,value);
            for(const [region,value] of Object.entries(result.full_tag_regions)) count(summary.full_tag_regions,region,value);
            count(summary.reported_marker_regions,result.reported.region??'not-reproduced-or-not-stored');
            if(backtick) count(summary.reported_backtick_by_region,result.reported.region??'not-reproduced-or-not-stored');
            if(result.trailing_bytes>0) {
                ++summary.files_with_trailing_data;
                count(summary.trailing_evidence_types,result.trailing_evidence.status);
            }
            if(result.raw.full_php_tags>0) ++summary.files_with_full_php_tag;
            if(result.trailing_full_php_tags>0) ++summary.files_with_trailing_full_php_tag;
            if(result.reported.present===false) ++summary.files_with_reported_marker_not_reproduced;
            if(result.reported.present===null) ++summary.files_with_reported_marker_not_stored;
            if(!result.marker_locations_complete) ++summary.files_with_incomplete_marker_location_count;
            if(result.format_matches===false) ++summary.files_with_format_mismatch;
            if(result.structure==='unconfirmed') ++summary.files_with_unconfirmed_structure;
            if(priority) {
                ++priority.inspected;
                count(priority.by_format,result.format);
                count(priority.structures,result.structure);
                count(priority.decode_status,result.decode.status);
                count(priority.reported_marker_regions,result.reported.region??'not-reproduced-or-not-stored');
                if(backtick) count(priority.reported_backtick_by_region,result.reported.region??'not-reproduced-or-not-stored');
                if(result.raw.full_php_tags>0) ++priority.files_with_full_php_tag;
                if(result.trailing_bytes>0) ++priority.files_with_trailing_data;
                if(result.trailing_full_php_tags>0) ++priority.files_with_trailing_full_php_tag;
                if(result.decode.status==='filtered-rows-verified') ++priority.files_with_png_filtered_rows_verified;
                if(result.reported.present===false) ++priority.files_with_reported_marker_not_reproduced;
            }
            if(result.decode.status==='filtered-rows-verified') {
                ++summary.files_with_png_filtered_rows_verified;
                if(result.decode.raw_opening_pairs_in_filtered_rows>0) ++summary.files_with_opening_pairs_in_filtered_rows;
                if(result.decode.raw_full_tags_in_filtered_rows>0) ++summary.files_with_full_tags_in_filtered_rows;
            }
        } catch(e) {
            // Fixed reason codes; never print exception text containing paths.
            const msg=e.message;
            out.status='incomplete'; out.reason=msg==='verification-budget'?msg:msg==='inventory-not-processed'?msg
                :msg==='Leeslimiet overschreden.'?'file-or-total-byte-budget':'file-unavailable-or-changed';
            ++summary.incomplete;
            if(priority) ++priority.incomplete;
        }
        if(details && n<=LIMITS.selected) rows.push(out);
    }
    scan.snapshot();
    return {schema:'hkl-tng-binary-verification-v1',scan_id:scan.m.scan_id,
        scan_version:scan.m.version, detection_revision:scan.r.detection_revision??null,
        scan_tally:scan.tally, inventory_files:scan.inventory.size, original_findings:scan.findings.length,
        inspected_bytes:total, limits:LIMITS, summary, ...(details?{rows}:{}),
        limitations:['Read-only diagnostic, original risk scores unchanged.',
            'Source hashes from original path inventory are unavailable; current bytes only.',
            'PNG checks chunk bounds, CRC and bounded zlib filtered rows, not pixel reconstruction or all metadata.',
            'JPEG checks frame/segment/scan bounds only, not entropy decoding.',
            'Trailing bytes are never discarded; a second JPEG boundary or padding pattern does not establish safety.',
            'PDF checks a limited classical direct-length stream envelope only, not document content.',
            'Raw marker and backtick counts are byte evidence, not execution evidence or a malware verdict.',
            'Unsupported, partial or missing evidence must remain for manual review.']};
}
function compare(beforePath, afterPath, details=false) {
    const a=loadScan(beforePath), b=loadScan(afterPath);
    if(!same(localAbsolute(a.m.root_path),localAbsolute(b.m.root_path))
        || a.m.version!==b.m.version || a.m.map_profile!==b.m.map_profile || a.m.include_hkl_iocs!==b.m.include_hkl_iocs)
        fail('Scans hebben verschillende bron of instellingen.');
    const added=[...b.inventory.keys()].filter(x=>!a.inventory.has(x));
    const removed=[...a.inventory.keys()].filter(x=>!b.inventory.has(x));
    const changedStatus=[...a.inventory.keys()].filter(x=>b.inventory.has(x)&&a.inventory.get(x)!==b.inventory.get(x));
    a.snapshot();b.snapshot();
    const out={schema:'hkl-tng-inventory-difference-v1',before:a.m.scan_id,after:b.m.scan_id,
        before_files:a.inventory.size,after_files:b.inventory.size,added_count:added.length,removed_count:removed.length,
        changed_status_count:changedStatus.length,note:'Path inventory only; no source content comparison.'};
    if(details) Object.assign(out,{added,removed,changed_status:changedStatus});
    return out;
}

function main(args) {
    if(args[0]==='verify' && (args.length===3 || (args.length===4 && args[3]==='--details')))
        return verify(args[1],args[2],args[3]==='--details');
    if(args[0]==='compare' && (args.length===3 || (args.length===4 && args[3]==='--details')))
        return compare(args[1],args[2],args[3]==='--details');
    fail('Gebruik: verify <scanmap> <lokale TNG-bronmap> [--details] | compare <oude scanmap> <nieuwe scanmap> [--details]');
}
module.exports={crc32,inspectBuffer,loadScan,verify,compare,LIMITS};
if(require.main===module) {
    try {const result=main(process.argv.slice(2)); console.log(JSON.stringify(result,null,2));}
    catch(e) {
        // OS exception messages can contain private paths. Do not expose them.
        const safe=e.code?'Lokale map of bestand niet toegankelijk.':e instanceof SyntaxError?'JSON-rapport niet geldig.':
            e instanceof TypeError?'Ongeldige rapportvorm of codering.':e.message;
        console.error('[FOUT] '+safe);
        process.exitCode=1;
    }
}
