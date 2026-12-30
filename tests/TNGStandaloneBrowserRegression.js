'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.join(__dirname,'../distribution/tng/standalone');
const read = p => fs.readFileSync(path.join(root,p),'utf8').replace(/\r\n/g,'\n');
const id = 'HKL-TNG-20261230-100000-aaaaaaaaaa';
const inventory = {scan_id:id,platform:'TNG',status:'completed',total_files:3};
const progress = (n,status='running',override={}) => ({
    scan_id:id,platform:'TNG',map_profile:'standard',include_hkl_iocs:false,
    distribution_policy:'tng-standard-v1',processed_records:n,total_records:3,
    percentage:n/3*100,status, ...override
});
const js = 'public/assets/js/';
const {HKLTngRunner,HKLTngApi,HKLTngDashboard} = require(path.join(root,js,'standalone-dashboard.js'));

function fakeApi(responses) {
    return {calls:[],async call(action,payload) {
        this.calls.push([action,payload]);
        assert.ok(responses.length,'Unexpected request: '+action);
        const item=responses.shift();
        if(item instanceof Error) throw item;
        return item;
    }};
}
function mockDocument(lang='nl') {
    const elements=new Map();
    function make(tag='div') {
        const classes=new Set();
        return {tag,children:[],events:{},textContent:'',value:'',hidden:false,disabled:false,
            classList:{add(...names){names.forEach(n=>classes.add(n));},remove(...names){names.forEach(n=>classes.delete(n));}},
            appendChild(n){this.children.push(n);return n;},
            replaceChildren(){this.children=[];},
            setAttribute(name,value){this[name]=value;},
            removeAttribute(a){delete this[a];},
            addEventListener(name,fn){this.events[name]=fn;},
            set innerHTML(_){throw new Error('Untrusted HTML sink');}
        };
    }
    return {documentElement:{lang},getElementById(key){if(!elements.has(key))elements.set(key,make());return elements.get(key);},createElement:make};
}
function browserContext(lang) {
    const doc=mockDocument(lang);
    const context=vm.createContext({document:doc,window:{localStorage:null},fetch:async()=>{throw Error('Network disabled in fixture');},setTimeout,Date,Uint8Array});
    for(const f of ['standalone-language.js','standalone-ui.js','binary-review-panel.js','standalone-dashboard.js']) {
        const source=f==='binary-review-panel.js'?fs.readFileSync(path.join(__dirname,'../public/assets/js',f),'utf8'):read(js+f);
        vm.runInContext(source,context,{filename:f});
    }
    return {doc,context,UI:context.window.TNGStandaloneUI,language:context.window.TNGStandaloneLanguage};
}
function texts(node) {return [node.textContent,...node.children.flatMap(texts)].join(' ');}

test('Both languages load in browser order without script or global-name conflicts',()=>{
    for(const lang of ['nl','en']){
        const b=browserContext(lang);
        assert.equal(b.language.lang,lang);
        assert.equal(typeof b.context.window.HKLBinaryReview.mount,'function');
        assert.equal(b.UI.percent(12.5),lang==='nl'?'12,50%':'12.50%');
        assert.equal(b.UI.seconds(null),lang==='nl'?'Niet gemeten':'Not measured');
    }
});
test('English evidence rendering localizes labels but preserves original evidence',()=>{
    const b=browserContext('en'),literal='<img src=x onerror=alert(1)>';
    const row=b.UI.renderFindingRow(b.doc,{severity:'high',score:85,confidence:75,score_basis:'php-patterns',
        path:literal,reason:'Oorspronkelijke Nederlandse reden',indicators:[literal],analysis_status:'incomplete',probe_status:'sampled',
        reductions:['Originele context'],evidence:[{severity:'high',reason:literal},{severity:'low',reason:'Origineel'}]});
    for(const s of ['High / 85','Confidence (indicative): 75%','PHP analysis','Analysis incomplete','Sampled file inspection',
        '2 underlying findings','Oorspronkelijke Nederlandse reden',literal,'Originele context']) assert.ok(texts(row).includes(s),s);
});
test('Dutch dashboard maintains Dutch labels and localized numeric format',()=>{
    const b=browserContext('nl');
    assert.equal(b.UI.number(1234),'1.234');
    assert.match(texts(b.UI.renderFindingRow(b.doc,{severity:'medium',score:60})),/Middel \/ 60/);
});
test('Standard runner starts with only scan ID and path, then completes through batch',async()=>{
    const api=fakeApi([{inventory},{inventory,progress:progress(0,'pending')},{progress:progress(3,'completed')}]);
    const result=await new HKLTngRunner(api).run(id,{scan_path:'D:/fixture'});
    assert.equal(result.paused,false);
    assert.deepEqual(api.calls[0],['start',{scan_id:id,scan_path:'D:/fixture'}]);
    assert.deepEqual(api.calls.map(x=>x[0]),['start','open','batch']);
});
test('Runner rejects additional or empty settings before any API request',async()=>{
    for(const settings of [{scan_path:'D:/fixture',use_hkl_profile:true},{scan_path:'x',include_hkl_iocs:false},
        {scan_path:'x',scan_id:'other'},{scan_path:''}]) {
        const api=fakeApi([]);
        await assert.rejects(new HKLTngRunner(api).run(id,settings));
        assert.equal(api.calls.length,0);
    }
});
test('Non-standard, legacy, other-platform and inconsistent checkpoints fail closed',async()=>{
    for(const p of [progress(3,'completed',{map_profile:'HKL'}),progress(3,'completed',{include_hkl_iocs:true}),
        progress(3,'completed',{distribution_policy:undefined}),progress(3,'completed',{platform:'MediaWiki'}),progress(2,'completed')]){
        await assert.rejects(new HKLTngRunner(fakeApi([{inventory,progress:p}])).run(id));
    }
});
test('Pause and resume use the same local standard scan ID',async()=>{
    const api=fakeApi([{inventory,progress:progress(0,'pending')},{progress:progress(1)},
        {inventory,progress:progress(1)},{progress:progress(3,'completed')}]);
    let paused=false;
    const runner=new HKLTngRunner(api,{onProgress(p){if(!paused&&p.processed_records===1){paused=true;runner.pause();}}});
    assert.equal((await runner.run(id)).paused,true);
    assert.equal((await runner.run(id)).paused,false);
    assert.ok(api.calls.every(x=>x[1].scan_id===id));
});
test('Report paging plus failure clears stale rows rather than implying zero findings',async()=>{
    const doc=mockDocument(),row={severity:'low',path:'x.php',score:25};
    const api=fakeApi([{severity:null,page:{offset:0,items:[row],total:2,has_more:true}},
        {severity:null,page:{offset:1,items:[row],total:2,has_more:false}},new Error('offline')]);
    const d=new HKLTngDashboard(doc,api);d.finished=true;d.scanId=id;
    await d.firstPage();assert.match(doc.getElementById('page-status').textContent,/1–1 van 2/);
    await d.loadPage(1,[0]);assert.equal(doc.getElementById('previous-page').disabled,false);
    await d.firstPage();assert.equal(doc.getElementById('findings-body').children.length,0);
    assert.match(doc.getElementById('page-status').textContent,/niet geladen/);
});
test('Language control is disabled during scan and report requests',()=>{
    const d=new HKLTngDashboard(mockDocument(),fakeApi([]));
    d.busy=true;d.lockControls();
    assert.equal(d.el('language-select').disabled,true);
    let stopped=false;d.el('language-form').events.submit({preventDefault(){stopped=true;}});
    assert.equal(stopped,true);
    d.busy=false;d.reportBusy=true;d.lockControls();
    assert.equal(d.el('language-apply').disabled,true);
    d.reportBusy=false;d.lockControls();
    assert.equal(d.el('language-apply').disabled,false);
});
test('API uses same-origin JSON POST, validates response identity',async()=>{
    const api=new HKLTngApi(async(url,opts)=>{
        assert.equal(url,'/tng-api.php?action=open');
        assert.equal(opts.headers['X-HKL-Local'],'1');
        assert.equal(opts.credentials,'same-origin');
        assert.equal(opts.method,'POST');
        return {ok:true,json:async()=>({success:true,scan_id:'wrong'})};
    });
    await assert.rejects(api.call('open',{scan_id:id}));
});
test('Dashboard has unique DOM IDs, no internal profile option or MediaWiki navigation',()=>{
    const html=read('public/index.php');
    const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);
    assert.equal(ids.length,new Set(ids).size);
    assert.doesNotMatch(html,/MediaWiki|id="map_profile"|id="include_hkl_iocs"|value="HKL"/i);
    for(const key of [...read(js+'standalone-dashboard.js').matchAll(/this\.(?:el|set|show)\('([^']+)'(?=[,)])/g)].map(m=>m[1]))
        assert.ok(ids.includes(key),key);
    for (const severity of ['critical','high','medium','low']) assert.ok(ids.includes('count-'+severity));
});
test('Launcher binds loopback and confirms own health token before opening browser',()=>{
    const s=read('bin/start-tng.ps1');
    assert.match(s,/"127\.0\.0\.1:\$Port"/);
    assert.match(s,/\$reply -ceq \$token/);
    assert.ok(s.indexOf('if (!$ready)')<s.indexOf('Start-Process $url'));
    assert.match(s,/HKL_PHP_BINARY/);
    assert.match(s,/echo PHP_BINARY;/);
    assert.doesNotMatch(s,/Stop-Process\s+-Name|0\.0\.0\.0|ExecutionPolicy\s+Bypass/i);
    assert.match(read('start-tng.cmd'),/-NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0bin\\start-tng.ps1"/);
});
test('Standalone routes use standard-only bootstrap and explicit static asset allowlist',()=>{
    const boot=read('bin/standalone-bootstrap.php'),router=read('bin/standalone-router.php');
    assert.match(boot,/PHP_SAPI !== 'cli-server'/);
    assert.match(boot,/TNGDashboardController::isLocal/);
    assert.match(boot,/!TNGDistributionPolicy::STANDARD_ONLY/);
    assert.match(router,/isset\(\$assets\[\$path\]\)/);
    assert.doesNotMatch(router,/return false/);
    assert.match(read('public/tng-api.php'),/array_diff\(array_keys\(\$request\), \['scan_id', 'scan_path'\]\)/);
});
