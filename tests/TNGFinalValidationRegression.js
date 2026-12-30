'use strict';

const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const validator=require('../bin/validate-release.js');
const checker=require('../bin/check-0003e-git.js');
const builder=require('../bin/tng-release-builder.js');
const root=path.resolve(__dirname,'..');

test('PHP summaries support legacy, skipped, failed and HTTP syntax, not missing or duplicate counts',()=>{
    for(const text of ['33/33 tests geslaagd.','33/33 geslaagd; 0 overgeslagen; 0 mislukt.'])
        assert.deepEqual(validator.phpSummary(text),{passed:33,total:33,skipped:0,failed:0});
    assert.deepEqual(validator.phpSummary('28/29 tests geslaagd; 1 overgeslagen; 0 mislukt.\r\n'),{passed:28,total:29,skipped:1,failed:0});
    assert.deepEqual(validator.phpSummary('15/16 tests geslaagd; 1 mislukt.'),{passed:15,total:16,skipped:0,failed:1});
    for(const text of ['','1/2 tests geslaagd; 2 overgeslagen; 0 mislukt.','0/0 tests geslaagd.','1/1 tests geslaagd.\n1/1 tests geslaagd.'])
        assert.equal(validator.phpSummary(text),null);
});
test('Nested policy suite requires both summaries; child fixture is not counted twice',()=>{
    const child='Standaardfixture: 13/13 geslaagd; 0 overgeslagen; 0 mislukt.';
    const parent='Ontwikkelprofiel + fixturetest: 5/5 geslaagd; 0 overgeslagen; 0 mislukt.';
    assert.deepEqual(validator.policySummary(child+'\r\n'+parent+'\r\n'),{
        nested:{passed:13,total:13,skipped:0,failed:0},outer:{passed:5,total:5,skipped:0,failed:0}});
    for(const value of [parent,child,parent+'\n'+child,child+'\n'+parent+'\n'+parent,
        child.replace('13/13','12/13').replace('0 mislukt','1 mislukt')+'\n'+parent])
        assert.equal(validator.policySummary(value),null);
});
test('TAP counts never treat TODO or cancellation as success and reject malformed summaries',()=>{
    const tap=(pass,fail,cancelled,skipped,todo)=>[
        '# tests '+(pass+fail+cancelled+skipped+todo),'# pass '+pass,'# fail '+fail,
        '# cancelled '+cancelled,'# skipped '+skipped,'# todo '+todo].join('\r\n');
    assert.deepEqual(validator.nodeSummary(tap(15,0,0,1,0)),{passed:15,total:16,skipped:1,failed:0});
    assert.deepEqual(validator.nodeSummary(tap(15,1,1,1,1)),{passed:15,total:19,skipped:1,failed:3});
    assert.equal(validator.nodeSummary(tap(0,0,0,0,0)),null);
    assert.equal(validator.nodeSummary(tap(1,0,0,0,0)+'\n# pass 1'),null);
    assert.equal(validator.nodeSummary(tap(1,0,0,0,0).replace('# pass 1','# pass 2')),null);
});
test('Final validation explicitly covers all regression groups and each locked PHP and JS executable source',()=>{
    for(const [suffix,files] of [['.php',validator.PHP_SUITES],['.js',validator.JS_SUITES]]){
        const tests=fs.readdirSync(path.join(root,'tests')).filter(f=>f.endsWith('Regression'+suffix)).map(f=>'tests/'+f);
        assert.deepEqual([...files].sort(),tests.sort());
        assert.equal(new Set(files).size,files.length);
    }
    const lock=builder.loadLock(root);
    for(const row of lock.sources){
        if(row.source.endsWith('.php')||row.source.endsWith('.php.dist'))assert.ok(validator.PHP_LINT.includes(row.source),row.source);
        if(row.source.endsWith('.js'))assert.ok(validator.JS_CHECK.includes(row.source),row.source);
        if(row.source.endsWith('.js.dist'))assert.equal(validator.JS_VARIANT,row.source);
    }
    assert.equal(lock.version,'0.1.0-dev.4e.1');
    assert.equal(lock.public_release,false);
    assert.equal(lock.license_status,'unconfirmed');
});
test('Approved Git path list is fixed; no runtime reports, code fixtures from sources or wildcard staging',()=>{
    const paths=checker.loadPaths(root);
    for(const name of ['README.md','bin/validate-release.js','bin/check-0003e-git.js','docs/COMMIT_0003e_FILES.txt',
        'distribution/tng/release-sources.json','tests/TNGFinalValidationRegression.js','tests/TNGStandaloneHttpRegression.php'])
        assert.ok(paths.includes(name),name);
    assert.equal(paths.some(p=>/^(?:storage|vendor|\.git)\//i.test(p)),false);
    for(const bad of ['storage/scans/a.json\n','docs/../secret.txt\n','app//test.php\n','docs/*.md\n','/etc/passwd\n','docs/a\ndocs/A\n','docs/.env\n'])
        assert.throws(()=>checker.listPaths(bad));
});
test('Git status parser rejects deletions, renames, type changes and conflicts',()=>{
    assert.deepEqual(checker.statusRows(' M README.md\0?? docs/guide.md\0'),[{code:' M',name:'README.md'},{code:'??',name:'docs/guide.md'}]);
    for(const code of [' D','R ',' T','UU','!!'])assert.throws(()=>checker.statusRows(code+' README.md\0'));
    assert.throws(()=>checker.statusRows('M  README.md'));
});
function fixture(t){
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hkl-final-git-'));
    t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
    function git(...args){
        const r=spawnSync('git',args,{cwd:dir,shell:false,encoding:'utf8',windowsHide:true});
        assert.equal(r.status,0,r.stderr);return r.stdout.trim();
    }
    function put(name,text){
        const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,text);
    }
    git('init','-q');git('config','user.name','Local Fixture');git('config','user.email','fixture@example.invalid');
    git('config','core.autocrlf','false');git('config','core.safecrlf','false');git('config','commit.gpgsign','false');
    put('.gitignore','/storage/scans/*\n!/storage/scans/.gitkeep\n');
    // Match the five tracked storage placeholders in the real 0003d baseline.
    const placeholders=['cache','logs','reports','scans','temp'].map(name=>'storage/'+name+'/.gitkeep');
    for(const name of placeholders)put(name,'');
    put('README.md','Baseline\n');
    git('add','--','.gitignore',...placeholders,'README.md');git('commit','-qm','Baseline fixture');
    const baseline=git('rev-parse','HEAD'),paths=['README.md','docs/guide.md'];
    put('README.md','Updated fixture\n');put('docs/guide.md','Guide fixture\n');
    return {dir,git,put,baseline,paths,check:mode=>checker.checkGit(dir,mode,baseline,paths)};
}
test('Real Git pre-stage and staged scope pass without writing index or committing',t=>{
    const f=fixture(t);
    const before=f.git('status','--porcelain');assert.equal(f.check('pre-stage').changed,2);
    assert.equal(f.git('status','--porcelain'),before);
    f.git('add','--',...f.paths);assert.equal(f.check('staged').changed,2);
    assert.equal(f.git('rev-parse','HEAD'),f.baseline);
});
test('Unexpected file or wrong baseline blocks Git scope check',t=>{
    const f=fixture(t);f.put('other.txt','Unplanned fixture\n');
    assert.throws(()=>f.check('pre-stage'),/Onverwachte wijzigingen/);
    assert.throws(()=>checker.checkGit(f.dir,'pre-stage','0'.repeat(40),f.paths),/HEAD wijkt af/);
});
test('Staged check rejects unstaged modifications and pre-stage refuses an existing index change',t=>{
    const f=fixture(t);f.git('add','--',...f.paths);
    assert.throws(()=>f.check('pre-stage'),/al staged/);
    f.put('README.md','Unstaged after staging\n');
    assert.throws(()=>f.check('staged'),/Niet alle/);
});
test('Tracked local storage and whitespace errors block scope check',t=>{
    const f=fixture(t);
    assert.equal(f.check('pre-stage').changed,2);
    for(const name of ['storage/scans/local.json','storage/temp/local.json','storage/tmp/.gitkeep']){
        f.put(name,'{}\n');f.git('add','-f','--',name);
        assert.throws(()=>f.check('pre-stage'),/opslagbestanden/);
        f.git('reset','--',name);fs.unlinkSync(path.join(f.dir,name));
    }
    f.put('README.md','Whitespace \n');f.git('add','--',...f.paths);
    assert.throws(()=>f.check('staged'),/Whitespacecontrole/);
});

test('Git root validation refuses a nested directory even without comparing differently spelled absolute paths',t=>{
    const f=fixture(t);
    assert.equal(f.check('pre-stage').changed,2);
    assert.throws(()=>checker.checkGit(path.join(f.dir,'docs'),'pre-stage',f.baseline,['guide.md']),
        /hoofdrepository/);
});
