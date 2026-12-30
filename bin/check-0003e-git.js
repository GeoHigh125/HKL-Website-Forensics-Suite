'use strict';
// Read-only scope check before a local development commit; no add/commit/push.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {spawnSync}=require('node:child_process');
const ROOT=path.resolve(__dirname,'..');
const BASELINE='9bb509b8ee0325cd67cd957052d7913d477836a4';
const LIST='docs/COMMIT_0003e_FILES.txt';
const LIST_SHA='6bc045aeb318e33a09308f42dc5b55a4c6fc23c1c00fe6a9f1e97c63b5072a77';
const fail=message=>{throw new Error(message);};
const norm=p=>process.platform==='win32'?path.normalize(p).toLowerCase():path.normalize(p);
function git(root,args,accept=[0]){
    const r=spawnSync('git',args,{cwd:root,shell:false,encoding:'utf8',windowsHide:true,
        timeout:30000,maxBuffer:4*1024*1024,env:{...process.env,GIT_OPTIONAL_LOCKS:'0'}});
    if(r.error||!accept.includes(r.status)||r.signal)fail('Git-controle mislukt: '+args[0]+'.');
    return r;
}
function listPaths(text){
    const value=text.replace(/\r\n/g,'\n');
    if(!value.endsWith('\n')||value.includes('\r')||value.startsWith('\uFEFF'))fail('Ongeldige bestandslijst.');
    const paths=value.slice(0,-1).split('\n');
    if(!paths.length||paths.length>300||new Set(paths.map(p=>p.toLowerCase())).size!==paths.length
        ||paths.some(p=>!(p==='README.md'||/^(app|bin|distribution|docs|public|tests)\/[A-Za-z0-9._/-]+$/.test(p))
            ||p.split('/').some(s=>!s||s==='.'||s==='..'||s.startsWith('.'))))fail('Ongeldig of dubbel pad in bestandslijst.');
    return paths;
}
function loadPaths(root){
    const data=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(fs.readFileSync(path.join(root,LIST)));
    const normalized=data.replace(/\r\n/g,'\n');
    if(crypto.createHash('sha256').update(normalized,'utf8').digest('hex')!==LIST_SHA)
        fail('Bestandslijst wijkt af; geen automatische goedkeuring.');
    return listPaths(normalized);
}
function statusRows(output){
    if(output==='')return [];
    if(!output.endsWith('\0'))fail('Ongeldige Git-status.');
    return output.slice(0,-1).split('\0').map(row=>{
        if(row.length<4||row[2]!==' '||!(/^(?:\?\?|[ AM][ M])$/.test(row.slice(0,2)))||row.slice(0,2)==='  ')
            fail('Onverwachte Git-status (verwijdering, conflict, hernoeming of typewijziging).');
        return {code:row.slice(0,2),name:row.slice(3)};
    });
}
function checkGit(root,mode,baseline,paths){
    if(!['pre-stage','staged'].includes(mode))fail('Gebruik: node bin/check-0003e-git.js pre-stage | staged');
    // On Windows Git and Node can spell the same directory using different
    // short (8.3) and long names. Ask Git directly whether cwd is its root
    // instead of comparing two path spellings. Use the native realpath for
    // the subsequent physical containment checks, also on Windows.
    const real=fs.realpathSync.native(root);
    if(git(real,['rev-parse','--is-inside-work-tree']).stdout.trim()!=='true'
        ||git(real,['rev-parse','--show-prefix']).stdout.trim()!=='')
        fail('Voer de controle vanuit de hoofdrepository uit.');
    if(git(real,['rev-parse','HEAD']).stdout.trim()!==baseline)fail('HEAD wijkt af van gecontroleerde Commit 0003d. Beoordeel eerst de repository.');
    const allowed=new Set(paths);
    for(const name of paths){
        const full=path.join(real,name),info=fs.lstatSync(full);
        if(!info.isFile()||info.isSymbolicLink()||info.nlink!==1||norm(fs.realpathSync.native(full))!==norm(full))
            fail('Geen regulier lokaal projectbestand: '+name);
    }
    const tracked=git(real,['ls-files','-z','--','storage']).stdout.split('\0').filter(Boolean);
    const placeholders=new Set(['storage/cache/.gitkeep','storage/logs/.gitkeep','storage/reports/.gitkeep','storage/scans/.gitkeep','storage/temp/.gitkeep']);
    if(tracked.some(p=>!placeholders.has(p)))fail('Niet-toegestane gevolgde opslagbestanden; controleer git ls-files -- storage.');
    if(git(real,['check-ignore','-q','--','storage/scans/__hkl_test__/inventory.jsonl'],[0,1]).status!==0)
        fail('Scanopslag wordt niet genegeerd.');
    const rows=statusRows(git(real,['status','--porcelain=v1','-z','--untracked-files=all','--no-renames']).stdout);
    if(!rows.length)fail('Geen wijzigingen voor Commit 0003e.');
    const unexpected=rows.filter(r=>!allowed.has(r.name));
    if(unexpected.length)fail('Onverwachte wijzigingen buiten bestandslijst: '+unexpected.map(r=>JSON.stringify(r.name)).join(', '));
    if(mode==='pre-stage'){
        if(rows.some(r=>r.code!=='??'&&r.code[0]!==' '))fail('Er zijn al staged wijzigingen. Controleer die eerst.');
    } else {
        if(rows.some(r=>!['M ','A '].includes(r.code)))fail('Niet alle bedoelde wijzigingen zijn uitsluitend staged.');
        const staged=git(real,['diff','--cached','--name-only','-z','--no-renames']).stdout.split('\0').filter(Boolean);
        if(staged.length!==rows.length||new Set(staged).size!==staged.length||staged.some(p=>!rows.some(r=>r.name===p)))
            fail('Staged lijst wijkt af van status.');
        const entries=git(real,['ls-files','--stage','-z','--',...staged]).stdout.split('\0').filter(Boolean);
        if(entries.length!==staged.length||entries.some(e=>!/^100(?:644|755) [a-f0-9]{40,64} 0\t/.test(e)))
            fail('Niet-reguliere of conflicterende staged Git-entry.');
        if(git(real,['diff','--cached','--check'],[0,2]).status!==0)
            fail('Whitespacecontrole mislukt. Bekijk git diff --cached --check; wijzig geen gelockte bronnen zonder review.');
    }
    return {checked:paths.length,changed:rows.length,mode};
}
if(require.main===module){
    try{
        if(process.argv.length!==3)fail('Gebruik: node bin/check-0003e-git.js pre-stage | staged');
        const result=checkGit(ROOT,process.argv[2],BASELINE,loadPaths(ROOT));
        console.log('GIT-SCOPECONTROLE GESLAAGD — '+result.mode+': '+result.changed+' gewijzigde bestanden binnen '+result.checked+' toegestane paden.');
        console.log('Geen Git-wijziging uitgevoerd; handmatige inhouds- en privacycontrole blijft vereist.');
        console.log('Geen toestemming voor openbare verspreiding.');
    }catch(error){console.error('[FOUT] '+error.message);process.exitCode=1;}
}
module.exports={listPaths,statusRows,checkGit,loadPaths,BASELINE};
