'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const read = p => fs.readFileSync(path.join(root,p),'utf8').replace(/\r\n/g,'\n');
const policy = 'app/Core/Distribution/TNGDistributionPolicy.php';
const variant = 'distribution/tng/variants/TNGDistributionPolicy.php.dist';
const internal = 'app/Internal/HklInternalProfile.php';
const changed = [
    'app/Core/Detection/PhpAnalysisContext.php',
    'app/Core/Detection/PhpAnalysisWorker.php',
    'app/Core/Detection/PhpFileAnalyzer.php',
    'app/Core/Detection/PhpPatternAnalyzer.php',
    'app/Http/Controllers/TNGDashboardController.php',
    'app/Modules/TNG/BatchTNGRiskScanner.php',
    'app/Modules/TNG/TNGDirectoryClassifier.php',
    'app/Modules/TNG/TNGRiskScanner.php',
    'app/Modules/TNG/TNGScanInventory.php',
    'app/Modules/TNG/TNGSpecificRiskDetector.php',
    'bin/tng-risk-scan.php','public/tng.php'
];

test('Ontwikkelpolicy en standaardvariant verschillen uitsluitend in vaste buildconstante', () => {
    const source = read(policy);
    assert.equal(source.match(/public const STANDARD_ONLY = false;/g)?.length,1);
    assert.equal(read(variant),source.replace('public const STANDARD_ONLY = false;','public const STANDARD_ONLY = true;'));
    assert.doesNotMatch(source,/\b(?:getenv|\$_ENV|\$_GET|\$_POST|\$_REQUEST|putenv)\b/);
});

test('Specifieke HKL-regelwaarden staan alleen in het interne profiel, niet in aangepaste generieke bestanden', () => {
    const sensitive = /pemudaterang|slogc2|hkl_gedcom|bidprentjes|timeline_2\.3\.1|hkl_gena_backup|bot-trap|hkl-stage-name|eins6_|p6-hold|alfacgiapi|p5run_|basedir\.alfa|getdir\.alfa|getheader\.alfa/i;
    assert.match(read(internal),sensitive);
    for(const p of [...changed,policy,variant]) assert.doesNotMatch(read(p),sensitive,p);
});

test('API en CLI controleren profiel voordat inventaris wordt aangemaakt', () => {
    for(const p of ['app/Http/Controllers/TNGDashboardController.php','bin/tng-risk-scan.php','app/Modules/TNG/TNGScanInventory.php']){
        const s=read(p);
        assert.ok(s.indexOf('TNGDistributionPolicy::requireOptions(')>=0,p);
        const point = p.endsWith('TNGScanInventory.php') ? '->detect($rootPath)' : '->initialize($id,';
        assert.ok(s.indexOf('TNGDistributionPolicy::requireOptions(')<s.indexOf(point),p);
    }
});

test('Alle vijf batchroutes inclusief reviewreferentie gebruiken manifestcontrole en checkpointpolicy', () => {
    const s=read('app/Modules/TNG/BatchTNGRiskScanner.php');
    assert.equal((s.match(/\$manifest = \$this->manifest\(/g)||[]).length,5);
    for(const name of ['initialize','processBatch','progress','reviewReference','findingsPage']){
        const i=s.indexOf('public function '+name+'(');
        assert.ok(i>=0,name);
        assert.match(s.slice(i,s.indexOf('\n    }',i)),/\$manifest = \$this->manifest\(/,name);
    }
    assert.match(s,/requireManifest\(\$manifest\)/);
    assert.match(s,/requireManifest\(\$p\)/);
    assert.match(s,/\$progress\['distribution_policy'\] = TNGDistributionPolicy::SCAN_POLICY;/);
    assert.match(read('app/Modules/TNG/TNGScanInventory.php'),/\$manifest\['distribution_policy'\] = TNGDistributionPolicy::SCAN_POLICY;/);
});

test('Directe bronanalyse, bestandsanalyse en worker valideren context vóór bronlezing', () => {
    const entries = [
        ['PhpPatternAnalyzer.php', 'tokenizeForAnalysis($source)'],
        ['PhpFileAnalyzer.php', 'clearstatcache(true, $absolutePath)'],
        ['PhpAnalysisWorker.php', 'PhpAnalysisLimits::readSource(']
    ];
    for(const [f,before] of entries){
        const s=read('app/Core/Detection/'+f);
        const i=s.indexOf('PhpAnalysisContext::assertForRuntime($analysisContext)');
        assert.ok(i>=0 && i<s.indexOf(before),f);
    }
});

test('Standaarddashboard verbergt interne instellingen maar behoudt bestaande JavaScript-ID’s', () => {
    const s=read('public/tng.php');
    assert.match(s, /if \(!TNGDistributionPolicy::STANDARD_ONLY\):/);
    const standard=s.slice(s.indexOf('<?php else: ?>'),s.indexOf('<?php endif; ?>'));
    assert.match(standard,/id="map_profile" type="hidden" value="standard"/);
    assert.match(standard,/id="include_hkl_iocs" type="checkbox" hidden/);
    assert.doesNotMatch(standard,/value="HKL"/);
});
