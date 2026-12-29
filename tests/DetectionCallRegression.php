<?php

declare(strict_types=1);

/**
 * HKL – Commit 0003c.1 / bestand 9.
 * php -d memory_limit=128M tests/DetectionCallRegression.php
 *
 * Alle voorbeelden worden uitsluitend als PHP-brontekst geanalyseerd.
 * De scanner voert geen van de testvoorbeelden uit.
 */

use HKL\Forensics\Core\Detection\PhpFileAnalyzer;
use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Detection\PhpSourceTokenizer;

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}

$analyzer = new PhpPatternAnalyzer();
$tokenizer = new PhpSourceTokenizer();

$cases = [
    [
        'name' => 'Database-object met exec-methode is geen systeemfunctie',
        'source' => '<?php $database->exec($sql);',
        'score' => 0,
    ],
    [
        'name' => 'Commentaar en witruimte tussen operator en methode',
        'source' => '<?php $object-> /* tekst */ system($_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Nullsafe methode geeft geen systeemfunctie-indicator',
        'source' => '<?php $object?->shell_exec($command);',
        'score' => 0,
    ],
    [
        'name' => 'Statische methode geeft geen systeemfunctie-indicator',
        'source' => '<?php Example::proc_open($command);',
        'score' => 0,
    ],
    [
        'name' => 'Dezelfde naam met parent en self is een methode',
        'source' => '<?php parent::system($value); self::popen($value);',
        'score' => 0,
    ],
    [
        'name' => 'Methoden eval en assert zijn geen taalconstructie of ingebouwde functie',
        'source' => '<?php $object->eval($_POST["example"]); $object->assert("tekst");',
        'score' => 0,
    ],
    [
        'name' => 'Methodedeclaratie met dezelfde naam is geen functieaanroep',
        'source' => '<?php class Example { public function exec($sql) { return $sql; } }',
        'score' => 0,
    ],
    [
        'name' => 'Declaratie die een referentie teruggeeft blijft een declaratie',
        'source' => '<?php class Example { public function /* tekst */ &system(&$value) { return $value; } }',
        'score' => 0,
    ],
    [
        'name' => 'Declaratie van namespacedfunctie is geen aanroep',
        'source' => '<?php namespace Example; function shell_exec($value) { return $value; }',
        'score' => 0,
    ],
    [
        'name' => 'Constructor met dezelfde naam is geen ingebouwde functie',
        'source' => '<?php $object = new system($_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Volledig gekwalificeerde constructor wordt niet als functie gezien',
        'source' => '<?php $object = new \\system($value);',
        'score' => 0,
    ],
    [
        'name' => 'Attribuutnaam met argument is geen functieaanroep',
        'source' => '<?php #[system("voorbeeld")] class Example {}',
        'score' => 0,
    ],
    [
        'name' => 'Tweede attribuut in dezelfde groep is geen functieaanroep',
        'source' => '<?php #[Example(["a", "b"]), system("voorbeeld")] class Sample {}',
        'score' => 0,
    ],
    [
        'name' => 'Expliciet gekwalificeerde eigen functie is geen globale functie',
        'source' => '<?php Vendor\\system($_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Volledig gekwalificeerde eigen functie is geen globale functie',
        'source' => '<?php \\Vendor\\system($_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Relatieve namespacenaam blijft conservatief herkenbaar',
        'source' => '<?php namespace\\system($command);',
        'score' => 35,
        'indicator' => 'system() gebruikt met variabele opdracht',
    ],
    [
        'name' => 'Variabele functienaam met naam system is niet automatisch een systeemfunctie',
        'source' => '<?php $system($command);',
        'score' => 0,
    ],
    [
        'name' => 'Dynamische gebruikerscallback blijft zichtbaar ondanks variabelenaam',
        'source' => '<?php $system = $_POST["example"]; $system($value);',
        'score' => 95,
        'indicator' => 'Gebruikersinvoer via variabele gebruikt als functie',
        'absent' => 'system() gebruikt met',
    ],
    [
        'name' => 'Javascriptachtige naam in PHP-string blijft inert',
        'source' => '<?php $text = "system(example)";',
        'score' => 0,
    ],
    [
        'name' => 'Echte globale systeemfunctie met gebruikersinvoer blijft hoog',
        'source' => '<?php system($_POST["example"]);',
        'score' => 100,
        'indicator' => 'system() gebruikt met gebruikersinvoer',
    ],
    [
        'name' => 'Expliciete globale functie behoudt dezelfde score',
        'source' => '<?php \\system($_POST["example"]);',
        'score' => 100,
        'indicator' => 'system() gebruikt met gebruikersinvoer',
    ],
    [
        'name' => 'Hoofdletters bij echte globale functies blijven herkenbaar',
        'source' => '<?php \\SyStEm($command);',
        'score' => 35,
    ],
    [
        'name' => 'Echte functie binnen een anonieme functie blijft gedetecteerd',
        'source' => '<?php $example = function () { system($command); };',
        'score' => 35,
    ],
    [
        'name' => 'Echte functie in een methodebody blijft hoog',
        'source' => '<?php class Example { public function exec() { eval($_POST["example"]); } }',
        'score' => 110,
        'indicator' => 'eval() gebruikt met gebruikersinvoer',
    ],
    [
        'name' => 'Echte globale functie in constructorargument blijft zichtbaar',
        'source' => '<?php new system(\\system($command));',
        'score' => 35,
    ],
    [
        'name' => 'Objectmethode naast echte systeemfunctie verhoogt de echte score niet',
        'source' => '<?php system("example"); $object->system($_POST["example"]);',
        'score' => 15,
        'absent' => 'system() gebruikt met gebruikersinvoer',
    ],
    [
        'name' => 'Functienaam met voorvoegsel verhoogt echte systeemfunctie niet',
        'source' => '<?php system("example"); my_system($_POST["example"]);',
        'score' => 15,
        'absent' => 'system() gebruikt met gebruikersinvoer',
    ],
    [
        'name' => 'Naam met niet-ASCII voorvoegsel is geen gelijke functie',
        'source' => '<?php exec("voorbeeld"); éexec($_POST["example"]);',
        'score' => 15,
        'absent' => 'exec() gebruikt met gebruikersinvoer',
    ],
    [
        'name' => 'Variabele functie naast echte functie verhoogt echte score niet',
        'source' => '<?php system("example"); $system($_POST["example"]);',
        'score' => 15,
    ],
    [
        'name' => 'exec is niet de staart van shell_exec',
        'source' => '<?php exec("example"); shell_exec($_POST["example"]);',
        'score' => 115,
        'indicator' => 'shell_exec() gebruikt met gebruikersinvoer',
        'absent' => 'Gebruikersinvoer via variabele gekoppeld aan systeemcommando',
    ],
    [
        'name' => 'Variabele met decodernaam is geen decoderfunctie',
        'source' => '<?php system($base64_decode);',
        'score' => 35,
        'absent' => 'gedecodeerde inhoud',
    ],
    [
        'name' => 'Decodermethode in opdracht verhoogt score niet als decoder',
        'source' => '<?php system($object->base64_decode($value));',
        'score' => 35,
        'absent' => 'gedecodeerde inhoud',
    ],
    [
        'name' => 'Echte geneste globale decoder blijft herkenbaar',
        'source' => '<?php \\system(\\base64_decode("AAAA"));',
        'score' => 98,
        'indicator' => 'system() gebruikt met gedecodeerde inhoud',
    ],
    [
        'name' => 'Volledig gekwalificeerde geneste decoding behoudt oude score',
        'source' => '<?php \\gzinflate(\\base64_decode("AAAA"));',
        'score' => 73,
        'indicator' => 'Geneste decoding of decompressie',
    ],
    [
        'name' => 'Letterlijke lange decodertekst in een methode geen payload-indicator',
        'source' => '<?php $object->base64_decode("' . str_repeat('Z', 320) . '");',
        'score' => 0,
    ],
    [
        'name' => 'Echte globale decoder na decodermethode behoudt letterlijke detectie',
        'source' => '<?php $object->base64_decode("' . str_repeat('Z', 320) . '"); \\base64_decode("' . str_repeat('Z', 320) . '");',
        'score' => 78,
        'indicator' => 'Zeer lange gecodeerde payload',
    ],
    [
        'name' => 'Bestandswijzigingsmethode ondanks gebruikersinvoer geen ingebouwde functie',
        'source' => '<?php $storage->unlink($_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Echte schrijffunctie met gebruikersinvoer blijft zichtbaar',
        'source' => '<?php \\file_put_contents($path, $_POST["example"]);',
        'score' => 65,
        'indicator' => 'Gebruikersinvoer gekoppeld aan bestandsbewerking',
    ],
    [
        'name' => 'Schrijfmethode met letterlijke PHP-code geeft geen functie-indicator',
        'source' => '<?php $storage->file_put_contents("example.php", "<?php echo 1;");',
        'score' => 0,
    ],
    [
        'name' => 'Echte globale schrijffunctie behoudt detectie van geschreven PHP-fragment',
        'source' => '<?php \\file_put_contents("example.php", "<?php echo 1;");',
        'score' => 35,
        'indicator' => 'Schrijffunctie ontvangt',
    ],
    [
        'name' => 'Uploadmethode is geen ingebouwde uploadfunctie',
        'source' => '<?php $storage->move_uploaded_file($temporary, "example.php");',
        'score' => 0,
    ],
    [
        'name' => 'Globale uploadfunctie behoudt uitvoerbare extensie-indicator',
        'source' => '<?php \\move_uploaded_file($temporary, "example.php");',
        'score' => 80,
    ],
    [
        'name' => 'Callbackmethode is geen ingebouwde dynamische callback',
        'source' => '<?php $object->call_user_func($_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Echte globale dynamische callback blijft hoog',
        'source' => '<?php \\call_user_func($_POST["example"]);',
        'score' => 85,
    ],
    [
        'name' => 'Historische preg_replace-methode wordt niet als functie behandeld',
        'source' => '<?php $object->preg_replace("/example/e", "", $_POST["example"]);',
        'score' => 0,
    ],
    [
        'name' => 'Historische echte globale preg_replace e blijft zichtbaar',
        'source' => '<?php \\preg_replace("/example/e", "", $_POST["example"]);',
        'score' => 100,
    ],
    [
        'name' => 'Cloaking met ophaalmethode krijgt geen globale functie-indicator',
        'source' => '<?php $agent = $_SERVER["HTTP_USER_AGENT"]; $bot = "googlebot"; $object->file_get_contents("https://example.invalid/path");',
        'score' => 0,
    ],
    [
        'name' => 'Cloaking met echte globale ophaalfunctie blijft zichtbaar',
        'source' => '<?php $agent = $_SERVER["HTTP_USER_AGENT"]; $bot = "googlebot"; \\file_get_contents("https://example.invalid/path");',
        'score' => 45,
    ],
    [
        'name' => 'Interpolatie met methode blijft zonder functie-indicator',
        'source' => '<?php $text = "{$object->system($command)}";',
        'score' => 0,
    ],
    [
        'name' => 'Interpolatie met echte functie in methodeargument blijft herkenbaar',
        'source' => '<?php $text = "{$object->render(system($command))}";',
        'score' => 35,
    ],
    [
        'name' => 'Zeer lange regel met uitsluitend methoden krijgt geen extra indicator',
        'source' => '<?php /* ' . str_repeat('a', 5100) . ' */ $object->system($value); $object->shell_exec($value);',
        'score' => 0,
    ],
    [
        'name' => 'Echte lange regel met twee echte risicofuncties blijft herkenbaar',
        'source' => '<?php /* ' . str_repeat('a', 5100) . ' */ system($value); shell_exec($value);',
        'score' => 105,
        'indicator' => 'Zeer lange coderegel bevat meerdere risicofuncties',
    ],
    [
        'name' => 'Tekstuele IOC blijft onafhankelijk van naamcontext herkenbaar',
        'source' => '<?php $object->system($value); /* pemudaterang.site */',
        'score' => 180,
    ],
];

$failures = 0;
$total = 0;
foreach ($cases as $case) {
    ++$total;
    try {
        $source = $case['source'];
        $views = $tokenizer->tokenize($source);
        $result = $analyzer->analyse('example.php', $source);
        foreach (['code_only', 'without_comments', 'analysis_code'] as $key) {
            check(strlen($views[$key]) === strlen($source), 'Byteposities gewijzigd: ' . $key);
            check(substr_count($views[$key], "\n") === substr_count($source, "\n"), 'Regels gewijzigd.');
        }
        check($views['original'] === $source, 'Oorspronkelijke bron gewijzigd.');
        $compact = $tokenizer->tokenizeForAnalysis($source);
        unset($views['code_only']);
        check($compact === $views, 'Compacte weergave wijkt af.');

        $score = (int) $result['score'];
        $indicators = implode(' | ', $result['indicators'] ?? []);
        check($score === $case['score'], 'Verwachte score ' . $case['score'] . ', ontvangen ' . $score . ': ' . $indicators);
        if (isset($case['indicator'])) {
            check(str_contains($indicators, $case['indicator']), 'Indicator ontbreekt: ' . $case['indicator']);
        }
        if (isset($case['absent'])) {
            check(!str_contains($indicators, $case['absent']), 'Onterechte indicator: ' . $case['absent']);
        }
        echo '[OK] ' . $case['name'] . ' – score ' . $score . PHP_EOL;
    } catch (Throwable $exception) {
        ++$failures;
        echo '[FOUT] ' . $case['name'] . ': ' . $exception->getMessage() . PHP_EOL;
    }
}

// Controleer de begrensde worker uit bestand 6c afzonderlijk.
++$total;
$path = tempnam(sys_get_temp_dir(), 'hkl-call-9-');
try {
    check(is_string($path), 'Tijdelijk testbestand ontbreekt.');
    $small = '<?php $object->system($_POST["example"]); \\system($command);';
    $large = '<?php /* ' . str_repeat('a', 220_000) . ' */ $object->system($_POST["example"]); \\system($command);';
    check(file_put_contents($path, $large) === strlen($large), 'Testbestand schrijven mislukt.');
    $expected = $analyzer->analyse('example.php', $small);
    $actual = (new PhpFileAnalyzer($analyzer))->analyse($path, 'example.php');
    check(($actual['status'] ?? null) === 'complete', 'Worker-analyse onvolledig.');
    check(($actual['mode'] ?? null) === 'worker', 'Workerroute niet gebruikt.');
    check($actual['analysis'] === $expected && $expected['score'] === 35, 'Worker en directe analyse geven een andere score of indicator.');
    echo '[OK] Geheugenbegrensde worker en directe analyse gebruiken dezelfde naamcontext' . PHP_EOL;
} catch (Throwable $exception) {
    ++$failures;
    echo '[FOUT] Worker: ' . $exception->getMessage() . PHP_EOL;
} finally {
    if (is_string($path)) {
        @unlink($path);
    }
}

echo PHP_EOL . ($total - $failures) . '/' . $total . ' tests geslaagd.' . PHP_EOL;
exit($failures === 0 ? 0 : 1);
