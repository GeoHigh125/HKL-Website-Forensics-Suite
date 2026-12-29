<?php

declare(strict_types=1);

/**
 * HKL Website Forensics Suite – Commit 0003c.1, regressietest 6b.
 *
 * Uitvoeren vanaf de hoofdmap:
 * php tests/DetectionTokenizerRegression.php
 *
 * De testvoorbeelden zijn uitsluitend PHP-brontekst voor de scanner.
 * Geen testvoorbeeld wordt uitgevoerd, opgeslagen of via internet opgevraagd.
 */

use HKL\Forensics\Core\Detection\PhpPatternAnalyzer;
use HKL\Forensics\Core\Detection\PhpSourceTokenizer;

require dirname(__DIR__) . '/vendor/autoload.php';

$analyzer = new PhpPatternAnalyzer();
$tokenizer = new PhpSourceTokenizer();

$cases = [
    [
        'name' => 'Functies in commentaar tellen niet mee',
        'source' => <<<'SOURCE'
<?php
// eval($_POST['sample']);
/* system($_GET['sample']); base64_decode('AAAA'); */
echo 'gewone tekst';
SOURCE,
        'zero' => true,
    ],
    [
        'name' => 'Codevoorbeelden in een letterlijke string',
        'source' => <<<'SOURCE'
<?php
$example = 'eval($_POST["example"]); system($_GET["example"]); base64_decode("AAAA")';
$other = 'include "https://example.invalid/example";';
SOURCE,
        'zero' => true,
    ],
    [
        'name' => 'Gewone HTML is geen uitvoerbare PHP',
        'source' => '<p>eval($_POST["voorbeeld"])</p><?php echo "Hallo"; ?>',
        'zero' => true,
    ],
    [
        'name' => 'Nowdoc met voorbeeldcode',
        'source' => <<<'SOURCE'
<?php
$example = <<<'TEXT'
eval($_POST['example']);
shell_exec($command);
TEXT;
SOURCE,
        'zero' => true,
    ],
    [
        'name' => 'Relevante echte eval blijft hoog',
        'source' => '<?php eval($_POST["example"]);',
        'indicator' => 'eval() gebruikt met gebruikersinvoer',
        'minimum' => 110,
    ],
    [
        'name' => 'Commentaar tussen functie en argument',
        'source' => '<?php eval /* voorbeeld */ ($_POST["example"]);',
        'indicator' => 'eval() gebruikt met gebruikersinvoer',
        'minimum' => 110,
    ],
    [
        'name' => 'Letterlijke eval behoudt bestaande zwakke indicator',
        'source' => '<?php eval("return 1;");',
        'indicator' => 'eval() gebruikt met letterlijke code',
        'minimum' => 18,
    ],
    [
        'name' => 'Echte assert met letterlijke tekst',
        'source' => '<?php assert("voorbeeld");',
        'indicator' => 'assert() gebruikt met een stringargument',
        'minimum' => 35,
    ],
    [
        'name' => 'Geneste decodeerfuncties',
        'source' => '<?php gzinflate(base64_decode("AAAA"));',
        'indicator' => 'Geneste decoding of decompressie',
        'minimum' => 55,
    ],
    [
        'name' => 'Lange decodeerstring blijft zichtbaar',
        'source' => '<?php base64_decode("' . str_repeat('Z', 320) . '");',
        'indicator' => 'Zeer lange gecodeerde payload',
        'minimum' => 70,
    ],
    [
        'name' => 'Lange hexstring blijft zichtbaar',
        'source' => '<?php $hex = "' . str_repeat('AB', 260) . '";',
        'indicator' => 'Zeer lange hexadecimale tekenreeks',
        'minimum' => 50,
    ],
    [
        'name' => 'Gecodeerde stringfragmenten',
        'source' => '<?php $data = "' . implode('" . "', array_fill(0, 4, str_repeat('Z', 45))) . '";',
        'indicator' => 'Gecodeerde payload verdeeld',
        'minimum' => 55,
    ],
    [
        'name' => 'Externe include blijft zichtbaar',
        'source' => '<?php include "https://example.invalid/example";',
        'indicator' => 'Externe URL rechtstreeks gekoppeld aan include',
        'minimum' => 90,
    ],
    [
        'name' => 'Codefragment in schrijfargument blijft zichtbaar',
        'source' => <<<'SOURCE'
<?php file_put_contents("example.php", '<?php echo "voorbeeld";');
SOURCE,
        'indicator' => 'Schrijffunctie ontvangt',
        'minimum' => 35,
    ],
    [
        'name' => 'Cloakingcombinatie met echte externe ophaalfunctie',
        'source' => <<<'SOURCE'
<?php
$agent = $_SERVER['HTTP_USER_AGENT'];
if (str_contains($agent, 'googlebot')) {
    $text = file_get_contents('https://example.invalid/example');
}
SOURCE,
        'indicator' => 'Mogelijke cloaking: robotherkenning gecombineerd met het ophalen',
        'minimum' => 45,
    ],
    [
        'name' => 'Cloakingcombinatie met redirect',
        'source' => <<<'SOURCE'
<?php
$agent = $_SERVER['HTTP_USER_AGENT'];
if (str_contains($agent, 'googlebot')) {
    header('Location: https://example.invalid/example');
}
SOURCE,
        'indicator' => 'Mogelijke cloaking: robotherkenning gecombineerd met een externe redirect',
        'minimum' => 60,
    ],
    [
        'name' => 'Externe functie uitsluitend in commentaar',
        'source' => <<<'SOURCE'
<?php
$agent = $_SERVER['HTTP_USER_AGENT'];
$bot = 'googlebot';
// file_get_contents('https://example.invalid/example');
SOURCE,
        'zero' => true,
    ],
    [
        'name' => 'Uitvoerbaar backtick-token blijft zichtbaar',
        'source' => '<?php $output = `example`;',
        'indicator' => 'PHP-backtick-uitvoering',
        'minimum' => 45,
    ],
    [
        'name' => 'Backticks in gewone tekst geven geen score',
        'source' => '<?php $text = "`example`";',
        'zero' => true,
    ],
    [
        'name' => 'Gebruikersinvoer in backtick blijft zichtbaar',
        'source' => '<?php $output = `example {$_POST["example"]}`;',
        'indicator' => 'Backtick-uitvoering bevat gebruikersinvoer',
        'minimum' => 100,
    ],
    [
        'name' => 'Interpolatie met echte functieaanroep blijft zichtbaar',
        'source' => <<<'SOURCE'
<?php
$text = "{$object->render(system($command))}";
SOURCE,
        'indicator' => 'system() gebruikt met variabele opdracht',
        'minimum' => 35,
    ],
    [
        'name' => 'Bekende IOC blijft ook in commentaar zichtbaar',
        'source' => '<?php // pemudaterang.site/slogc2',
        'indicator' => 'Bekende IOC',
        'minimum' => 25,
    ],
    [
        'name' => 'Webshellnaam in statische HTML blijft zichtbaar',
        'source' => '<h1>FilesMan</h1>',
        'indicator' => 'Herkenbare webshellnaam',
        'minimum' => 25,
    ],
    [
        'name' => 'Een dynamische callback uit gebruikersinvoer',
        'source' => '<?php call_user_func($_POST["example"]);',
        'indicator' => 'Gebruikersinvoer gekoppeld aan dynamische callback',
        'minimum' => 85,
    ],
    [
        'name' => 'Historische preg_replace /e-regel blijft behouden',
        'source' => <<<'SOURCE'
<?php preg_replace('/example/e', '', $_POST['example']);
SOURCE,
        'indicator' => 'Gebruikersinvoer gekoppeld aan preg_replace met /e',
        'minimum' => 100,
    ],
    [
        'name' => 'Onwerkelijke PHP-aanroep in een tekst over lange payloads',
        'source' => "<?php \$example = 'base64_decode(\"" . str_repeat('Z', 320) . "\")';",
        'zero' => true,
    ],
    [
        'name' => 'Inert voorbeeld van schrijfopdracht geeft geen melding',
        'source' => <<<'SOURCE'
<?php
$example = 'file_put_contents("example.php", "<?php echo 1;");';
SOURCE,
        'zero' => true,
    ],
    [
        'name' => 'Echte aanroep na een onwerkelijk voorbeeld wordt gevonden',
        'source' => <<<'SOURCE'
<?php
$example = 'include "https://example.invalid/text";';
include "https://example.invalid/real";
SOURCE,
        'indicator' => 'Externe URL rechtstreeks gekoppeld aan include',
        'minimum' => 90,
    ],
    [
        'name' => 'Uitvoerbare extensie bij een echte uploadfunctie',
        'source' => '<?php move_uploaded_file($temporary, "example.php");',
        'indicator' => 'Uploadfunctionaliteit gecombineerd met uitvoerbare PHP-extensie',
        'minimum' => 80,
    ],
    [
        'name' => 'Echte risicolocatie behoudt contextscore',
        'source' => '<?php echo "voorbeeld";',
        'path' => 'images/example.php',
        'indicator' => 'mogelijke risicolocatie',
        'minimum' => 25,
    ],
    [
        'name' => 'Sterke indicator wordt niet verlaagd in vendor',
        'source' => '<?php eval($_POST["example"]);',
        'path' => 'vendor/example.php',
        'indicator' => 'eval() gebruikt met gebruikersinvoer',
        'minimum' => 110,
    ],
    [
        'name' => 'Korte PHP-tag wordt niet stilzwijgend overgeslagen',
        'source' => '<? eval($_POST["example"]); ?>',
        'either' => ['Mogelijke korte PHP-openingstag', 'eval() gebruikt met gebruikersinvoer'],
        'minimum' => 25,
    ],
    [
        'name' => 'Afzonderlijke gebruikersinvoer na een afgeronde aanroep',
        'source' => '<?php system("example"); $value = $_POST["example"];',
        'indicator' => 'system() aangetroffen',
        'absent' => 'system() gebruikt met gebruikersinvoer',
    ],
];

$failures = 0;
foreach ($cases as $case) {
    $source = $case['source'];
    $path = $case['path'] ?? 'example.php';

    try {
        $views = $tokenizer->tokenize($source);
        $result = $analyzer->analyse($path, $source);
        $indicators = implode(' | ', $result['indicators'] ?? []);
        $score = (int) $result['score'];
        $ok = true;

        foreach (['code_only', 'without_comments', 'analysis_code'] as $key) {
            $ok = $ok
                && strlen($views[$key]) === strlen($source)
                && substr_count($views[$key], "\n") === substr_count($source, "\n");
        }

        if (isset($case['zero'])) {
            $ok = $ok && $score === 0;
        }
        if (isset($case['minimum'])) {
            $ok = $ok && $score >= $case['minimum'];
        }
        if (isset($case['indicator'])) {
            $ok = $ok && str_contains($indicators, $case['indicator']);
        }
        if (isset($case['absent'])) {
            $ok = $ok && !str_contains($indicators, $case['absent']);
        }
        if (isset($case['either'])) {
            $found = false;
            foreach ($case['either'] as $candidate) {
                $found = $found || str_contains($indicators, $candidate);
            }
            $ok = $ok && $found;
        }

        echo ($ok ? '[OK] ' : '[FOUT] ') . $case['name'] . ' – score ' . $score . PHP_EOL;
        if (!$ok) {
            ++$failures;
            echo '  Indicatoren: ' . $indicators . PHP_EOL;
        }
    } catch (Throwable $e) {
        ++$failures;
        echo '[FOUT] ' . $case['name'] . ': ' . $e->getMessage() . PHP_EOL;
    }
}

echo PHP_EOL . (count($cases) - $failures) . '/' . count($cases) . ' tests geslaagd.' . PHP_EOL;
exit($failures === 0 ? 0 : 1);
